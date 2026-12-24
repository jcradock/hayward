package github

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	writeInterval  = time.Second
	writesPerHour  = 450
	maxAttempts    = 6
	secondaryWait  = time.Minute
	requestTimeout = 30 * time.Second
)

type Client struct {
	BaseURL string
	Token   string
	MaxWait time.Duration
	Log     io.Writer

	Requests  int
	Remaining map[string]int

	omitPermissionSources bool
	orgRepos              orgRepoCounts
	http                  *http.Client
	now                   func() time.Time
	sleep                 func(context.Context, time.Duration) error
	waited                time.Duration
	writes                []time.Time
}

type RateLimitError struct {
	Reason string
	Wait   time.Duration
	Until  time.Time
}

func (e *RateLimitError) Error() string {
	return fmt.Sprintf("%s: needs a %s wait, beyond --max-wait; run again after %s", e.Reason, e.Wait.Round(time.Second), e.Until.UTC().Format(time.RFC3339))
}

func NewClient(token string, maxWait time.Duration, log io.Writer) *Client {
	return &Client{
		BaseURL:   "https://api.github.com",
		Token:     token,
		MaxWait:   maxWait,
		Log:       log,
		Remaining: map[string]int{},
		http:      &http.Client{Timeout: requestTimeout},
		now:       time.Now,
		sleep: func(ctx context.Context, d time.Duration) error {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(d):
				return nil
			}
		},
	}
}

func IsNotFound(err error) bool {
	var status *StatusError
	return errors.As(err, &status) && status.Status == http.StatusNotFound
}

func (c *Client) send(ctx context.Context, method, path string, body, into any) (http.Header, error) {
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			return nil, err
		}
	}
	graphql := path == "/graphql"
	write := method != http.MethodGet && !graphql
	repeatable := graphql || method != http.MethodPost

	for attempt := 1; ; attempt++ {
		if write {
			if err := c.paceWrite(ctx); err != nil {
				return nil, err
			}
		}
		status, header, data, err := c.once(ctx, method, path, payload)
		if err != nil {
			if !repeatable || attempt == maxAttempts || ctx.Err() != nil {
				return nil, fmt.Errorf("%s %s: %w", method, path, err)
			}
			if err := c.pause(ctx, backoff(attempt), "network error"); err != nil {
				return nil, err
			}
			continue
		}
		if wait, limited := c.limited(status, header, data, graphql, attempt); limited {
			if attempt == maxAttempts {
				return nil, &RateLimitError{Reason: "still rate limited after several attempts", Wait: wait, Until: c.now().Add(wait)}
			}
			if err := c.pause(ctx, wait, "GitHub rate limit"); err != nil {
				return nil, err
			}
			continue
		}
		if status >= 500 && repeatable && attempt < maxAttempts {
			if err := c.pause(ctx, backoff(attempt), fmt.Sprintf("GitHub returned %d", status)); err != nil {
				return nil, err
			}
			continue
		}
		if status >= 300 {
			return nil, statusError(method, path, status, header, data)
		}
		if sso := ssoKind(header.Get("X-GitHub-SSO")); sso != "" {
			return header, &VisibilityError{
				Reason: fmt.Sprintf("%s %s returned SAML SSO restriction (%s)", method, path, sso),
				Hint:   ssoHint(sso),
			}
		}
		if into != nil && len(data) > 0 {
			if err := json.Unmarshal(data, into); err != nil {
				return nil, fmt.Errorf("%s %s: %w", method, path, err)
			}
		}
		return header, nil
	}
}

func (c *Client) once(ctx context.Context, method, path string, payload []byte) (int, http.Header, []byte, error) {
	url := path
	if strings.HasPrefix(path, "/") {
		url = c.BaseURL + path
	}
	request, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(payload))
	if err != nil {
		return 0, nil, nil, err
	}
	if len(payload) > 0 {
		request.Header.Set("Content-Type", "application/json")
	}
	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("Authorization", "Bearer "+c.Token)
	request.Header.Set("User-Agent", "hayward")
	request.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	c.Requests++
	response, err := c.http.Do(request)
	if err != nil {
		return 0, nil, nil, err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err != nil {
		return 0, nil, nil, err
	}
	if remaining, err := strconv.Atoi(response.Header.Get("X-RateLimit-Remaining")); err == nil {
		c.Remaining[response.Header.Get("X-RateLimit-Resource")] = remaining
	}
	return response.StatusCode, response.Header, data, nil
}

func (c *Client) limited(status int, header http.Header, data []byte, graphql bool, attempt int) (time.Duration, bool) {
	exhausted := header.Get("X-RateLimit-Remaining") == "0"
	switch {
	case status == http.StatusTooManyRequests:
	case status == http.StatusForbidden:
		if header.Get("Retry-After") == "" && !exhausted && !mentionsRateLimit(message(data)) {
			return 0, false
		}
	case status == http.StatusOK && graphql:
		if !graphqlLimited(data) {
			return 0, false
		}
	default:
		return 0, false
	}
	if seconds, err := strconv.Atoi(header.Get("Retry-After")); err == nil {
		return time.Duration(seconds) * time.Second, true
	}
	if reset, err := strconv.ParseInt(header.Get("X-RateLimit-Reset"), 10, 64); err == nil && exhausted {
		return max(time.Unix(reset, 0).Sub(c.now()), 0) + time.Second, true
	}
	return secondaryWait << (attempt - 1), true
}

func (c *Client) paceWrite(ctx context.Context) error {
	now := c.now()
	for len(c.writes) > 0 && now.Sub(c.writes[0]) >= time.Hour {
		c.writes = c.writes[1:]
	}
	if len(c.writes) >= writesPerHour {
		if err := c.pause(ctx, time.Hour-now.Sub(c.writes[0]), "hourly write budget used"); err != nil {
			return err
		}
	} else if len(c.writes) > 0 {
		if gap := writeInterval - now.Sub(c.writes[len(c.writes)-1]); gap > 0 {
			if err := c.sleep(ctx, gap); err != nil {
				return err
			}
		}
	}
	c.writes = append(c.writes, c.now())
	return nil
}

func (c *Client) pause(ctx context.Context, d time.Duration, reason string) error {
	if c.waited+d > c.MaxWait {
		return &RateLimitError{Reason: reason, Wait: d, Until: c.now().Add(d)}
	}
	c.waited += d
	fmt.Fprintf(c.Log, "%s, waiting %s\n", reason, d.Round(time.Second))
	return c.sleep(ctx, d)
}

func (c *Client) CheckBudget(ctx context.Context, writes int) error {
	var limits struct {
		Resources struct {
			Core struct {
				Remaining int   `json:"remaining"`
				Reset     int64 `json:"reset"`
			} `json:"core"`
		} `json:"resources"`
	}
	if _, err := c.send(ctx, http.MethodGet, "/rate_limit", nil, &limits); err != nil {
		return err
	}
	if core := limits.Resources.Core; writes > core.Remaining {
		return fmt.Errorf("%d changes need more requests than the %d left; run again after %s", writes, core.Remaining, time.Unix(core.Reset, 0).UTC().Format(time.RFC3339))
	}
	return nil
}

var nextLink = regexp.MustCompile(`<([^>]+)>;\s*rel="next"`)

func list[T any](ctx context.Context, c *Client, path string) ([]T, error) {
	var all []T
	seen := map[string]bool{}
	for path != "" {
		if seen[path] {
			return nil, &VisibilityError{
				Reason: fmt.Sprintf("REST pagination repeated %s", path),
				Hint:   "retry the command",
			}
		}
		seen[path] = true
		var page []T
		header, err := c.send(ctx, http.MethodGet, path, nil, &page)
		if err != nil {
			return nil, err
		}
		if page == nil {
			return nil, &VisibilityError{
				Reason: fmt.Sprintf("GET %s returned null or empty list response", path),
				Hint:   orgReadHint,
			}
		}
		all = append(all, page...)
		path = ""
		if match := nextLink.FindStringSubmatch(header.Get("Link")); match != nil {
			next := match[1]
			if strings.HasPrefix(next, "/") {
				path = next
			} else if trimmed, ok := strings.CutPrefix(next, c.BaseURL); ok && strings.HasPrefix(trimmed, "/") {
				path = trimmed
			} else {
				return nil, fmt.Errorf("unexpected pagination link %q", next)
			}
		}
	}
	return all, nil
}

func query[T any](ctx context.Context, c *Client, text string, variables map[string]any) (T, error) {
	var result struct {
		Data   T          `json:"data"`
		Errors []gqlError `json:"errors"`
	}
	header, err := c.send(ctx, http.MethodPost, "/graphql", map[string]any{"query": text, "variables": variables}, &result)
	if err == nil && len(result.Errors) > 0 {
		gqlErr := graphqlError(header, result.Errors)
		gqlErr.raw = result.Errors
		err = gqlErr
	}
	return result.Data, err
}

func graphqlLimited(data []byte) bool {
	var result struct {
		Errors []struct {
			Type    string `json:"type"`
			Message string `json:"message"`
		} `json:"errors"`
	}
	if json.Unmarshal(data, &result) != nil {
		return false
	}
	for _, e := range result.Errors {
		if strings.HasPrefix(e.Type, "RATE_LIMIT") || mentionsRateLimit(e.Message) {
			return true
		}
	}
	return false
}

func mentionsRateLimit(text string) bool {
	return strings.Contains(strings.ToLower(text), "rate limit")
}

func message(data []byte) string {
	var body struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(data, &body) == nil && body.Message != "" {
		return body.Message
	}
	return strings.TrimSpace(string(data[:min(len(data), 200)]))
}

func backoff(attempt int) time.Duration { return time.Second << attempt }
