package access

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jcradock/hayward/internal/config"
	"github.com/jcradock/hayward/internal/github"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type cancelOnClose struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (c *cancelOnClose) Close() error {
	err := c.ReadCloser.Close()
	c.cancel()
	return err
}

func TestApplyWithReportPartialFailure(t *testing.T) {
	head, live := declared(), matching()
	head.Teams["platform"] = config.Team{Name: "Platform"}
	head.Repos["app"].Teams["core"] = "admin"
	plan := Build(head, live)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/rate_limit":
			io.WriteString(w, `{"resources":{"core":{"remaining":100}}}`)
		case r.Method == http.MethodPost && r.URL.Path == "/orgs/acme/teams":
			json.NewEncoder(w).Encode(map[string]any{"id": 99, "slug": "platform"})
		case r.Method == http.MethodPut && r.URL.Path == "/orgs/acme/teams/core/repos/acme/app":
			w.WriteHeader(http.StatusForbidden)
			io.WriteString(w, `{"message":"forbidden"}`)
		default:
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	}))
	t.Cleanup(server.Close)
	client := github.NewClient("token", time.Minute, io.Discard)
	client.BaseURL = server.URL

	applyReport, err := ApplyWithReport(context.Background(), client, plan, live, Limits{Changes: 10, Removals: 10})
	if err == nil {
		t.Fatal("expected partial apply failure")
	}
	if !applyReport.Attempted || applyReport.Applied != 1 || applyReport.Failed != 1 || applyReport.Skipped != 0 {
		t.Fatalf("unexpected apply report: %+v", applyReport)
	}
	if len(applyReport.Results) != 2 || applyReport.Results[0].Status != "applied" || applyReport.Results[1].Status != "failed" {
		t.Fatalf("unexpected results: %+v", applyReport.Results)
	}
	if !strings.Contains(applyReport.Results[1].Error, "403") {
		t.Fatalf("expected per-change error to contain 403, got %q", applyReport.Results[1].Error)
	}
}

func TestApplyWithReportBudgetExceeded(t *testing.T) {
	head, live := declared(), matching()
	head.Teams["platform"] = config.Team{Name: "Platform"}
	plan := Build(head, live)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/rate_limit" {
			io.WriteString(w, `{"resources":{"core":{"remaining":0,"reset":1893456000}}}`)
			return
		}
		t.Fatalf("unexpected write request %s %s", r.Method, r.URL.Path)
	}))
	t.Cleanup(server.Close)
	client := github.NewClient("token", time.Minute, io.Discard)
	client.BaseURL = server.URL

	applyReport, err := ApplyWithReport(context.Background(), client, plan, live, Limits{Changes: 10, Removals: 10})
	if err == nil {
		t.Fatal("expected budget check error")
	}
	if applyReport.Attempted || applyReport.Applied != 0 || applyReport.Failed != 0 || applyReport.Skipped != 1 || applyReport.Error == "" {
		t.Fatalf("unexpected budget failure report: %+v", applyReport)
	}
	if len(applyReport.Results) != 1 || applyReport.Results[0].Status != "skipped" {
		t.Fatalf("unexpected results: %+v", applyReport.Results)
	}
}

func TestApplyWithReportLimitsPreflight(t *testing.T) {
	head, live := declared(), matching()
	head.Teams["platform"] = config.Team{Name: "Platform"}
	plan := Build(head, live)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("unexpected request during limits preflight: %s %s", r.Method, r.URL.Path)
	}))
	t.Cleanup(server.Close)
	client := github.NewClient("token", time.Minute, io.Discard)
	client.BaseURL = server.URL

	applyReport, err := ApplyWithReport(context.Background(), client, plan, live, Limits{Changes: 0, Removals: 0})
	if err == nil {
		t.Fatal("expected limits refusal error")
	}
	if applyReport.Attempted || applyReport.Applied != 0 || applyReport.Failed != 0 || applyReport.Skipped != 1 || applyReport.Error == "" {
		t.Fatalf("unexpected limits preflight report: %+v", applyReport)
	}
	if len(applyReport.Results) != 1 || applyReport.Results[0].Status != "skipped" || applyReport.Results[0].Error != "" {
		t.Fatalf("unexpected results: %+v", applyReport.Results)
	}
}

func TestApplyWithReportRateLimitedWrite(t *testing.T) {
	head, live := declared(), matching()
	head.Teams["platform"] = config.Team{Name: "Platform"}
	head.Repos["app"].Teams["core"] = "admin"
	head.Repos["app"].Collaborators["guest"] = config.Collaborator{Login: "guest", Permission: "push"}
	plan := Build(head, live)
	if len(plan.Changes) != 3 {
		t.Fatalf("expected 3 planned changes, got %d: %v", len(plan.Changes), lines(plan))
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/rate_limit":
			io.WriteString(w, `{"resources":{"core":{"remaining":100}}}`)
		case r.Method == http.MethodPost && r.URL.Path == "/orgs/acme/teams":
			json.NewEncoder(w).Encode(map[string]any{"id": 99, "slug": "platform"})
		case r.Method == http.MethodPut && r.URL.Path == "/orgs/acme/teams/core/repos/acme/app":
			w.Header().Set("Retry-After", "120")
			w.WriteHeader(http.StatusTooManyRequests)
			io.WriteString(w, `{"message":"secondary rate limit"}`)
		case r.Method == http.MethodPut && r.URL.Path == "/repos/acme/app/collaborators/guest":
			t.Errorf("third change should not be attempted after rate limit stop")
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	}))
	t.Cleanup(server.Close)
	client := github.NewClient("token", 30*time.Second, io.Discard)
	client.BaseURL = server.URL

	applyReport, err := ApplyWithReport(context.Background(), client, plan, live, Limits{Changes: 10, Removals: 10})
	if err == nil {
		t.Fatal("expected rate limit stop error")
	}
	if !applyReport.Attempted || applyReport.Applied != 1 || applyReport.Failed != 1 || applyReport.Skipped != 1 {
		t.Fatalf("unexpected rate limit report: %+v", applyReport)
	}
	if len(applyReport.Results) != 3 {
		t.Fatalf("expected 3 results, got %d", len(applyReport.Results))
	}
	if applyReport.Results[0].Status != "applied" || applyReport.Results[0].Error != "" {
		t.Fatalf("result[0] = %+v, want applied", applyReport.Results[0])
	}
	if applyReport.Results[1].Status != "failed" || !strings.Contains(applyReport.Results[1].Error, "--max-wait") {
		t.Fatalf("result[1] = %+v, want failed with rate limit error", applyReport.Results[1])
	}
	if applyReport.Results[2].Status != "skipped" || applyReport.Results[2].Error != "" {
		t.Fatalf("result[2] = %+v, want skipped without error", applyReport.Results[2])
	}
}

func TestApplyWithReportCanceledAfterSuccessfulWrite(t *testing.T) {
	head, live := declared(), matching()
	head.Teams["platform"] = config.Team{Name: "Platform"}
	head.Repos["app"].Teams["core"] = "admin"
	plan := Build(head, live)

	runCase := func(t *testing.T) (*JSONApply, string, error) {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		old := http.DefaultTransport
		t.Cleanup(func() { http.DefaultTransport = old })
		http.DefaultTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch {
			case r.URL.Path == "/rate_limit":
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader(`{"resources":{"core":{"remaining":100}}}`)),
				}, nil
			case r.Method == http.MethodPost && r.URL.Path == "/orgs/acme/teams":
				// Cancel ctx when the response body closes (after read completes and before a.apply returns nil).
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     make(http.Header),
					Body: &cancelOnClose{
						ReadCloser: io.NopCloser(strings.NewReader(`{"id":99,"slug":"platform"}`)),
						cancel:     cancel,
					},
				}, nil
			case r.Method == http.MethodPut && r.URL.Path == "/orgs/acme/teams/core/repos/acme/app":
				t.Errorf("second write should not be attempted after cancellation")
				return &http.Response{StatusCode: http.StatusNoContent, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(""))}, nil
			default:
				t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
				return nil, nil
			}
		})

		client := github.NewClient("token", time.Minute, io.Discard)
		if t.Name() == "TestApplyWithReportCanceledAfterSuccessfulWrite/text" {
			var textOut strings.Builder
			err := Apply(ctx, client, plan, live, Limits{Changes: 10, Removals: 10}, &textOut)
			return nil, textOut.String(), err
		}
		report, err := ApplyWithReport(ctx, client, plan, live, Limits{Changes: 10, Removals: 10})
		return report, "", err
	}

	t.Run("json", func(t *testing.T) {
		applyReport, _, err := runCase(t)
		if err == nil || !strings.Contains(err.Error(), "stopped with 1 of 2 changes left") {
			t.Fatalf("expected stopped error with 1 of 2 changes left, got %v", err)
		}
		if !applyReport.Attempted || applyReport.Applied != 1 || applyReport.Failed != 0 || applyReport.Skipped != 1 {
			t.Fatalf("unexpected cancellation report: %+v", applyReport)
		}
		if applyReport.Results[0].Status != "applied" || applyReport.Results[0].Error != "" {
			t.Fatalf("successful write misreported on cancellation: %+v", applyReport.Results[0])
		}
		if applyReport.Results[1].Status != "skipped" || applyReport.Results[1].Error != "" {
			t.Fatalf("untouched second change should be skipped: %+v", applyReport.Results[1])
		}
	})

	t.Run("text", func(t *testing.T) {
		_, textOut, err := runCase(t)
		if err == nil || !strings.Contains(err.Error(), "stopped with 1 of 2 changes left") {
			t.Fatalf("unexpected text apply error: %v", err)
		}
		if !strings.Contains(textOut, "  done: create team platform\n") {
			t.Fatalf("expected done line for succeeded write, got %q", textOut)
		}
	})
}

func TestApplyWithReportCanceledDuringWrite(t *testing.T) {
	head, live := declared(), matching()
	head.Teams["platform"] = config.Team{Name: "Platform"}
	head.Repos["app"].Teams["core"] = "admin"
	head.Repos["app"].Collaborators["guest"] = config.Collaborator{Login: "guest", Permission: "push"}
	plan := Build(head, live)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	http.DefaultTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.URL.Path == "/rate_limit":
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(`{"resources":{"core":{"remaining":100}}}`)),
			}, nil
		case r.Method == http.MethodPost && r.URL.Path == "/orgs/acme/teams":
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(`{"id":99,"slug":"platform"}`)),
			}, nil
		case r.Method == http.MethodPut && r.URL.Path == "/orgs/acme/teams/core/repos/acme/app":
			cancel()
			return nil, ctx.Err()
		case r.Method == http.MethodPut && r.URL.Path == "/repos/acme/app/collaborators/guest":
			t.Errorf("third write should not be attempted after mid-write cancellation")
			return &http.Response{StatusCode: http.StatusNoContent, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(""))}, nil
		default:
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
			return nil, nil
		}
	})
	client := github.NewClient("token", time.Minute, io.Discard)

	applyReport, err := ApplyWithReport(ctx, client, plan, live, Limits{Changes: 10, Removals: 10})
	if err == nil {
		t.Fatal("expected cancellation error")
	}
	if !applyReport.Attempted || applyReport.Applied != 1 || applyReport.Failed != 1 || applyReport.Skipped != 1 {
		t.Fatalf("unexpected mid-write cancellation report: %+v", applyReport)
	}
	if applyReport.Results[0].Status != "applied" {
		t.Fatalf("result[0] = %+v, want applied", applyReport.Results[0])
	}
	if applyReport.Results[1].Status != "failed" || applyReport.Results[1].Error == "" {
		t.Fatalf("result[1] = %+v, want failed with error", applyReport.Results[1])
	}
	if applyReport.Results[2].Status != "skipped" || applyReport.Results[2].Error != "" {
		t.Fatalf("result[2] = %+v, want skipped without error", applyReport.Results[2])
	}
}

func TestLimitsRemovalsUsesPlanRemovals(t *testing.T) {
	// A downgrade marked Removal:true is classified as a modification, yet counts toward --max-removals.
	plan := &Plan{
		Org: "acme",
		Changes: []Change{{
			Op:         SetMemberRole,
			User:       "boss",
			Permission: "member",
			Removal:    true,
			Text:       "make boss a member (was an admin)",
		}},
	}
	limits := Limits{Changes: 25, Removals: 0}
	limitErr := limits.Check(plan)
	if limitErr == nil {
		t.Fatal("expected limits.Check to fail when max-removals=0")
	}

	report := BuildJSONReport(plan, JSONOptions{Limits: limits}, nil, limitErr)
	if report.Summary.TotalChanges != 1 || report.Summary.Modifications != 1 || report.Summary.Removals != 0 || report.Summary.Risky != 1 {
		t.Fatalf("unexpected summary counts: %+v", report.Summary)
	}
	if len(report.Changes) != 1 || report.Changes[0].Kind != KindModification || !report.Changes[0].Removal {
		t.Fatalf("unexpected change classification: %+v", report.Changes)
	}
	if report.Limits.Changes != 1 || report.Limits.Removals != 1 || report.Limits.MaxRemovals != 0 || !report.Limits.Exceeded {
		t.Fatalf("limits.removals must match plan.Removals() (1), got: %+v", report.Limits)
	}
	if !strings.Contains(report.Limits.Error, "--max-removals=0") {
		t.Fatalf("expected --max-removals=0 in limits.error, got %q", report.Limits.Error)
	}
}

func TestApplyWithReportPendingPromotionProtectsOwner(t *testing.T) {
	head, live := declared(), matching()
	head.Members["ann"] = config.Member{Login: "ann", Admin: true}
	delete(head.Members, "boss")
	plan := Build(head, live)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /rate_limit":
			io.WriteString(w, `{"resources":{"core":{"remaining":100}}}`)
		case "PUT /orgs/acme/memberships/ann":
			io.WriteString(w, `{"state":"pending","role":"admin","user":{"login":"ann","id":1}}`)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	t.Cleanup(server.Close)
	client := github.NewClient("token", time.Minute, io.Discard)
	client.BaseURL = server.URL
	report, err := ApplyWithReport(t.Context(), client, plan, live, Limits{Changes: 2, Removals: 1})
	if err == nil || !report.Attempted || report.Applied != 0 || report.Failed != 1 || report.Skipped != 1 || len(report.Results) != 2 {
		t.Fatalf("unexpected handover result: %+v, %v", report, err)
	}
	if got := report.Results[0]; got.Status != "failed" || !strings.Contains(got.Error, "pending") {
		t.Errorf("promotion result: %+v", got)
	}
	if got := report.Results[1]; got.Status != "skipped" || !strings.Contains(got.Error, "no active organisation owner") {
		t.Errorf("owner removal result: %+v", got)
	}
}
