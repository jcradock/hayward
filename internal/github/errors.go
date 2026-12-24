package github

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

const (
	repoVisibilityHint = `ensure the token has access to all repositories (for classic tokens use an organisation owner token with read:org and repo; for GitHub Apps and fine-grained tokens select "All repositories" with Metadata: Read and Administration: Read; authorise SAML SSO if enabled)`
	orgReadHint        = `classic tokens need read:org and repo (use an organisation owner account for full visibility); GitHub Apps and fine-grained tokens need Organisation Members: Read and Repository Metadata + Administration: Read on All repositories`
	roleReadHint       = `classic tokens require admin:org; GitHub Apps and fine-grained tokens require Organisation Custom organization roles: Read`
)

type StatusError struct {
	Method, Path   string
	Status         int
	Message        string
	Scopes         []string
	AcceptedScopes []string
	SSO            string
	Hint           string
}

func (e *StatusError) Error() string {
	base := fmt.Sprintf("%s %s: %d %s", e.Method, e.Path, e.Status, e.Message)
	if e.Hint != "" {
		return base + "; " + e.Hint
	}
	return base
}

type GraphQLError struct {
	Type    string
	Message string
	Path    []string
	Scopes  []string
	SSO     string
	Hint    string
	raw     []gqlError
}

func (e *GraphQLError) Error() string {
	base := fmt.Sprintf("graphql: %s", e.Message)
	if e.Type != "" {
		base = fmt.Sprintf("graphql (%s): %s", e.Type, e.Message)
	}
	if e.Hint != "" {
		return base + "; " + e.Hint
	}
	return base
}

type VisibilityError struct {
	Org    string
	Reason string
	Hint   string
	Err    error
}

func (e *VisibilityError) Error() string {
	var b strings.Builder
	if e.Org != "" {
		fmt.Fprintf(&b, "incomplete organisation visibility for %s: %s", e.Org, e.Reason)
	} else {
		fmt.Fprintf(&b, "incomplete organisation visibility: %s", e.Reason)
	}
	if e.Hint != "" {
		fmt.Fprintf(&b, "; %s", e.Hint)
	}
	if e.Err != nil {
		fmt.Fprintf(&b, ": %v", e.Err)
	}
	return b.String()
}

func (e *VisibilityError) Unwrap() error { return e.Err }

type gqlError struct {
	Type    string `json:"type"`
	Message string `json:"message"`
	Path    []any  `json:"path"`
}

func (e gqlError) pathStrings() []string {
	if len(e.Path) == 0 {
		return nil
	}
	out := make([]string, len(e.Path))
	for i, part := range e.Path {
		out[i] = fmt.Sprint(part)
	}
	return out
}

// gqlField distinguishes an omitted JSON key (used by minimal test fixtures)
// from an explicit JSON null returned by GitHub when a field is unreadable.
type gqlField[T any] struct {
	Present bool
	Null    bool
	Value   T
}

func (f *gqlField[T]) UnmarshalJSON(data []byte) error {
	f.Present = true
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		f.Null = true
		return nil
	}
	return json.Unmarshal(data, &f.Value)
}

func parseScopes(header string) []string {
	return strings.Fields(strings.ReplaceAll(header, ",", " "))
}

func hasScope(scopes []string, want string) bool {
	for _, s := range scopes {
		if scopeImplies(s, want) {
			return true
		}
	}
	return false
}

func scopeImplies(have, want string) bool {
	if have == want {
		return true
	}
	switch have {
	case "admin:org":
		return want == "write:org" || want == "read:org"
	case "write:org":
		return want == "read:org"
	case "repo":
		return want == "public_repo" || want == "repo:status" || want == "repo_deployment"
	default:
		return false
	}
}

func satisfiesAnyScope(have, accepted []string) bool {
	for _, want := range accepted {
		if hasScope(have, want) {
			return true
		}
	}
	return false
}

func parseSSO(header string) (kind, authURL string) {
	parts := strings.Split(header, ";")
	if len(parts) > 0 {
		kind = strings.ToLower(strings.TrimSpace(parts[0]))
	}
	for _, part := range parts[1:] {
		part = strings.TrimSpace(part)
		if val, ok := strings.CutPrefix(part, "url="); ok {
			val = strings.TrimSpace(val)
			if strings.HasPrefix(val, "https://") && !strings.ContainsAny(val, " \t\r\n") {
				authURL = val
			}
		}
	}
	return kind, authURL
}

func ssoHint(kind, authURL string) string {
	if authURL != "" {
		return fmt.Sprintf("authorise this token for organisation SAML SSO at %s", authURL)
	}
	if kind == "partial-results" {
		return "GitHub withheld SAML-protected organisation data; authorise this token for organisation SAML SSO in GitHub settings"
	}
	return "authorise this token for organisation SAML SSO in GitHub settings"
}

func mentionsSAML(text string) bool {
	lower := strings.ToLower(text)
	return strings.Contains(lower, "saml enforcement") || strings.Contains(lower, "protected by organization saml")
}

func mentionsIPAllowList(text string) bool {
	return strings.Contains(strings.ToLower(text), "ip allow list")
}

func statusError(method, path string, status int, header http.Header, data []byte) *StatusError {
	msg := message(data)
	scopes := parseScopes(header.Get("X-OAuth-Scopes"))
	accepted := parseScopes(header.Get("X-Accepted-OAuth-Scopes"))
	sso := strings.TrimSpace(header.Get("X-GitHub-SSO"))

	err := &StatusError{
		Method:         method,
		Path:           path,
		Status:         status,
		Message:        msg,
		Scopes:         scopes,
		AcceptedScopes: accepted,
		SSO:            sso,
	}
	err.Hint = statusHint(method, path, status, msg, scopes, accepted, sso)
	return err
}

func statusHint(method, path string, status int, msg string, scopes, accepted []string, sso string) string {
	if status == http.StatusUnauthorized {
		return "authentication failed: check that GITHUB_TOKEN is valid and not expired or revoked"
	}
	if sso != "" || mentionsSAML(msg) {
		kind, authURL := parseSSO(sso)
		return ssoHint(kind, authURL)
	}
	if mentionsIPAllowList(msg) {
		return "request blocked by the organisation IP allow list; run from an allowed IP address or runner"
	}
	if status != http.StatusForbidden && status != http.StatusNotFound {
		return ""
	}

	var hints []string
	if len(scopes) > 0 && len(accepted) > 0 && !satisfiesAnyScope(scopes, accepted) {
		hints = append(hints, fmt.Sprintf("token scopes [%s] do not satisfy accepted scopes [%s]", strings.Join(scopes, ", "), strings.Join(accepted, ", ")))
	}
	if endpoint := endpointPermissionHint(method, path, status); endpoint != "" {
		hints = append(hints, endpoint)
	}
	return strings.Join(hints, "; ")
}

func endpointPermissionHint(method, path string, status int) string {
	clean := strings.SplitN(path, "?", 2)[0]
	parts := strings.Split(strings.Trim(clean, "/"), "/")
	if len(parts) == 0 {
		return ""
	}

	switch parts[0] {
	case "graphql":
		return orgReadHint
	case "rate_limit":
		return "cannot read GitHub rate limit status; verify GITHUB_TOKEN"
	case "orgs":
		return orgEndpointHint(method, parts, status)
	case "repos":
		return repoEndpointHint(method, parts, status)
	default:
		return ""
	}
}

func orgEndpointHint(method string, parts []string, status int) string {
	if len(parts) < 2 {
		return ""
	}
	if len(parts) == 2 {
		if status == http.StatusNotFound {
			return "check that the organisation name is correct and this token has access to it"
		}
		return orgReadHint
	}
	switch parts[2] {
	case "invitations":
		if method == http.MethodGet {
			return "reading organisation invitations requires an organisation owner token with read:org (classic tokens) or Organisation Members: Read (GitHub Apps / fine-grained tokens)"
		}
		return "sending organisation invitations requires an organisation owner token with admin:org (classic tokens) or Organisation Members: Read and write (GitHub Apps / fine-grained tokens)"
	case "organization-roles":
		if method == http.MethodGet {
			return roleReadHint
		}
		return "managing organisation role assignments requires an organisation owner token with admin:org (classic tokens) or Organisation Members: Read and write (GitHub Apps / fine-grained tokens)"
	case "teams":
		if len(parts) >= 5 && parts[4] == "repos" {
			return "changing team repository access requires admin:org and repo (classic tokens) or Organisation Members: Read and write and Repository Administration: Read and write (GitHub Apps / fine-grained tokens)"
		}
		return "managing teams requires admin:org (classic tokens) or Organisation Members: Read and write (GitHub Apps / fine-grained tokens)"
	case "memberships", "outside_collaborators":
		return "managing organisation membership requires an organisation owner token with admin:org (classic tokens) or Organisation Members: Read and write (GitHub Apps / fine-grained tokens)"
	default:
		return ""
	}
}

func repoEndpointHint(method string, parts []string, status int) string {
	if len(parts) < 3 {
		return ""
	}
	if len(parts) == 3 {
		if status == http.StatusNotFound {
			return ""
		}
		return "reading repository metadata requires repo (classic tokens) or Repository Metadata: Read on All repositories (GitHub Apps / fine-grained tokens)"
	}
	switch parts[3] {
	case "invitations":
		if method == http.MethodGet {
			return "reading repository invitations requires repository admin or organisation owner access with repo (classic tokens) or Repository Administration: Read on All repositories (GitHub Apps / fine-grained tokens)"
		}
		return "cancelling repository invitations requires repository admin or organisation owner access with repo (classic tokens) or Repository Administration: Read and write (GitHub Apps / fine-grained tokens)"
	case "collaborators":
		return "managing repository collaborators requires repository admin or organisation owner access with repo (classic tokens) or Repository Administration: Read and write (GitHub Apps / fine-grained tokens)"
	default:
		return ""
	}
}

func graphqlError(header http.Header, errs []gqlError) *GraphQLError {
	first := errs[0]
	scopes := parseScopes(header.Get("X-OAuth-Scopes"))
	sso := strings.TrimSpace(header.Get("X-GitHub-SSO"))
	path := first.pathStrings()

	err := &GraphQLError{
		Type:    first.Type,
		Message: first.Message,
		Path:    path,
		Scopes:  scopes,
		SSO:     sso,
	}
	err.Hint = graphqlHint(first.Type, first.Message, path, scopes, sso)
	return err
}

func graphqlHint(errType, msg string, path, scopes []string, sso string) string {
	if sso != "" || mentionsSAML(msg) {
		kind, authURL := parseSSO(sso)
		return ssoHint(kind, authURL)
	}
	if mentionsIPAllowList(msg) {
		return "request blocked by the organisation IP allow list; run from an allowed IP address or runner"
	}
	lower := strings.ToLower(msg)
	switch {
	case errType == "NOT_FOUND" || strings.Contains(lower, "could not resolve to an organization"):
		return "check that the organisation exists and this token has access to it"
	case errType == "INSUFFICIENT_SCOPES" || strings.Contains(lower, "required scopes"):
		if len(scopes) > 0 {
			return fmt.Sprintf("token scopes [%s] are insufficient; %s", strings.Join(scopes, ", "), orgReadHint)
		}
		return orgReadHint
	case errType == "FORBIDDEN" || strings.Contains(lower, "not accessible by integration") || strings.Contains(lower, "not accessible by personal access token"):
		for i := len(path) - 1; i >= 0; i-- {
			switch path[i] {
			case "collaborators":
				return "reading repository collaborators requires repository admin or organisation owner access with repo (classic tokens) or Repository Administration: Read and Metadata: Read on All repositories (GitHub Apps / fine-grained tokens)"
			case "repositories":
				return repoVisibilityHint
			case "membersWithRole", "teams":
				return "reading organisation members and teams requires read:org (classic tokens) or Organisation Members: Read (GitHub Apps / fine-grained tokens)"
			}
		}
		return orgReadHint
	default:
		return ""
	}
}

func isPermissionSourcesDenial(errs []gqlError) bool {
	if len(errs) == 0 {
		return false
	}
	for _, e := range errs {
		msgMatch := strings.Contains(e.Message, "permissionSources") && strings.Contains(e.Message, "admin:org")
		path := e.pathStrings()
		pathMatch := (e.Type == "FORBIDDEN" || e.Type == "INSUFFICIENT_SCOPES") && len(path) > 0 && path[len(path)-1] == "permissionSources"
		if !msgMatch && !pathMatch {
			return false
		}
	}
	return true
}

func checkClassicScopes(org string, header http.Header) ([]string, error) {
	scopes := parseScopes(header.Get("X-OAuth-Scopes"))
	hasOAuthHeader := len(header.Values("X-OAuth-Scopes")) > 0
	hasAccepted := strings.TrimSpace(header.Get("X-Accepted-OAuth-Scopes")) != ""
	if len(scopes) == 0 {
		if hasOAuthHeader && hasAccepted {
			return nil, &VisibilityError{
				Org:    org,
				Reason: "classic token has no OAuth scopes (missing read:org and repo)",
				Hint:   "grant read:org and repo to read all organisation members, teams and private repositories (admin:org is only needed for organisation roles, direct collaborator verification, and organisation writes)",
			}
		}
		return nil, nil
	}
	var missing []string
	if !hasScope(scopes, "read:org") {
		missing = append(missing, "read:org")
	}
	if !hasScope(scopes, "repo") {
		missing = append(missing, "repo")
	}
	if len(missing) == 0 {
		return scopes, nil
	}
	return scopes, &VisibilityError{
		Org:    org,
		Reason: fmt.Sprintf("classic token scopes [%s] are missing %s", strings.Join(scopes, ", "), strings.Join(missing, " and ")),
		Hint:   "grant read:org and repo to read all organisation members, teams and private repositories (admin:org is only needed for organisation roles, direct collaborator verification, and organisation writes)",
	}
}
