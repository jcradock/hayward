package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
)

// The REST grant and GraphQL team query share one piece of mutable state.
// All requests end at this transport, including unexpected ones.
func TestCLIReconcilesTeamGrant(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("GITHUB_TOKEN", "fake-token")
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })

	grant := "WRITE"
	writes := 0
	http.DefaultTransport = fakeTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "api.github.com" || r.Header.Get("Authorization") != "Bearer fake-token" {
			t.Fatal("unexpected GitHub destination or credentials")
		}
		body := "{}"
		status := http.StatusOK
		switch r.Method + " " + r.URL.Path {
		case "GET /orgs/acme":
			body = `{"plan":{"name":"free"}}`
		case "GET /orgs/acme/invitations", "GET /repos/acme/service/invitations":
			body = "[]"
		case "GET /rate_limit":
			body = `{"resources":{"core":{"remaining":100}}}`
		case "POST /graphql":
			var payload struct {
				Query     string
				Variables struct{ Org string }
			}
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Fatal(err)
			}
			if err := checkReadQuery(payload.Query); err != nil {
				t.Fatal(err)
			}
			if payload.Variables.Org != "acme" {
				t.Fatalf("unexpected organisation %q", payload.Variables.Org)
			}
			switch {
			case strings.Contains(payload.Query, "membersWithRole("):
				body = `{"data":{"organization":{"membersWithRole":{"edges":[{"role":"ADMIN","node":{"login":"alice","databaseId":1}}]}}}}`
			case strings.Contains(payload.Query, "teams("):
				body = fmt.Sprintf(`{"data":{"organization":{"teams":{"nodes":[{
 "databaseId":2,"slug":"core","name":"Core","privacy":"VISIBLE",
 "notificationSetting":"NOTIFICATIONS_ENABLED","members":{"edges":[]},
 "repositories":{"edges":[{"permission":%q,"node":{"name":"service"}}]}
 }]}}}}`, grant)
			case strings.Contains(payload.Query, "collaborators(affiliation:DIRECT"):
				body = `{"data":{"organization":{"repositories":{"nodes":[{"name":"service","collaborators":{"edges":[]}}]}}}}`
			default:
				t.Fatalf("unexpected query %s", payload.Query)
			}
		case "PUT /orgs/acme/teams/core/repos/acme/service":
			writes++
			var update struct{ Permission string }
			if err := json.NewDecoder(r.Body).Decode(&update); err != nil {
				t.Fatal(err)
			}
			if update.Permission != "push" {
				t.Fatalf("expected REST push, got %q", update.Permission)
			}
			grant = "WRITE"
			status, body = http.StatusNoContent, ""
		default:
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		headers := make(http.Header)
		headers.Set("X-OAuth-Scopes", "read:org, repo")
		return &http.Response{StatusCode: status, Header: headers, Body: io.NopCloser(strings.NewReader(body))}, nil
	})

	cli := func(wantFailure bool, args ...string) string {
		t.Helper()
		var out strings.Builder
		err := run(t.Context(), args, &out)
		if (err != nil) != wantFailure {
			t.Fatalf("hayward %v: %v\n%s", args, err, out.String())
		}
		return out.String()
	}
	exported := cli(false, "--import", "--org", "acme")
	if !strings.Contains(exported, "core: write") {
		t.Fatalf("missing team grant:\n%s", exported)
	}
	if err := os.WriteFile("hayward.yaml", []byte(exported), 0600); err != nil {
		t.Fatal(err)
	}
	cli(false, "--strict")
	if writes != 0 {
		t.Fatal("import or preview wrote to GitHub")
	}

	// Simulate a manual elevation outside Hayward.
	grant = "ADMIN"
	if got := cli(false); !strings.Contains(got, "give team core push on service (was admin)") {
		t.Fatal(got)
	}
	cli(true, "--strict")
	if got := cli(true, "--apply", "--max-changes", "0"); !strings.Contains(got, "--max-changes=0") {
		t.Fatal(got)
	}
	if writes != 0 || grant != "ADMIN" {
		t.Fatal("preview or blocked apply modified access")
	}

	cli(false, "--apply")
	if writes != 1 || grant != "WRITE" {
		t.Fatalf("writes=%d grant=%s", writes, grant)
	}
	cli(false, "--strict")
	cli(false, "--apply")
	if writes != 1 {
		t.Fatal("a second apply repeated the write")
	}
}
