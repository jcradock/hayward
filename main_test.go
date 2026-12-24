package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
)

type fakeTransport func(*http.Request) (*http.Response, error)

func (f fakeTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCLI(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.WriteFile("hayward.yaml", []byte("version: 1\norganization: acme\nteams: {core: {name: Core}}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	writes, requests, roleReads := 0, 0, 0
	http.DefaultTransport = checkedTransport(t, func(r *http.Request) (*http.Response, error) {
		requests++
		body := "{}"
		switch r.Method + " " + r.URL.Path {
		case "GET /orgs/acme":
		case "GET /orgs/acme/organization-roles":
			roleReads++
			return &http.Response{StatusCode: 404, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("{}"))}, nil
		case "GET /orgs/acme/invitations":
			body = "[]"
		case "POST /graphql":
			body = `{"data":{"organization":{"membersWithRole":{"edges":[{"role":"ADMIN","node":{"login":"alice","databaseId":1}}]},"teams":{"nodes":[]},"repositories":{"nodes":[]}}}}`
		case "GET /rate_limit":
			body = `{"resources":{"core":{"remaining":10}}}`
		case "POST /orgs/acme/teams":
			writes++
			body = `{"slug":"core","id":9}`
		default:
			return nil, fmt.Errorf("unexpected request %s %s", r.Method, r.URL)
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	ctx := context.Background()
	t.Setenv("GITHUB_TOKEN", "")
	if err := run(ctx, []string{"--validate"}, io.Discard); err != nil || requests != 0 {
		t.Fatalf("offline validation: %v, %d requests", err, requests)
	}
	t.Setenv("GITHUB_TOKEN", "fake")
	var output strings.Builder
	if err := run(ctx, []string{"--import", "--org", "acme"}, &output); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("export.yaml", []byte(output.String()), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run(ctx, []string{"--config", "export.yaml", "--strict"}, io.Discard); err != nil || writes != 0 {
		t.Fatalf("import did not round trip: %v, %d writes, %s", err, writes, output.String())
	}
	if roleReads != 0 {
		t.Fatal("ordinary import or preview requested roles")
	}
	output.Reset()
	if err := run(ctx, []string{"--import", "--org", "acme", "--include-roles"}, &output); err == nil || roleReads == 0 || output.Len() != 0 {
		t.Fatalf("expected role failure without YAML: %v", err)
	}
	for _, tc := range []struct {
		args   string
		fail   bool
		writes int
	}{
		{"", false, 0},
		{"--strict", true, 0},
		{"apply", true, 0},
		{"--apply --validate", true, 0},
		{"--baseline", true, 0},
		{"--import", true, 0},
		{"--import --org acme --apply", true, 0},
		{"--max-changes 0", true, 0},
		{"--apply --max-changes 0", true, 0},
		{"--apply --max-changes 1", false, 1},
	} {
		err := run(ctx, strings.Fields(tc.args), io.Discard)
		if (err != nil) != tc.fail || writes != tc.writes {
			t.Fatalf("%q: %v, writes %d", tc.args, err, writes)
		}
	}
}
