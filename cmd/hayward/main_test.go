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
	if err := run(ctx, []string{"validate"}, io.Discard); err != nil || requests != 0 {
		t.Fatalf("offline validation: %v, %d requests", err, requests)
	}
	t.Setenv("GITHUB_TOKEN", "fake")
	var output strings.Builder
	beforeRequests := requests
	if err := run(ctx, []string{"import", "--org", "acme"}, &output); err == nil || !strings.Contains(err.Error(), "already exists") || requests != beforeRequests || output.Len() != 0 {
		t.Fatalf("expected existing-file refusal without network requests: err=%v, requests=%d->%d, out=%q", err, beforeRequests, requests, output.String())
	}
	if err := run(ctx, []string{"import", "--org", "acme", "--output", "missing/export.yaml"}, &output); err == nil || requests != beforeRequests || output.Len() != 0 {
		t.Fatalf("expected missing-dir refusal without network requests: err=%v, requests=%d->%d, out=%q", err, beforeRequests, requests, output.String())
	}
	if err := run(ctx, []string{"import", "--org", "acme", "--output", "export.yaml"}, &output); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(output.String()) != "Wrote export.yaml" {
		t.Fatalf("unexpected import confirmation: %q", output.String())
	}
	if err := run(ctx, []string{"plan", "--config", "export.yaml", "--strict"}, io.Discard); err != nil || writes != 0 {
		data, _ := os.ReadFile("export.yaml")
		t.Fatalf("import did not round trip: %v, %d writes, %s", err, writes, string(data))
	}
	output.Reset()
	if err := run(ctx, []string{"import", "--org", "acme", "--output", "-"}, &output); err != nil {
		t.Fatal(err)
	}
	exportedFile, err := os.ReadFile("export.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if output.String() != string(exportedFile) {
		t.Fatalf("stdout import differed from file import:\nstdout:\n%s\nfile:\n%s", output.String(), string(exportedFile))
	}
	if roleReads != 0 {
		t.Fatal("ordinary import or preview requested roles")
	}
	output.Reset()
	if err := run(ctx, []string{"import", "--org", "acme", "--include-roles", "--output", "roles.yaml"}, &output); err == nil || roleReads == 0 || output.Len() != 0 {
		t.Fatalf("expected role failure without YAML: %v", err)
	}
	if _, err := os.Stat("roles.yaml"); !os.IsNotExist(err) {
		t.Fatalf("failed import created roles.yaml: %v", err)
	}
	for _, tc := range []struct {
		args   string
		fail   bool
		writes int
	}{
		{"plan", false, 0},
		{"plan --strict", true, 0},
		{"plan extra", true, 0},
		{"--apply", true, 0},
		{"--validate", true, 0},
		{"--import --org acme", true, 0},
		{"--strict", true, 0},
		{"--baseline", true, 0},
		{"--output export.yaml", true, 0},
		{"unknown", true, 0},
		{"plan --verify", true, 0},
		{"plan --expect-review-id sha256:abc", true, 0},
		{"plan --enforce-offboarding", true, 0},
		{"apply --strict", true, 0},
		{"apply --enforce-offboarding", true, 0},
		{"apply --expect-review-id=", true, 0},
		{"validate --json", true, 0},
		{"validate --strict", true, 0},
		{"import", true, 0},
		{"import --org acme --output=", true, 0},
		{"import --org acme --json", true, 0},
		{"plan --max-changes 0", true, 0},
		{"apply --max-changes 0", true, 0},
		{"apply --max-changes 1", false, 1},
	} {
		var out strings.Builder
		err := run(ctx, strings.Fields(tc.args), &out)
		if (err != nil) != tc.fail || writes != tc.writes {
			t.Fatalf("%q: %v, writes %d, out %q", tc.args, err, writes, out.String())
		}
	}
}

func TestCLIBareAndCommandHelp(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("GITHUB_TOKEN", "")
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	http.DefaultTransport = checkedTransport(t, func(r *http.Request) (*http.Response, error) {
		return nil, fmt.Errorf("unexpected network request %s %s", r.Method, r.URL)
	})

	for _, args := range [][]string{nil, {"--help"}, {"-h"}} {
		var out strings.Builder
		if err := run(context.Background(), args, &out); err != nil {
			t.Fatalf("%v failed: %v", args, err)
		}
		text := out.String()
		for _, want := range []string{"Usage: hayward <command> [flags]", "plan", "apply", "validate", "import", "audit", "version", "--version"} {
			if !strings.Contains(text, want) {
				t.Errorf("%v help missing %q:\n%s", args, want, text)
			}
		}
	}

	for _, tc := range []struct {
		cmd    string
		want   []string
		forbid []string
	}{
		{"plan", []string{"Usage: hayward plan [flags]", "-strict", "-max-changes", "-json"}, []string{"-verify", "-expect-review-id", "-enforce-offboarding", "-org"}},
		{"apply", []string{"Usage: hayward apply [flags]", "-verify", "-enforce-offboarding", "-expect-review-id", "-json"}, []string{"-strict", "-org", "-output"}},
		{"validate", []string{"Usage: hayward validate [flags]", "-config", "-no-color"}, []string{"-json", "-strict", "-verify"}},
		{"import", []string{"Usage: hayward import --org <org> [flags]", "-org", "-output", "-include-roles"}, []string{"-config", "-json", "-strict"}},
		{"audit", []string{"Usage: hayward audit (--user <login> | --repo <repo>) [flags]", "-user", "-repo", "-config", "-json"}, []string{"-strict", "-verify", "-org"}},
		{"version", []string{"Usage: hayward version"}, []string{"-config", "-json"}},
	} {
		var out strings.Builder
		if err := run(context.Background(), []string{tc.cmd, "--help"}, &out); err != nil {
			t.Fatalf("%s --help failed: %v", tc.cmd, err)
		}
		text := out.String()
		for _, want := range tc.want {
			if !strings.Contains(text, want) {
				t.Errorf("%s --help missing %q:\n%s", tc.cmd, want, text)
			}
		}
		for _, forbid := range tc.forbid {
			if strings.Contains(text, forbid) {
				t.Errorf("%s --help unexpectedly included %q:\n%s", tc.cmd, forbid, text)
			}
		}
	}

	for _, args := range [][]string{
		{"--apply"},
		{"--validate"},
		{"--import", "--org", "acme"},
		{"--strict"},
		{"--config", "hayward.yaml"},
		{"--"},
		{"-"},
		{"unknown"},
	} {
		var out strings.Builder
		if err := run(context.Background(), args, &out); err == nil || out.Len() != 0 {
			t.Fatalf("%v: expected error with empty stdout, got err=%v out=%q", args, err, out.String())
		}
	}
}

func TestImportDefaultFileAndNoOverwrite(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("GITHUB_TOKEN", "fake")
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	requests := 0
	http.DefaultTransport = checkedTransport(t, func(r *http.Request) (*http.Response, error) {
		requests++
		body := "{}"
		switch r.Method + " " + r.URL.Path {
		case "GET /orgs/acme":
		case "GET /orgs/acme/invitations":
			body = "[]"
		case "POST /graphql":
			body = `{"data":{"organization":{"membersWithRole":{"edges":[{"role":"ADMIN","node":{"login":"alice","databaseId":1}}]},"teams":{"nodes":[]},"repositories":{"nodes":[]}}}}`
		default:
			return nil, fmt.Errorf("unexpected request %s %s", r.Method, r.URL)
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})

	var out strings.Builder
	if err := run(context.Background(), []string{"import", "--org", "acme"}, &out); err != nil {
		t.Fatalf("default import failed: %v", err)
	}
	if strings.TrimSpace(out.String()) != "Wrote hayward.yaml" {
		t.Fatalf("unexpected stdout: %q", out.String())
	}
	first, err := os.ReadFile("hayward.yaml")
	if err != nil {
		t.Fatalf("expected hayward.yaml to be written: %v", err)
	}
	if !strings.Contains(string(first), "organization: acme") {
		t.Fatalf("unexpected imported content:\n%s", string(first))
	}

	out.Reset()
	before := requests
	if err := run(context.Background(), []string{"import", "--org", "acme"}, &out); err == nil || !strings.Contains(err.Error(), "hayward.yaml already exists") {
		t.Fatalf("expected overwrite refusal, got err=%v out=%q", err, out.String())
	}
	if requests != before || out.Len() != 0 {
		t.Fatalf("overwrite refusal should not contact GitHub or write stdout: requests=%d->%d out=%q", before, requests, out.String())
	}
	after, err := os.ReadFile("hayward.yaml")
	if err != nil || string(after) != string(first) {
		t.Fatalf("existing hayward.yaml was modified: err=%v", err)
	}
}

func TestCLISharedSafetyChecksTextAndJSON(t *testing.T) {
	sim := newSimGitHub(t, "acme")
	sim.addMember("alice", 1, true)
	sim.addMember("lee", 2, false)
	sim.addTeam("ops", "Ops", "", true, "notifications_enabled")
	sim.addRepo("api", false)
	sim.setTeamGrant("ops", "api", "admin")

	cfg := "version: 1\norganization: acme\nteams:\n  ops:\n    name: Ops\n    members: [lee]\n"
	if err := os.WriteFile("hayward.yaml", []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"plan", "--max-changes", "0"}, "--max-changes=0"},
		{[]string{"plan", "--json", "--max-changes", "0"}, "--max-changes=0"},
		{[]string{"apply", "--max-changes", "0"}, "--max-changes=0"},
		{[]string{"apply", "--json", "--max-changes", "0"}, "--max-changes=0"},
		{[]string{"apply", "--max-admin-exposures", "0"}, "--max-admin-exposures=0"},
		{[]string{"apply", "--json", "--max-admin-exposures", "0"}, "--max-admin-exposures=0"},
		{[]string{"apply", "--expect-review-id", "sha256:wrong"}, "does not match expected"},
		{[]string{"apply", "--json", "--expect-review-id", "sha256:wrong"}, "does not match expected"},
		{[]string{"apply", "--enforce-offboarding"}, "--enforce-offboarding requires --verify"},
	} {
		out, err := runCLIErr(t, tc.args...)
		if !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%v: err=%v want %q\n%s", tc.args, err, tc.want, out)
		}
	}
	if _, attempts, writes, _, _, _ := sim.snapshotLogs(); len(attempts) != 0 || len(writes) != 0 {
		t.Fatalf("safety checks allowed writes: attempts=%v writes=%v", attempts, writes)
	}
}
