package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/jcradock/hayward/internal/access"
)

func TestFormatVersion(t *testing.T) {
	got := formatVersion("dev", "unknown", nil)
	if !strings.HasPrefix(got, "hayward dev (commit unknown, ") || !strings.Contains(got, runtime.Version()) || !strings.Contains(got, runtime.GOOS+"/"+runtime.GOARCH) {
		t.Fatalf("unexpected default version: %q", got)
	}

	info := &debug.BuildInfo{
		GoVersion: "go1.27.5",
		Main:      debug.Module{Version: "v0.3.0"},
		Settings: []debug.BuildSetting{
			{Key: "GOOS", Value: "linux"},
			{Key: "GOARCH", Value: "amd64"},
			{Key: "vcs.revision", Value: "1234567890abcdef"},
			{Key: "vcs.time", Value: "2026-12-23T10:00:00Z"},
			{Key: "vcs.modified", Value: "true"},
		},
	}

	fromInfo := formatVersion("dev", "unknown", info)
	wantInfo := "hayward v0.3.0 (commit 1234567890abcdef-dirty, committed 2026-12-23T10:00:00Z, go1.27.5, linux/amd64)"
	if fromInfo != wantInfo {
		t.Fatalf("fromInfo = %q, want %q", fromInfo, wantInfo)
	}

	injected := formatVersion("v1.2.3", "deadbeef", info)
	wantInjected := "hayward v1.2.3 (commit deadbeef, committed 2026-12-23T10:00:00Z, go1.27.5, linux/amd64)"
	if injected != wantInjected {
		t.Fatalf("injected = %q, want %q", injected, wantInjected)
	}
}

func TestCLIVersionOfflineAndLdflags(t *testing.T) {
	// Works in an empty directory without config or GITHUB_TOKEN.
	t.Chdir(t.TempDir())
	t.Setenv("GITHUB_TOKEN", "")
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	http.DefaultTransport = checkedTransport(t, func(r *http.Request) (*http.Response, error) {
		return nil, fmt.Errorf("unexpected network request %s %s", r.Method, r.URL)
	})

	var out strings.Builder
	if err := run(context.Background(), []string{"--version"}, &out); err != nil {
		t.Fatalf("--version failed: %v", err)
	}
	if !strings.HasPrefix(out.String(), "hayward ") || !strings.Contains(out.String(), "commit ") {
		t.Fatalf("unexpected --version output: %q", out.String())
	}

	for _, args := range [][]string{
		{"--version", "--json"},
		{"--version", "--apply"},
		{"--version", "--validate"},
		{"--version", "--output", "out.yaml"},
		{"--version", "--import", "--org", "acme"},
	} {
		out.Reset()
		err := run(context.Background(), args, &out)
		if err == nil || !strings.Contains(err.Error(), "--version cannot be combined with") || out.Len() != 0 {
			t.Fatalf("%v: err=%v, out=%q", args, err, out.String())
		}
	}
}

func TestVersionLdflagsBuild(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "hayward")
	cmd := exec.Command("go", "build", "-ldflags", "-X main.version=v9.8.7 -X main.commit=cafe1234", "-o", bin, ".")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, output)
	}
	out, err := exec.Command(bin, "--version").CombinedOutput()
	if err != nil {
		t.Fatalf("hayward --version failed: %v\n%s", err, out)
	}
	text := string(out)
	if !strings.Contains(text, "hayward v9.8.7 (commit cafe1234,") {
		t.Fatalf("expected ldflags version/commit in %q", text)
	}
}

func TestCLIJSONPreviewApplyAndErrors(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.WriteFile("hayward.yaml", []byte("version: 1\norganization: acme\nmembers:\n  alice: {role: admin}\nteams:\n  core: {name: Core}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GITHUB_TOKEN", "fake-token")
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })

	teamCreated := false
	writes := 0
	failCreate := false
	http.DefaultTransport = checkedTransport(t, func(r *http.Request) (*http.Response, error) {
		body := "{}"
		status := http.StatusOK
		switch r.Method + " " + r.URL.Path {
		case "GET /orgs/acme":
			body = `{"plan":{"name":"free"}}`
		case "GET /orgs/acme/invitations":
			body = "[]"
		case "GET /repos/acme/missing-repo":
			status = http.StatusNotFound
			body = `{"message":"Not Found"}`
		case "GET /rate_limit":
			body = `{"resources":{"core":{"remaining":100}}}`
		case "POST /graphql":
			teams := `[]`
			if teamCreated {
				teams = `[{"databaseId":9,"slug":"core","name":"Core","privacy":"VISIBLE","notificationSetting":"NOTIFICATIONS_ENABLED","members":{"edges":[]},"repositories":{"edges":[]}}]`
			}
			body = fmt.Sprintf(`{"data":{"organization":{
 "membersWithRole":{"edges":[{"role":"ADMIN","node":{"login":"alice","databaseId":1}}]},
 "teams":{"nodes":%s},
 "repositories":{"nodes":[]}
 }}}`, teams)
		case "POST /orgs/acme/teams":
			writes++
			if failCreate {
				status = http.StatusForbidden
				body = `{"message":"forbidden"}`
			} else {
				teamCreated = true
				body = `{"slug":"core","id":9}`
			}
		default:
			return nil, fmt.Errorf("unexpected request %s %s", r.Method, r.URL)
		}
		return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})

	decode := func(t *testing.T, raw string) access.JSONReport {
		t.Helper()
		if strings.Contains(raw, "\x1b") {
			t.Fatalf("JSON stdout contains ANSI escape codes: %q", raw)
		}
		var rep access.JSONReport
		dec := json.NewDecoder(strings.NewReader(raw))
		if err := dec.Decode(&rep); err != nil {
			t.Fatalf("stdout is not valid JSON: %v\n%s", err, raw)
		}
		var extra any
		if err := dec.Decode(&extra); err != io.EOF {
			t.Fatalf("stdout contained trailing content after JSON object: %v\n%s", err, raw)
		}
		return rep
	}

	// Incompatible flags with --json fail cleanly with empty stdout.
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--json", "--validate"}, "--json cannot be combined with --validate"},
		{[]string{"--json", "--import", "--org", "acme"}, "--import cannot be combined with --json"},
		{[]string{"--json", "--import"}, "--import cannot be combined with --json"},
		{[]string{"--json", "--version"}, "--version cannot be combined with --json"},
		{[]string{"--json", "--apply", "--strict"}, "incompatible flags"},
	} {
		var out strings.Builder
		err := run(context.Background(), tc.args, &out)
		if err == nil || !strings.Contains(err.Error(), tc.want) || out.Len() != 0 {
			t.Fatalf("%v: err=%v, out=%q", tc.args, err, out.String())
		}
	}

	// Preview --json succeeds with clean stdout and zero writes.
	var out strings.Builder
	if err := run(context.Background(), []string{"--json", "--no-color"}, &out); err != nil {
		t.Fatalf("preview --json failed: %v\n%s", err, out.String())
	}
	if writes != 0 {
		t.Fatalf("preview wrote %d times", writes)
	}
	rep := decode(t, out.String())
	if rep.SchemaVersion != access.JSONSchemaVersion || rep.Mode != "preview" || !rep.DryRun || !rep.OK || rep.Apply != nil {
		t.Fatalf("unexpected preview report: %+v", rep)
	}
	if rep.Summary.TotalChanges != 1 || rep.Summary.Additions != 1 || rep.Changes[0].Op != "create_team" || rep.Changes[0].Kind != access.KindAddition {
		t.Fatalf("unexpected preview changes: %+v", rep)
	}

	// Strict preview --json returns error AND writes valid JSON with ok:false.
	out.Reset()
	if err := run(context.Background(), []string{"--json", "--strict"}, &out); err == nil {
		t.Fatal("expected --strict --json to fail on drift")
	}
	rep = decode(t, out.String())
	if rep.OK || !rep.Strict || rep.Error == "" || writes != 0 {
		t.Fatalf("unexpected strict preview report: %+v, writes=%d", rep, writes)
	}

	// Exceeded limits on --apply --json makes zero writes and reports skipped apply.
	out.Reset()
	if err := run(context.Background(), []string{"--json", "--apply", "--max-changes", "0"}, &out); err == nil {
		t.Fatal("expected limit failure")
	}
	if writes != 0 {
		t.Fatalf("limit-exceeded apply wrote %d times", writes)
	}
	rep = decode(t, out.String())
	if rep.OK || !rep.Limits.Exceeded || rep.Apply == nil || rep.Apply.Attempted || rep.Apply.Skipped != 1 {
		t.Fatalf("unexpected limit-exceeded apply report: %+v", rep)
	}

	// Failed apply --json reports failed change cleanly.
	failCreate = true
	out.Reset()
	if err := run(context.Background(), []string{"--json", "--apply"}, &out); err == nil {
		t.Fatal("expected apply failure")
	}
	rep = decode(t, out.String())
	if rep.OK || rep.Mode != "apply" || rep.DryRun || rep.Apply == nil || !rep.Apply.Attempted || rep.Apply.Failed != 1 || rep.Apply.Applied != 0 {
		t.Fatalf("unexpected failed apply report: %+v", rep)
	}
	failCreate = false

	// Successful apply --json performs write and emits clean JSON.
	out.Reset()
	if err := run(context.Background(), []string{"--json", "--apply"}, &out); err != nil {
		t.Fatalf("apply --json failed: %v\n%s", err, out.String())
	}
	rep = decode(t, out.String())
	if !rep.OK || rep.Mode != "apply" || rep.DryRun || rep.Apply == nil || !rep.Apply.Attempted || rep.Apply.Applied != 1 || rep.Apply.Failed != 0 {
		t.Fatalf("unexpected apply report: %+v", rep)
	}

	// Second apply --json is in sync and makes no further writes.
	beforeWrites := writes
	out.Reset()
	if err := run(context.Background(), []string{"--json", "--apply"}, &out); err != nil {
		t.Fatalf("in-sync apply --json failed: %v\n%s", err, out.String())
	}
	if writes != beforeWrites {
		t.Fatal("in-sync apply made unexpected writes")
	}
	rep = decode(t, out.String())
	if !rep.OK || !rep.Summary.InSync || rep.Apply == nil || rep.Apply.Attempted || len(rep.Apply.Results) != 0 {
		t.Fatalf("unexpected in-sync apply report: %+v", rep)
	}

	// Blocked plan on --apply --json makes zero writes and reports blocked findings.
	if err := os.WriteFile("blocked.yaml", []byte("version: 1\norganization: acme\nmembers:\n  alice: {role: admin}\nteams:\n  core: {name: Core}\n  extra: {name: Extra}\nrepositories:\n  missing-repo: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	beforeWrites = writes
	out.Reset()
	if err := run(context.Background(), []string{"--config", "blocked.yaml", "--json", "--apply"}, &out); err == nil {
		t.Fatal("expected blocked apply --json to fail")
	}
	if writes != beforeWrites {
		t.Fatal("blocked apply made unexpected writes")
	}
	rep = decode(t, out.String())
	if rep.OK || len(rep.Blocked) != 1 || rep.Apply == nil || rep.Apply.Attempted || rep.Apply.Skipped != 1 {
		t.Fatalf("unexpected blocked apply report: %+v", rep)
	}
}

func TestCLINoColorAndSummary(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.WriteFile("hayward.yaml", []byte("version: 1\norganization: acme\nmembers:\n  alice: {role: admin}\nteams: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GITHUB_TOKEN", "fake-token")
	t.Setenv("NO_COLOR", "1")
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })

	http.DefaultTransport = checkedTransport(t, func(r *http.Request) (*http.Response, error) {
		body := "{}"
		switch r.Method + " " + r.URL.Path {
		case "GET /orgs/acme":
			body = `{"plan":{"name":"free"}}`
		case "GET /orgs/acme/invitations":
			body = "[]"
		case "POST /graphql":
			body = `{"data":{"organization":{
 "membersWithRole":{"edges":[{"role":"ADMIN","node":{"login":"alice","databaseId":1}}]},
 "teams":{"nodes":[{"databaseId":2,"slug":"legacy","name":"Legacy","privacy":"VISIBLE","notificationSetting":"NOTIFICATIONS_ENABLED","members":{"edges":[]},"repositories":{"edges":[]}}]},
 "repositories":{"nodes":[]}
 }}}`
		default:
			return nil, fmt.Errorf("unexpected request %s %s", r.Method, r.URL)
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})

	var out strings.Builder
	if err := run(context.Background(), []string{"--no-color"}, &out); err != nil {
		t.Fatalf("preview failed: %v", err)
	}
	text := out.String()
	if strings.Contains(text, "\x1b") {
		t.Fatalf("output contained ANSI escapes despite --no-color/NO_COLOR: %q", text)
	}
	for _, want := range []string{
		"- delete team legacy [risky: deletes team and all its access]",
		"SUMMARY",
		"Changes: 1 total (0 additions, 0 modifications, 1 removal; 1 risky)",
		"Review the 1 risky change marked [risky: ...] before applying.",
		"Dry run. Use --apply to make changes.",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
}
