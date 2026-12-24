package access

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jcradock/hayward/internal/config"
	"github.com/jcradock/hayward/internal/github"
)

var ansiPattern = regexp.MustCompile(`\x1b\[[0-9;]*m`)

func stripANSI(s string) string {
	return ansiPattern.ReplaceAllString(s, "")
}

func TestOpStringUnique(t *testing.T) {
	ops := []Op{
		CreateTeam,
		UpdateTeam,
		RemoveMember,
		ConvertMember,
		SetMemberRole,
		Invite,
		SetTeamMember,
		RemoveTeamMember,
		AddTeamRole,
		RemoveTeamRole,
		AddUserRole,
		RemoveUserRole,
		SetTeamRepo,
		RemoveTeamRepo,
		SetCollaborator,
		RemoveCollaborator,
		CancelRepoInvitation,
		DeleteTeam,
	}
	seen := map[string]Op{}
	for _, op := range ops {
		name := op.String()
		if name == "" || name == "unknown" {
			t.Fatalf("op %d got %q", op, name)
		}
		if prev, dup := seen[name]; dup {
			t.Fatalf("duplicate op string %q for %d and %d", name, prev, op)
		}
		seen[name] = op
	}
	if got := Op(999).String(); got != "unknown" {
		t.Fatalf("unknown op = %q", got)
	}
}

func TestClassify(t *testing.T) {
	tests := []struct {
		name      string
		change    Change
		wantKind  ChangeKind
		wantRisky bool
	}{
		{"create team", Change{Op: CreateTeam, Team: "core", Text: "create team core"}, KindAddition, false},
		{"update team", Change{Op: UpdateTeam, Team: "core", Text: "update team core: description"}, KindModification, false},
		{"remove org member", Change{Op: RemoveMember, User: "eve", Removal: true, Text: "remove eve from the organisation"}, KindRemoval, true},
		{"cancel org invitation", Change{Op: RemoveMember, User: "eve", Removal: true, Text: "cancel the invitation for eve"}, KindRemoval, false},
		{"convert member", Change{Op: ConvertMember, User: "guest", Removal: true, Text: "make guest an outside collaborator instead of a member"}, KindRemoval, true},
		{"promote org admin", Change{Op: SetMemberRole, User: "ann", Permission: "admin", Text: "make ann an admin (was a member)"}, KindModification, true},
		{"demote org admin", Change{Op: SetMemberRole, User: "boss", Permission: "member", Text: "make boss a member (was an admin)"}, KindModification, true},
		{"invite member", Change{Op: Invite, User: "new", Permission: "direct_member", Text: "invite new as a member"}, KindAddition, false},
		{"invite admin", Change{Op: Invite, User: "new", Permission: "admin", Text: "invite new as an admin"}, KindAddition, true},
		{"add team member", Change{Op: SetTeamMember, Team: "core", User: "ann", Permission: "member", Text: "add ann to team core"}, KindAddition, false},
		{"change team role", Change{Op: SetTeamMember, Team: "core", User: "ann", Permission: "maintainer", Text: "make ann a maintainer of team core"}, KindModification, false},
		{"remove team member", Change{Op: RemoveTeamMember, Team: "core", User: "ann", Removal: true, Text: "remove ann from team core"}, KindRemoval, false},
		{"add team org role", Change{Op: AddTeamRole, Team: "core", Permission: "security", Text: "give team core the organisation role security"}, KindAddition, true},
		{"remove team org role", Change{Op: RemoveTeamRole, Team: "core", Permission: "security", Removal: true, Text: "take the organisation role security from team core"}, KindRemoval, false},
		{"add user org role", Change{Op: AddUserRole, User: "ann", Permission: "security", Text: "give user ann the organisation role security"}, KindAddition, true},
		{"remove user org role", Change{Op: RemoveUserRole, User: "ann", Permission: "security", Removal: true, Text: "take the organisation role security from user ann"}, KindRemoval, false},
		{"grant team repo push", Change{Op: SetTeamRepo, Team: "core", Repo: "app", Permission: "push", Text: "give team core push on app"}, KindAddition, false},
		{"grant team repo admin", Change{Op: SetTeamRepo, Team: "core", Repo: "app", Permission: "admin", Text: "give team core admin on app"}, KindAddition, true},
		{"update team repo push", Change{Op: SetTeamRepo, Team: "core", Repo: "app", Permission: "push", Text: "give team core push on app (was admin)"}, KindModification, false},
		{"update team repo admin", Change{Op: SetTeamRepo, Team: "core", Repo: "app", Permission: "admin", Text: "give team core admin on app (was push)"}, KindModification, true},
		{"remove team repo", Change{Op: RemoveTeamRepo, Team: "core", Repo: "app", Removal: true, Text: "take push on app from team core"}, KindRemoval, false},
		{"grant collaborator pull", Change{Op: SetCollaborator, User: "guest", Repo: "app", Permission: "pull", Text: "give collaborator guest pull on app"}, KindAddition, false},
		{"grant collaborator admin", Change{Op: SetCollaborator, User: "guest", Repo: "app", Permission: "admin", Text: "give collaborator guest admin on app"}, KindAddition, true},
		{"update collaborator pull", Change{Op: SetCollaborator, User: "guest", Repo: "app", Permission: "pull", Text: "give collaborator guest pull on app (was push)"}, KindModification, false},
		{"update collaborator admin", Change{Op: SetCollaborator, User: "guest", Repo: "app", Permission: "admin", Text: "give collaborator guest admin on app (was push)"}, KindModification, true},
		{"remove collaborator", Change{Op: RemoveCollaborator, User: "guest", Repo: "app", Removal: true, Text: "take direct access to app from guest, who has pull"}, KindRemoval, false},
		{"cancel repo invite", Change{Op: CancelRepoInvitation, User: "zed", Repo: "app", Removal: true, Text: "cancel the invitation for zed to app"}, KindRemoval, false},
		{"delete team", Change{Op: DeleteTeam, Team: "old", Removal: true, Text: "delete team old"}, KindRemoval, true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Classify(tc.change)
			if got.Kind != tc.wantKind {
				t.Errorf("Kind = %q, want %q", got.Kind, tc.wantKind)
			}
			if got.Risky != tc.wantRisky {
				t.Errorf("Risky = %v, want %v (reason=%q)", got.Risky, tc.wantRisky, got.RiskReason)
			}
			if got.Risky && got.RiskReason == "" {
				t.Error("Risky change must include a non-empty RiskReason")
			}
			if !got.Risky && got.RiskReason != "" {
				t.Errorf("non-risky change had RiskReason %q", got.RiskReason)
			}
		})
	}
}

func mixedPlan() *Plan {
	head, live := declared(), matching()
	head.Teams["platform"] = config.Team{Name: "Platform", Parent: "engineering"}
	head.Repos["app"].Teams["core"] = "admin"
	live.Members["eve"] = github.Member{Login: "eve", ID: 9}
	live.Teams["old"] = &github.Team{Slug: "old", Repos: map[string]string{}}
	head.Repos["gone"] = config.Repo{Name: "gone"}
	live.Repos["side"] = &github.Repo{Name: "side", Direct: map[string]github.DirectAccess{"zed": {Login: "zed", Permission: "pull"}}}
	return Build(head, live)
}

func TestSummarizeAndRenderAccessible(t *testing.T) {
	plan := mixedPlan()
	s := plan.Summarize()
	if s.InSync {
		t.Fatal("expected mixed plan not to be in sync")
	}
	if s.TotalChanges != 4 || s.Additions != 1 || s.Modifications != 1 || s.Removals != 2 || s.Risky != 3 {
		t.Fatalf("unexpected summary: %+v", s)
	}
	if s.Removals != plan.Removals() {
		t.Fatalf("Summary.Removals (%d) != Plan.Removals (%d)", s.Removals, plan.Removals())
	}
	if s.Blocked != 1 || s.Undeclared != 1 {
		t.Fatalf("unexpected findings counts: %+v", s)
	}

	var plain, colored strings.Builder
	limits := Limits{Changes: 25, Removals: 10}
	plan.RenderWithOptions(&plain, RenderOptions{All: false, Limits: limits, Color: false})
	plan.RenderWithOptions(&colored, RenderOptions{All: false, Limits: limits, Color: true})

	plainText := plain.String()
	coloredText := colored.String()

	if strings.Contains(plainText, "\x1b") {
		t.Fatalf("plain output contains ANSI escapes:\n%q", plainText)
	}
	if !strings.Contains(coloredText, "\x1b[") {
		t.Fatalf("colored output missing ANSI escapes:\n%s", coloredText)
	}
	if stripANSI(coloredText) != plainText {
		t.Fatalf("stripped colored output differs from plain:\n--- colored ---\n%s\n--- plain ---\n%s", stripANSI(coloredText), plainText)
	}

	for _, want := range []string{
		"CHANGE (4: +1 add, ~1 modify, -2 remove; 3 risky)",
		"  + create team platform",
		"  ~ give team core admin on app (was push) [risky: grants repository admin]",
		"  - remove eve from the organisation [risky: removes organisation member]",
		"  - delete team old [risky: deletes team and all its access]",
		"SUMMARY",
		"  Changes: 4 total (1 addition, 1 modification, 2 removals; 3 risky)",
		"  Other: 1 blocked, 1 undeclared",
		"  Review the 3 risky changes marked [risky: ...] before applying.",
	} {
		if !strings.Contains(plainText, want) {
			t.Errorf("missing %q in:\n%s", want, plainText)
		}
	}
}

func TestRenderInSync(t *testing.T) {
	plan := Build(declared(), matching())
	var plain, colored strings.Builder
	plan.RenderWithOptions(&plain, RenderOptions{Limits: Limits{Changes: 25, Removals: 10}})
	plan.RenderWithOptions(&colored, RenderOptions{Limits: Limits{Changes: 25, Removals: 10}, Color: true})
	if !strings.Contains(plain.String(), "GitHub matches the configuration.") {
		t.Fatalf("unexpected in-sync output:\n%s", plain.String())
	}
	if strings.Contains(plain.String(), "SUMMARY") {
		t.Fatalf("in-sync output should stay concise:\n%s", plain.String())
	}
	if stripANSI(colored.String()) != plain.String() {
		t.Fatalf("stripped colored in-sync differs from plain")
	}
}

func TestColorEnabled(t *testing.T) {
	env := func(m map[string]string) func(string) string {
		return func(k string) string { return m[k] }
	}
	tty := func(io.Writer) bool { return true }
	nonTTY := func(io.Writer) bool { return false }

	if !colorEnabled(io.Discard, false, env(nil), tty) {
		t.Error("expected colour enabled for interactive terminal")
	}
	if colorEnabled(io.Discard, true, env(nil), tty) {
		t.Error("expected --no-color to disable colour")
	}
	if colorEnabled(io.Discard, false, env(map[string]string{"NO_COLOR": "1"}), tty) {
		t.Error("expected NO_COLOR=1 to disable colour")
	}
	if colorEnabled(io.Discard, false, env(map[string]string{"NO_COLOR": "0"}), tty) {
		t.Error("expected any non-empty NO_COLOR to disable colour")
	}
	if !colorEnabled(io.Discard, false, env(map[string]string{"NO_COLOR": ""}), tty) {
		t.Error("expected empty NO_COLOR to keep colour enabled on TTY")
	}
	if colorEnabled(io.Discard, false, env(map[string]string{"TERM": "dumb"}), tty) {
		t.Error("expected TERM=dumb to disable colour")
	}
	if colorEnabled(io.Discard, false, env(nil), nonTTY) {
		t.Error("expected non-TTY to disable colour")
	}

	if IsTerminal(&strings.Builder{}) {
		t.Error("strings.Builder must not be detected as a terminal")
	}
	f, err := os.CreateTemp(t.TempDir(), "file")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if IsTerminal(f) {
		t.Error("regular file must not be detected as a terminal")
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if IsTerminal(w) {
		t.Error("pipe must not be detected as a terminal")
	}
	if devNull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0); err == nil {
		defer devNull.Close()
		if IsTerminal(devNull) {
			t.Error("/dev/null must not be detected as a terminal")
		}
	}
}

func TestStyleApplyWriter(t *testing.T) {
	var raw strings.Builder
	if StyleApplyWriter(&raw, false) != &raw {
		t.Fatal("plain StyleApplyWriter should return original writer")
	}
	var out strings.Builder
	w := StyleApplyWriter(&out, true)
	// Split across writes to verify line buffering.
	if _, err := io.WriteString(w, "  done: create "); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(w, "team core\n  failed: delete team old\n"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "\x1b[32mdone:\x1b[0m") {
		t.Fatalf("missing green done prefix: %q", out.String())
	}
	if !strings.Contains(out.String(), "\x1b[1;31mfailed:\x1b[0m") {
		t.Fatalf("missing bold red failed prefix: %q", out.String())
	}
	wantPlain := "  done: create team core\n  failed: delete team old\n"
	if stripANSI(out.String()) != wantPlain {
		t.Fatalf("stripped = %q, want %q", stripANSI(out.String()), wantPlain)
	}
}

func TestBuildAndWriteJSONReport(t *testing.T) {
	inSync := Build(declared(), matching())
	var buf bytes.Buffer
	report := BuildJSONReport(inSync, JSONOptions{Limits: Limits{Changes: 25, Removals: 10}}, nil, nil)
	if err := WriteJSONReport(&buf, report); err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(buf.Bytes(), &raw); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, buf.String())
	}
	if _, hasApply := raw["apply"]; hasApply {
		t.Fatalf("preview JSON should omit apply field:\n%s", buf.String())
	}
	for _, arrayField := range []string{"changes", "blocked", "renamed", "waiting", "undeclared"} {
		if raw[arrayField] == nil {
			t.Errorf("%s must be [] rather than null", arrayField)
		}
	}
	if report.SchemaVersion != JSONSchemaVersion || report.Mode != "preview" || !report.DryRun || !report.OK || !report.Summary.InSync {
		t.Fatalf("unexpected report header: %+v", report)
	}

	// Deterministic encoding for a mixed plan.
	plan := mixedPlan()
	r1 := BuildJSONReport(plan, JSONOptions{Limits: Limits{Changes: 2, Removals: 1}}, nil, Limits{Changes: 2, Removals: 1}.Check(plan))
	var b1, b2 bytes.Buffer
	if err := WriteJSONReport(&b1, r1); err != nil {
		t.Fatal(err)
	}
	if err := WriteJSONReport(&b2, r1); err != nil {
		t.Fatal(err)
	}
	if b1.String() != b2.String() {
		t.Fatal("JSON report encoding is not deterministic")
	}
	if !r1.Limits.Exceeded || r1.OK || r1.Error == "" {
		t.Fatalf("expected exceeded limit error in report: %+v", r1)
	}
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
