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
	if !applyReport.Attempted || applyReport.Applied != 0 || applyReport.Failed != 0 || applyReport.Skipped != 1 || applyReport.Error == "" {
		t.Fatalf("unexpected budget failure report: %+v", applyReport)
	}
	if len(applyReport.Results) != 1 || applyReport.Results[0].Status != "skipped" {
		t.Fatalf("unexpected results: %+v", applyReport.Results)
	}
}
