package access

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jcradock/hayward/internal/config"
	"github.com/jcradock/hayward/internal/github"
)

func TestComparePlansOperationsEffectiveAccessAndJSON(t *testing.T) {
	live := matching()
	live.Members["eve"] = github.Member{Login: "eve", ID: 9}
	live.Members["bob"] = github.Member{Login: "bob", ID: 10}
	live.Teams["ops"] = &github.Team{
		Slug: "ops", Name: "Ops", Closed: true, Notifications: "notifications_enabled",
		Members: map[string]github.TeamMember{"ann": {Login: "ann"}},
		Repos:   map[string]string{"app": "admin"},
	}
	live.Teams["legacy"] = &github.Team{
		Slug: "legacy", Name: "Legacy", Description: "Old", Closed: true, Notifications: "notifications_enabled",
		Members: map[string]github.TeamMember{},
		Repos:   map[string]string{},
	}
	live.Repos["app"].Direct["guest"] = github.DirectAccess{Login: "guest", ID: 20, Permission: "pull"}

	baseCfg := declared()
	baseCfg.Members["bob"] = config.Member{Login: "bob"}
	baseCfg.Teams["staging"] = config.Team{Name: "Staging", Privacy: "closed"}
	baseCfg.Repos["app"] = config.Repo{Name: "app", Teams: map[string]string{"core": "pull"}, Collaborators: map[string]config.Collaborator{}}
	baseCfg.Repos["gone-base"] = config.Repo{Name: "gone-base"}
	baseCfg.Repos["gone-both"] = config.Repo{Name: "gone-both"}

	headCfg := declared()
	headCfg.Members["bob"] = config.Member{Login: "bob"}
	core := headCfg.Teams["core"]
	core.Members = append(core.Members, "bob")
	headCfg.Teams["core"] = core
	headCfg.Teams["ops"] = config.Team{Name: "Ops", Members: []string{"ann"}}
	headCfg.Teams["legacy"] = config.Team{Name: "Legacy", Description: "Kept"}
	headCfg.Teams["staging"] = config.Team{Name: "Staging", Privacy: "secret"}
	headCfg.Repos["app"] = config.Repo{
		Name:          "app",
		Teams:         map[string]string{"core": "admin", "ops": "admin"},
		Collaborators: map[string]config.Collaborator{"guest": {Login: "guest", Permission: "push"}},
	}
	headCfg.Repos["gone-both"] = config.Repo{Name: "gone-both"}
	headCfg.Repos["gone-head"] = config.Repo{Name: "gone-head"}

	basePlan := Build(baseCfg, live)
	headPlan := Build(headCfg, live)
	comp := ComparePlans("base/hayward.yaml", basePlan, headPlan)

	if len(comp.Introduced)+len(comp.Changed)+len(comp.PreExisting) != len(headPlan.Changes) {
		t.Fatalf("head partition mismatch: %d+%d+%d != %d", len(comp.Introduced), len(comp.Changed), len(comp.PreExisting), len(headPlan.Changes))
	}
	if len(comp.Cancelled)+len(comp.Changed)+len(comp.PreExisting) != len(basePlan.Changes) {
		t.Fatalf("base partition mismatch: %d+%d+%d != %d", len(comp.Cancelled), len(comp.Changed), len(comp.PreExisting), len(basePlan.Changes))
	}
	if comp.Summary.BaseInSync || comp.Summary.Introduced != 1 || comp.Summary.Changed != 4 || comp.Summary.Cancelled != 1 || comp.Summary.PreExisting != 1 {
		t.Fatalf("unexpected comparison summary: %+v", comp.Summary)
	}
	if comp.Introduced[0].Op != SetTeamMember || comp.Cancelled[0].Op != DeleteTeam || comp.PreExisting[0].Op != RemoveMember {
		t.Fatalf("unexpected bucket contents: introduced=%v cancelled=%v pre=%v", comp.Introduced, comp.Cancelled, comp.PreExisting)
	}

	foundStagingDetails, foundOpReplacement := false, false
	for _, ch := range comp.Changed {
		if ch.After.Op == CreateTeam && ch.After.Team == "staging" {
			foundStagingDetails = len(ch.Details) == 1 && ch.Details[0] == "privacy closed -> secret"
		}
		if ch.Before.Op == DeleteTeam && ch.After.Op == UpdateTeam && ch.After.Team == "legacy" {
			foundOpReplacement = true
		}
	}
	if !foundStagingDetails || !foundOpReplacement {
		t.Fatalf("missing expected changed operation details: staging=%v legacy=%v changed=%+v", foundStagingDetails, foundOpReplacement, comp.Changed)
	}
	if len(comp.Blocked.Introduced) != 1 || len(comp.Blocked.PreExisting) != 1 || len(comp.Blocked.Resolved) != 1 {
		t.Fatalf("unexpected blocked comparison: %+v", comp.Blocked)
	}
	if comp.EffectiveAccess.Summary.Introduced == 0 || comp.EffectiveAccess.Summary.Changed == 0 || comp.EffectiveAccess.Summary.AdminExposures == 0 {
		t.Fatalf("expected effective access comparison counts: %+v", comp.EffectiveAccess.Summary)
	}

	var plain, colored strings.Builder
	limits := Limits{Changes: 2, Removals: 10}
	RenderComparisonWithOptions(&plain, comp, RenderOptions{Limits: limits, Color: false})
	RenderComparisonWithOptions(&colored, comp, RenderOptions{Limits: limits, Color: true})

	plainText := plain.String()
	if strings.Contains(plainText, "\x1b") || !strings.Contains(colored.String(), "\x1b[") || stripANSI(colored.String()) != plainText {
		t.Fatalf("ANSI/plain parity failed:\n--- colored ---\n%s\n--- plain ---\n%s", stripANSI(colored.String()), plainText)
	}

	for _, want := range []string{
		"acme (comparing against base/hayward.yaml)",
		"PROPOSED CONFIG CHANGES (5:",
		"base plan differed: privacy closed -> secret",
		"replaces base plan: delete team legacy",
		"replaces base plan: give team core pull on app (was push)",
		"replaces base plan: take direct access to app from guest, who has pull",
		"CANCELLED FROM BASE PLAN (1)",
		"~ delete team ops",
		"PRE-EXISTING DRIFT (1:",
		"- remove eve from the organisation [risky: removes organisation member]",
		"Apply will stop before making any changes.",
		"EFFECTIVE ACCESS (PROPOSED CONFIG)",
		"BLOCKED BY PROPOSED CONFIG (1)",
		"BLOCKED (PRE-EXISTING) (1)",
		"BLOCKERS RESOLVED FROM BASE PLAN (1)",
		"SUMMARY",
		"Proposed config: 1 introduced, 4 changed, 1 cancelled",
		"Pre-existing drift: 1 change (1 risky)",
		"Full plan: 6 total",
	} {
		if !strings.Contains(plainText, want) {
			t.Errorf("missing %q in:\n%s", want, plainText)
		}
	}

	encodeJSON := func(rep JSONReport) string {
		var buf bytes.Buffer
		if err := WriteJSONReport(&buf, rep); err != nil {
			t.Fatal(err)
		}
		return buf.String()
	}

	plainReport := BuildJSONReport(headPlan, JSONOptions{Limits: limits}, nil, nil)
	compReport := BuildJSONReport(headPlan, JSONOptions{Limits: limits, Comparison: comp}, nil, nil)
	if plainReport.ReviewID != compReport.ReviewID || compReport.BaseComparison.BaseReviewID != basePlan.ReviewID() {
		t.Fatalf("review IDs unexpected: plain=%s comp=%s base=%s", plainReport.ReviewID, compReport.ReviewID, compReport.BaseComparison.BaseReviewID)
	}
	compJSON := encodeJSON(compReport)
	if compJSON != encodeJSON(compReport) {
		t.Fatal("comparison JSON output is not deterministic")
	}

	var plainRaw, compRaw map[string]any
	if err := json.Unmarshal([]byte(encodeJSON(plainReport)), &plainRaw); err != nil {
		t.Fatal(err)
	}
	if _, exists := plainRaw["base_comparison"]; exists {
		t.Fatal("plain JSON report must omit base_comparison")
	}
	if err := json.Unmarshal([]byte(compJSON), &compRaw); err != nil {
		t.Fatal(err)
	}
	bc, ok := compRaw["base_comparison"].(map[string]any)
	if !ok {
		t.Fatalf("missing base_comparison in JSON:\n%s", compJSON)
	}
	for _, arrayField := range []string{"introduced", "changed", "cancelled", "pre_existing"} {
		if bc[arrayField] == nil {
			t.Errorf("base_comparison.%s must be [] rather than null", arrayField)
		}
	}
	for i, ch := range compReport.Changes {
		if ch.Origin == "" {
			t.Errorf("top-level change %d missing origin", i)
		}
	}
}

func TestComparePlansEdgeStatesAndBaseOnlyFindings(t *testing.T) {
	render := func(base, head *Plan, all bool) (*PlanComparison, string) {
		comp := ComparePlans("base.yaml", base, head)
		var out strings.Builder
		RenderComparisonWithOptions(&out, comp, RenderOptions{All: all, Limits: Limits{Changes: 25, Removals: 10}})
		return comp, out.String()
	}

	liveDrift := matching()
	liveDrift.Members["eve"] = github.Member{Login: "eve", ID: 9}
	codifyHead := declared()
	codifyHead.Members["eve"] = config.Member{Login: "eve"}

	liveRenamed := matching()
	annID := liveRenamed.Members["ann"].ID
	delete(liveRenamed.Members, "ann")
	liveRenamed.Members["ann-new"] = github.Member{Login: "ann-new", ID: annID}
	liveRenamed.Teams["core"].Members = map[string]github.TeamMember{"ann-new": {Login: "ann-new"}}
	baseRenamed := declared()
	baseRenamed.Members["ann"] = config.Member{Login: "ann", ID: annID}
	headRenamed := declared()
	delete(headRenamed.Members, "ann")
	headRenamed.Members["ann-new"] = config.Member{Login: "ann-new", ID: annID}
	headRenamed.Teams["core"] = config.Team{Name: "Core", Parent: "engineering", Members: []string{"ann-new"}}

	liveWaiting := matching()
	liveWaiting.Invitations = []github.Invitation{{ID: 11, Login: "newbie", Role: "direct_member", CreatedAt: time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)}}
	baseWaiting := declared()
	baseWaiting.Members["newbie"] = config.Member{Login: "newbie"}
	headWaiting := declared()
	headWaiting.Management.Members = config.Unmanaged
	headWaiting.Members = nil

	liveUndeclared := matching()
	liveUndeclared.Teams["side"] = &github.Team{Slug: "side", Name: "Side", Closed: true, Notifications: "notifications_enabled", Members: map[string]github.TeamMember{}, Repos: map[string]string{}}
	baseUndeclared := declared()
	baseUndeclared.Management.Teams = config.Partial
	headUndeclared := declared()
	headUndeclared.Management.Teams = config.Partial
	headUndeclared.Teams["side"] = config.Team{Name: "Side"}

	for _, tc := range []struct {
		name           string
		base, head     *Plan
		all            bool
		wantBaseInSync bool
		want           []string
		forbid         []string
	}{
		{
			name:           "both in sync",
			base:           Build(declared(), matching()),
			head:           Build(declared(), matching()),
			wantBaseInSync: true,
			want:           []string{"GitHub matches both the base and proposed configurations."},
			forbid:         []string{"SUMMARY"},
		},
		{
			name:           "pre-existing drift only",
			base:           Build(declared(), liveDrift),
			head:           Build(declared(), liveDrift),
			wantBaseInSync: false,
			want:           []string{"No changes introduced by the proposed configuration.", "PRE-EXISTING DRIFT (1:"},
		},
		{
			name:           "cancelled drift makes head clean",
			base:           Build(declared(), liveDrift),
			head:           Build(codifyHead, liveDrift),
			wantBaseInSync: false,
			want:           []string{"CANCELLED FROM BASE PLAN (1)", "GitHub matches the proposed configuration."},
			forbid:         []string{"GitHub matches both"},
		},
		{
			name:           "base-only rename resolved by clean head",
			base:           Build(baseRenamed, liveRenamed),
			head:           Build(headRenamed, liveRenamed),
			wantBaseInSync: false,
			want:           []string{"RENAMED RESOLVED FROM BASE PLAN (1)", "> user ann is now ann-new", "GitHub matches the proposed configuration.", "Base-only findings: 1 renamed"},
			forbid:         []string{"GitHub matches both", "No changes introduced"},
		},
		{
			name:           "base-only waiting invitation cleared by clean head",
			base:           Build(baseWaiting, liveWaiting),
			head:           Build(headWaiting, liveWaiting),
			wantBaseInSync: false,
			want:           []string{"WAITING CLEARED FROM BASE PLAN (1)", "~ newbie has not accepted the invitation", "GitHub matches the proposed configuration.", "Base-only findings: 1 waiting"},
			forbid:         []string{"GitHub matches both", "No changes introduced"},
		},
		{
			name:           "base-only undeclared finding cleared by clean head",
			base:           Build(baseUndeclared, liveUndeclared),
			head:           Build(headUndeclared, liveUndeclared),
			all:            true,
			wantBaseInSync: false,
			want:           []string{"UNDECLARED CLEARED FROM BASE PLAN (1)", "! 1 undeclared teams", "team side", "GitHub matches the proposed configuration.", "Base-only findings: 1 undeclared"},
			forbid:         []string{"GitHub matches both", "No changes introduced"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			comp, out := render(tc.base, tc.head, tc.all)
			if comp.Summary.BaseInSync != tc.wantBaseInSync {
				t.Fatalf("BaseInSync = %v, want %v", comp.Summary.BaseInSync, tc.wantBaseInSync)
			}
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("missing %q in:\n%s", w, out)
				}
			}
			for _, f := range tc.forbid {
				if strings.Contains(out, f) {
					t.Errorf("unexpected %q in:\n%s", f, out)
				}
			}
		})
	}
}
