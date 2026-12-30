package access

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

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
	baseCfg.Repos["app"] = config.Repo{
		Name:          "app",
		Teams:         map[string]string{"core": "pull"},
		Collaborators: map[string]config.Collaborator{},
	}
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
		Name:  "app",
		Teams: map[string]string{"core": "admin", "ops": "admin"},
		Collaborators: map[string]config.Collaborator{
			"guest": {Login: "guest", Permission: "push"},
		},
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
	if comp.Summary.Introduced != 1 || comp.Summary.Changed != 4 || comp.Summary.Cancelled != 1 || comp.Summary.PreExisting != 1 {
		t.Fatalf("unexpected comparison summary: %+v\nintroduced=%v\nchanged=%v\ncancelled=%v\npre=%v", comp.Summary, comp.Introduced, comp.Changed, comp.Cancelled, comp.PreExisting)
	}
	if comp.Introduced[0].Op != SetTeamMember || comp.Introduced[0].User != "bob" {
		t.Fatalf("unexpected introduced change: %+v", comp.Introduced[0])
	}
	if comp.Cancelled[0].Op != DeleteTeam || comp.Cancelled[0].Team != "ops" {
		t.Fatalf("unexpected cancelled change: %+v", comp.Cancelled[0])
	}
	if comp.PreExisting[0].Op != RemoveMember || comp.PreExisting[0].User != "eve" {
		t.Fatalf("unexpected pre-existing change: %+v", comp.PreExisting[0])
	}

	foundStagingDetails := false
	foundOpReplacement := false
	for _, ch := range comp.Changed {
		if ch.After.Op == CreateTeam && ch.After.Team == "staging" {
			foundStagingDetails = len(ch.Details) == 1 && ch.Details[0] == "privacy closed -> secret"
		}
		if ch.Before.Op == DeleteTeam && ch.After.Op == UpdateTeam && ch.After.Team == "legacy" {
			foundOpReplacement = true
		}
	}
	if !foundStagingDetails {
		t.Fatalf("expected CreateTeam settings diff for staging: %+v", comp.Changed)
	}
	if !foundOpReplacement {
		t.Fatalf("expected DeleteTeam -> UpdateTeam replacement for legacy: %+v", comp.Changed)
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
	if strings.Contains(plainText, "\x1b") {
		t.Fatalf("plain comparison output contains ANSI escapes: %q", plainText)
	}
	if !strings.Contains(colored.String(), "\x1b[") {
		t.Fatalf("colored comparison output missing ANSI escapes:\n%s", colored.String())
	}
	if stripANSI(colored.String()) != plainText {
		t.Fatalf("stripped colored output differs from plain:\n--- colored ---\n%s\n--- plain ---\n%s", stripANSI(colored.String()), plainText)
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

	plainReport := BuildJSONReport(headPlan, JSONOptions{Limits: limits}, nil, nil)
	compReport := BuildJSONReport(headPlan, JSONOptions{Limits: limits, Comparison: comp}, nil, nil)
	if plainReport.ReviewID != compReport.ReviewID {
		t.Fatalf("review_id changed with comparison: %s != %s", compReport.ReviewID, plainReport.ReviewID)
	}

	var plainBuf, compBuf, compBuf2 bytes.Buffer
	if err := WriteJSONReport(&plainBuf, plainReport); err != nil {
		t.Fatal(err)
	}
	if err := WriteJSONReport(&compBuf, compReport); err != nil {
		t.Fatal(err)
	}
	if err := WriteJSONReport(&compBuf2, compReport); err != nil {
		t.Fatal(err)
	}
	if compBuf.String() != compBuf2.String() {
		t.Fatal("comparison JSON output is not deterministic")
	}

	var plainRaw, compRaw map[string]any
	if err := json.Unmarshal(plainBuf.Bytes(), &plainRaw); err != nil {
		t.Fatal(err)
	}
	if _, exists := plainRaw["base_comparison"]; exists {
		t.Fatal("plain JSON report must omit base_comparison")
	}
	if err := json.Unmarshal(compBuf.Bytes(), &compRaw); err != nil {
		t.Fatal(err)
	}
	bc, ok := compRaw["base_comparison"].(map[string]any)
	if !ok {
		t.Fatalf("missing base_comparison in JSON:\n%s", compBuf.String())
	}
	for _, arrayField := range []string{"introduced", "changed", "cancelled", "pre_existing"} {
		if bc[arrayField] == nil {
			t.Errorf("base_comparison.%s must be [] rather than null", arrayField)
		}
	}
	if compReport.BaseComparison.BaseReviewID != basePlan.ReviewID() {
		t.Fatalf("base_review_id = %s, want %s", compReport.BaseComparison.BaseReviewID, basePlan.ReviewID())
	}
	for i, ch := range compReport.Changes {
		if ch.Origin == "" {
			t.Errorf("top-level change %d missing origin", i)
		}
	}
}

func TestComparePlansEdgeStates(t *testing.T) {
	inSyncBase := Build(declared(), matching())
	inSyncHead := Build(declared(), matching())
	var out strings.Builder
	RenderComparisonWithOptions(&out, ComparePlans("base.yaml", inSyncBase, inSyncHead), RenderOptions{Limits: Limits{Changes: 25, Removals: 10}})
	if !strings.Contains(out.String(), "GitHub matches both the base and proposed configurations.") || strings.Contains(out.String(), "SUMMARY") {
		t.Fatalf("unexpected all-in-sync output:\n%s", out.String())
	}

	liveDrift := matching()
	liveDrift.Members["eve"] = github.Member{Login: "eve", ID: 9}
	driftBase := Build(declared(), liveDrift)
	driftHead := Build(declared(), liveDrift)
	out.Reset()
	RenderComparisonWithOptions(&out, ComparePlans("base.yaml", driftBase, driftHead), RenderOptions{Limits: Limits{Changes: 25, Removals: 10}})
	if !strings.Contains(out.String(), "No changes introduced by the proposed configuration.") || !strings.Contains(out.String(), "PRE-EXISTING DRIFT (1:") {
		t.Fatalf("unexpected pre-existing-only output:\n%s", out.String())
	}

	codifyHead := declared()
	codifyHead.Members["eve"] = config.Member{Login: "eve"}
	codifyPlan := Build(codifyHead, liveDrift)
	out.Reset()
	RenderComparisonWithOptions(&out, ComparePlans("base.yaml", driftBase, codifyPlan), RenderOptions{Limits: Limits{Changes: 25, Removals: 10}})
	if !strings.Contains(out.String(), "CANCELLED FROM BASE PLAN (1)") || !strings.Contains(out.String(), "GitHub matches the proposed configuration.") {
		t.Fatalf("unexpected cancelled-only in-sync output:\n%s", out.String())
	}
}
