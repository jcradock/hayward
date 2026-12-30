package main

import (
	"os"
	"slices"
	"strings"
	"testing"
)

func TestCLISafeTeamRenameImportApplyVerifyAndReview(t *testing.T) {
	sim := newSimGitHub(t, "acme")
	sim.oauthScopes = "read:org, admin:org, repo"
	sim.addMember("alice", 1, true)
	sim.addMember("bob", 2, false)
	eng := sim.addTeam("engineering", "Engineering", "", true, "notifications_enabled")
	sim.addTeam("core", "Core", "engineering", true, "notifications_enabled")
	sim.setTeamMember("engineering", "alice", true)
	sim.setTeamMember("core", "bob", false)
	sim.addRepo("app", false)
	sim.setTeamGrant("engineering", "app", "push")

	runCLI(t, "import", "--org", "acme")
	imported, err := os.ReadFile("hayward.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(imported), "id: ") {
		t.Fatalf("expected imported team ids in:\n%s", string(imported))
	}

	updated := strings.ReplaceAll(string(imported), "  engineering:\n", "  platform-eng:\n")
	updated = strings.ReplaceAll(updated, "name: Engineering", "name: Platform Eng")
	updated = strings.ReplaceAll(updated, "parent: engineering", "parent: platform-eng")
	updated = strings.ReplaceAll(updated, "engineering: write", "platform-eng: write")
	updated = strings.ReplaceAll(updated, "maintainers:\n      - alice\n", "maintainers:\n      - alice\n    members:\n      - bob\n")
	if err := os.WriteFile("hayward.yaml", []byte(updated), 0600); err != nil {
		t.Fatal(err)
	}

	runCLI(t, "validate")

	if err := os.WriteFile("base.yaml", imported, 0600); err != nil {
		t.Fatal(err)
	}
	compReport := decodeJSONCLIReport(t, runCLI(t, "plan", "--base-config", "base.yaml", "--json"))
	if compReport.BaseComparison == nil || compReport.BaseComparison.Summary.Introduced != 2 || compReport.BaseComparison.Introduced[0].FromTeam != "engineering" || compReport.BaseComparison.Warnings == nil || len(compReport.BaseComparison.Warnings.Introduced) != 1 {
		t.Fatalf("unexpected comparison report: %+v", compReport.BaseComparison)
	}
	compText := runCLI(t, "plan", "--base-config", "base.yaml", "--no-color")
	if !strings.Contains(compText, "WARNING (PROPOSED CONFIG) (1)") || !strings.Contains(compText, "CODEOWNERS") {
		t.Fatalf("missing rename warning in comparison text:\n%s", compText)
	}

	planReport := decodeJSONCLIReport(t, runCLI(t, "plan", "--json"))
	if !planReport.OK || len(planReport.Changes) != 2 || len(planReport.Warnings) != 1 {
		t.Fatalf("unexpected plan report: %+v", planReport)
	}
	if planReport.Changes[0].Op != "update_team" || planReport.Changes[0].FromTeam != "engineering" || planReport.Changes[0].Team != "platform-eng" {
		t.Fatalf("unexpected rename change: %+v", planReport.Changes[0])
	}
	if !strings.Contains(planReport.Warnings[0], "CODEOWNERS") {
		t.Fatalf("missing CODEOWNERS warning: %v", planReport.Warnings)
	}

	sim.resetLog()
	applyOut := runCLI(t, "apply", "--verify", "--expect-review-id", planReport.ReviewID, "--json")
	applyReport := decodeJSONCLIReport(t, applyOut)
	if !applyReport.OK || applyReport.Apply == nil || applyReport.Apply.Applied != 2 || applyReport.Verification == nil || !applyReport.Verification.OK {
		t.Fatalf("unexpected apply report: %+v", applyReport)
	}
	_, _, writes, _, _, _ := sim.snapshotLogs()
	wantWrites := []string{
		"PATCH /orgs/acme/teams/engineering",
		"PUT /orgs/acme/teams/platform-eng/memberships/bob",
	}
	if !slices.Equal(writes, wantWrites) {
		t.Fatalf("writes = %v, want %v", writes, wantWrites)
	}
	if sim.teams["platform-eng"] == nil || sim.teams["platform-eng"].id != eng.id || sim.teams["engineering"] != nil || sim.teams["core"].parent != "platform-eng" || sim.effectiveTeamRepo("platform-eng", "app") != "push" {
		t.Fatalf("unexpected final team state: teams=%+v", sim.teams)
	}

	sim.resetLog()
	runCLI(t, "plan", "--strict")
	if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
		t.Fatalf("unexpected writes during strict plan: %v", writes)
	}

	updated2 := strings.ReplaceAll(updated, "platform-eng", "eng-foundation")
	updated2 = strings.ReplaceAll(updated2, "Platform Eng", "Eng Foundation")
	if err := os.WriteFile("hayward.yaml", []byte(updated2), 0600); err != nil {
		t.Fatal(err)
	}
	beforeRename := decodeJSONCLIReport(t, runCLI(t, "plan", "--json"))
	sim.teams["platform-eng"].id += 500
	if _, err := runCLIErr(t, "apply", "--expect-review-id", beforeRename.ReviewID); err == nil {
		t.Fatal("expected review_id mismatch after team id changed")
	}
}
