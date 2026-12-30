package main

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/jcradock/hayward/internal/access"
)

func TestCLIExternallyManagedTeamRosters(t *testing.T) {
	sim := newSimGitHub(t, "acme")
	sim.oauthScopes = "read:org, admin:org, repo"
	sim.addMember("alice", 1, true)
	sim.addMember("bob", 2, false)
	sim.addMember("carol", 3, false)
	sim.addExternalUser("dave", 4)
	sim.addTeam("parent-ext", "Parent Ext", "", true, "notifications_enabled")
	sim.addTeam("sso-eng", "SSO Eng", "", true, "notifications_enabled")
	sim.setTeamMember("sso-eng", "alice", true)
	sim.setTeamMember("sso-eng", "bob", false)
	sim.addTeam("core", "Core", "", true, "notifications_enabled")
	sim.setTeamMember("core", "carol", false)
	sim.addRepo("app", false)
	sim.addRepo("shared", false)
	sim.setTeamGrant("parent-ext", "shared", "pull")

	cfg := `version: 1
organization: acme
management:
  members: authoritative
  teams: partial
  repositories: partial
members:
  alice: {role: admin, id: 1}
  bob: {id: 2}
  carol: {id: 3}
  dave: {id: 4}
teams:
  sso-eng:
    name: SSO Eng
    description: Externally managed
    parent: parent-ext
    management:
      members: unmanaged
  core:
    name: Core
    members: [dave]
repositories:
  app:
    teams:
      sso-eng: write
`
	if err := os.WriteFile("hayward.yaml", []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}

	runCLI(t, "validate")

	preview := decodeJSONCLIReport(t, runCLI(t, "plan", "--json"))
	if !preview.OK || preview.ReviewID == "" {
		t.Fatalf("unexpected preview: %+v", preview)
	}
	if preview.EffectiveAccess.Summary.People != 1 || preview.EffectiveAccess.Summary.Repositories != 2 {
		t.Fatalf("expected bob projected on app and inherited shared, got %+v", preview.EffectiveAccess)
	}

	sim.setTeamMember("sso-eng", "carol", false)
	if _, err := runCLIErr(t, "apply", "--expect-review-id", preview.ReviewID); err == nil || !strings.Contains(err.Error(), "review_id") {
		t.Fatalf("expected stale review_id refusal after external roster change, got %v", err)
	}

	refreshed := decodeJSONCLIReport(t, runCLI(t, "plan", "--json"))
	if refreshed.EffectiveAccess.Summary.People != 2 {
		t.Fatalf("expected refreshed preview to include carol from observed roster, got %+v", refreshed.EffectiveAccess)
	}

	sim.resetLog()
	applyRep := decodeJSONCLIReport(t, runCLI(t, "apply", "--verify", "--json", "--expect-review-id", refreshed.ReviewID))
	if !applyRep.OK || applyRep.Verification == nil || !applyRep.Verification.OK {
		t.Fatalf("apply --verify failed: %+v", applyRep)
	}

	_, _, writes, _, _, _ := sim.snapshotLogs()
	for _, w := range writes {
		if strings.Contains(w, "/teams/sso-eng/memberships/") {
			t.Fatalf("unexpected team membership write on unmanaged team: %v", writes)
		}
	}
	if len(sim.invitations) != 1 || !slices.Equal(sim.invitations[0].teamIDs, []int64{sim.teams["core"].id}) {
		t.Fatalf("invitation assigned unexpected teams: %+v", sim.invitations)
	}
	if !sim.teams["sso-eng"].members["alice"].maintainer || sim.teams["sso-eng"].members["bob"].login != "bob" || sim.teams["sso-eng"].members["carol"].login != "carol" {
		t.Fatalf("unmanaged roster was not preserved: %+v", sim.teams["sso-eng"].members)
	}
	if sim.teams["sso-eng"].description != "Externally managed" || sim.teams["sso-eng"].parent != "parent-ext" {
		t.Fatalf("team metadata/parent not updated: %+v", sim.teams["sso-eng"])
	}
	if sim.effectiveTeamRepo("sso-eng", "app") != "push" {
		t.Fatalf("sso-eng app grant = %q, want push", sim.effectiveTeamRepo("sso-eng", "app"))
	}

	var audit access.JSONAuditReport
	if err := json.Unmarshal([]byte(runCLI(t, "audit", "--user", "bob", "--json")), &audit); err != nil {
		t.Fatal(err)
	}
	if len(audit.Teams) != 1 || audit.Teams[0].Slug != "sso-eng" || !audit.Teams[0].Declared || len(audit.Repositories) != 2 {
		t.Fatalf("unexpected audit report for bob: %+v", audit)
	}
}
