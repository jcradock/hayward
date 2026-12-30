package main

import (
	"encoding/json"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/jcradock/hayward/internal/access"
)

func TestCLIBasePermissionPlanReviewAuditAndOffboarding(t *testing.T) {
	sim := newSimGitHub(t, "acme")
	sim.oauthScopes = "admin:org, repo"
	sim.defaultRepoPermission = "read"
	sim.addMember("alice", 1, true)
	sim.addMember("lee", 2, false)
	sim.addExternalUser("guest", 3)
	sim.addExternalUser("newuser", 4)
	sim.addTeam("docs", "Docs", "", true, "notifications_enabled")
	sim.addTeam("ops", "Ops", "", true, "notifications_enabled")
	sim.setTeamMember("docs", "lee", false)
	sim.setTeamMember("ops", "lee", false)
	sim.addRepo("app", false)
	sim.addRepo("handbook", false)
	sim.addRepo("other", false)
	sim.setTeamGrant("docs", "handbook", "pull")
	sim.setTeamGrant("ops", "app", "admin")
	sim.setCollaborator("app", "guest", "pull")

	cfg := `version: 1
organization: acme
members:
  alice: {role: admin}
  lee: {}
teams:
  docs: {name: Docs}
  ops: {name: Ops}
repositories:
  app:
    teams: {ops: admin}
    collaborators: {guest: read}
  handbook:
    teams: {docs: read}
`
	if err := os.WriteFile("hayward.yaml", []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}

	planText := runCLI(t, "plan", "--no-color")
	planReport := decodeJSONCLIReport(t, runCLI(t, "plan", "--json"))
	if planReport.DefaultRepoPermission != "pull" {
		t.Fatalf("DefaultRepoPermission = %q, want pull", planReport.DefaultRepoPermission)
	}
	if s := planReport.EffectiveAccess.Summary; s.Retained != 1 || s.Downgrades != 1 || s.Losses != 0 {
		t.Fatalf("expected 1 retained and 1 downgrade, got %+v", s)
	}
	for _, want := range []string{
		"Organisation base permission: pull (active members)",
		"lee: retains pull on handbook via org base permission (was org base permission, team:docs)",
		"lee: downgrades admin -> pull on app via org base permission (was team:ops)",
	} {
		if !strings.Contains(planText, want) {
			t.Errorf("plan text missing %q:\n%s", want, planText)
		}
	}

	sim.defaultRepoPermission = "write"
	rawErr, err := runCLIErr(t, "apply", "--json", "--expect-review-id", planReport.ReviewID)
	if !strings.Contains(err.Error(), "does not match expected") || decodeJSONCLIReport(t, rawErr).Apply.Attempted {
		t.Fatalf("expected review_id mismatch after base permission change: err=%v\n%s", err, rawErr)
	}

	sim.defaultRepoPermission = "admin"
	inviteCfg := "version: 1\norganization: acme\nmembers:\n  alice: {role: admin}\n  lee: {}\n  newuser: {}\n"
	if err := os.WriteFile("invite.yaml", []byte(inviteCfg), 0600); err != nil {
		t.Fatal(err)
	}
	rawCap, err := runCLIErr(t, "apply", "--config", "invite.yaml", "--json", "--max-admin-exposures", "0")
	capRep := decodeJSONCLIReport(t, rawCap)
	if err == nil || !capRep.Limits.Exceeded || capRep.Limits.AdminExposures != 3 || capRep.Apply.Attempted {
		t.Fatalf("expected --max-admin-exposures=0 to block member invite under admin base permission: err=%v rep=%+v", err, capRep)
	}

	sim.defaultRepoPermission = "write"
	var memberAudit, guestAudit access.JSONAuditReport
	if err := json.Unmarshal([]byte(runCLI(t, "audit", "--user", "lee", "--json")), &memberAudit); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(runCLI(t, "audit", "--user", "guest", "--json")), &guestAudit); err != nil {
		t.Fatal(err)
	}
	if memberAudit.BasePermission != "push" || len(memberAudit.Repositories) != 3 || slices.Contains(memberAudit.Unknowns, "org_base_permission") {
		t.Fatalf("unexpected member audit: %+v", memberAudit)
	}
	if guestAudit.BasePermission != "" || len(guestAudit.Repositories) != 1 || guestAudit.Repositories[0].Permission != "pull" {
		t.Fatalf("unexpected outside collaborator audit: %+v", guestAudit)
	}
	if auditText := runCLI(t, "audit", "--user", "lee", "--no-color"); !strings.Contains(auditText, "Organisation base permission: push (all organisation repositories)") {
		t.Fatalf("audit text missing base permission:\n%s", auditText)
	}

	offboardCfg := `version: 1
organization: acme
members:
  alice: {role: admin}
teams:
  docs: {name: Docs}
  ops: {name: Ops}
repositories:
  app:
    teams: {ops: admin}
    collaborators:
      guest: read
      lee: read
  handbook:
    teams: {docs: read}
`
	if err := os.WriteFile("offboard.yaml", []byte(offboardCfg), 0600); err != nil {
		t.Fatal(err)
	}
	sim.resetLog()
	offboardRep := decodeJSONCLIReport(t, runCLI(t, "apply", "--config", "offboard.yaml", "--verify", "--enforce-offboarding", "--json"))
	if !offboardRep.OK || offboardRep.Verification == nil || !offboardRep.Verification.OK || offboardRep.Verification.DefaultRepoPermission != "push" {
		t.Fatalf("converted member should pass offboarding under write base permission: %+v", offboardRep)
	}
	_, attempts, _, _, _, _ := sim.snapshotLogs()
	for _, w := range attempts {
		if strings.HasPrefix(w, "PATCH /orgs/acme") {
			t.Fatalf("Hayward must never write organisation settings: %v", attempts)
		}
	}
	requests, _, _, _, _, _ := sim.snapshotLogs()
	orgGets := 0
	for _, req := range requests {
		if req == http.MethodGet+" /orgs/acme" {
			orgGets++
		}
	}
	if orgGets != 2 {
		t.Fatalf("expected 1 GET /orgs/acme for plan and 1 for verify, got %d (%v)", orgGets, requests)
	}
}
