package main

import (
	"os"
	"strings"
	"testing"
	"time"
)

func setTestClock(t *testing.T, fn func() time.Time) {
	t.Helper()
	prev := nowUTC
	nowUTC = fn
	t.Cleanup(func() { nowUTC = prev })
}

func TestCLITemporaryCollaboratorLifecycleAndClock(t *testing.T) {
	sim := newSimGitHub(t, "acme")
	sim.oauthScopes = "admin:org, repo"
	sim.addMember("alice", 1, true)
	sim.addExternalUser("bob", 2)
	sim.addExternalUser("carol", 3)
	sim.addExternalUser("unrelated", 4)
	sim.addRepo("app", false)
	sim.addRepo("legacy", false)
	sim.setCollaborator("app", "unrelated", "pull")
	sim.setCollaborator("legacy", "bob", "push")
	sim.repos["app"].invitations = []simRepoInvitation{
		{id: 50, login: "carol", permission: "pull"},
		{id: 51, login: "unrelated", permission: "push"},
	}

	cfg := `version: 1
organization: acme
management:
  repositories: partial
repositories:
  app:
    collaborators:
      bob: {permission: write, expires: 2027-03-01}
      carol: {permission: read, expires: 2027-03-01}
  legacy:
    management: unmanaged
    collaborators:
      bob: {permission: write, expires: 2027-03-01}
`
	if err := os.WriteFile("hayward.yaml", []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2027, 2, 28, 23, 59, 59, 0, time.UTC)
	calls := 0
	setTestClock(t, func() time.Time {
		calls++
		if calls == 2 {
			return now.Add(2 * time.Second)
		}
		return now
	})

	beforePlan := decodeJSONCLIReport(t, runCLI(t, "plan", "--json"))
	if !beforePlan.OK || len(beforePlan.Changes) != 1 || beforePlan.Changes[0].Expires != "2027-03-01" || len(beforePlan.Waiting) != 1 {
		t.Fatalf("unexpected pre-expiry plan: %+v", beforePlan)
	}

	calls = 0
	applyBefore := decodeJSONCLIReport(t, runCLI(t, "apply", "--verify", "--expect-review-id", beforePlan.ReviewID, "--json"))
	if !applyBefore.OK || applyBefore.Verification == nil || !applyBefore.Verification.OK || calls != 1 {
		t.Fatalf("pre-expiry apply/verify failed or reread clock (calls=%d): %+v", calls, applyBefore)
	}

	now = time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	if out := runCLI(t, "validate", "--no-color"); !strings.Contains(out, "Valid configuration for acme") {
		t.Fatalf("expired config failed validate: %q", out)
	}

	sim.resetLog()
	if _, err := runCLIErr(t, "apply", "--expect-review-id", beforePlan.ReviewID, "--json"); err == nil || !strings.Contains(err.Error(), "does not match expected") {
		t.Fatalf("expected stale review_id rejection, got %v", err)
	}
	if _, err := runCLIErr(t, "apply", "--max-removals", "0", "--json"); err == nil || !strings.Contains(err.Error(), "--max-removals=0") {
		t.Fatalf("expected --max-removals=0 rejection, got %v", err)
	}
	if _, attempts, writes, _, _, _ := sim.snapshotLogs(); len(attempts) != 0 || len(writes) != 0 {
		t.Fatalf("blocked applies performed writes: attempts=%v writes=%v", attempts, writes)
	}

	expiredPlan := decodeJSONCLIReport(t, runCLI(t, "plan", "--json"))
	applyAfter := decodeJSONCLIReport(t, runCLI(t, "apply", "--verify", "--expect-review-id", expiredPlan.ReviewID, "--json"))
	if !applyAfter.OK || applyAfter.Verification == nil || !applyAfter.Verification.OK || applyAfter.Apply.Applied != 2 {
		t.Fatalf("expired apply failed: %+v", applyAfter)
	}
	if _, ok := sim.repos["app"].collaborators["bob"]; ok {
		t.Fatal("bob was not revoked on app")
	}
	if _, ok := sim.repos["app"].collaborators["unrelated"]; !ok || sim.repos["legacy"].collaborators["bob"].permission != "push" || len(sim.repos["app"].invitations) != 1 || sim.repos["app"].invitations[0].login != "unrelated" {
		t.Fatalf("unrelated or unmanaged grants were altered: app=%+v legacy=%+v invs=%+v", sim.repos["app"].collaborators, sim.repos["legacy"].collaborators, sim.repos["app"].invitations)
	}
}

func TestCLITemporaryGrantRegressions(t *testing.T) {
	sim := newSimGitHub(t, "acme")
	sim.oauthScopes = "admin:org, repo"
	sim.addMember("alice", 1, true)
	sim.addExternalUser("robert", 42)
	sim.addExternalUser("caroline", 43)
	sim.addExternalUser("unrelated", 99)
	sim.addRepo("app", false)
	sim.setCollaborator("app", "robert", "push")
	sim.setCollaborator("app", "unrelated", "pull")
	sim.invitations = []simOrgInvite{{id: 201, login: "robert", role: "direct_member"}}
	sim.repos["app"].invitations = []simRepoInvitation{{id: 50, login: "caroline", userID: 43, permission: "pull"}}

	baseCfg := `version: 1
organization: acme
management:
  members: authoritative
  repositories: partial
members:
  alice: {role: admin, id: 1}
repositories:
  app:
    collaborators:
      bob: {permission: write, expires: 2027-03-01, id: 42}
      carol: {permission: read, expires: 2027-03-01, id: 43}
`
	permCfg := `version: 1
organization: acme
management:
  members: authoritative
  repositories: partial
members:
  alice: {role: admin, id: 1}
repositories:
  app:
    collaborators:
      robert: write
`
	if err := os.WriteFile("base.yaml", []byte(baseCfg), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("hayward.yaml", []byte(permCfg), 0600); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2027, 2, 28, 12, 0, 0, 0, time.UTC)
	setTestClock(t, func() time.Time { return now })

	cmpText := runCLI(t, "plan", "--base-config", "base.yaml", "--no-color")
	if !strings.Contains(cmpText, "TEMPORARY GRANT EXPIRY CHANGES (2)") || !strings.Contains(cmpText, "app: robert expiry removed (was 2027-03-01; now permanent)") || !strings.Contains(cmpText, "app: caroline expiry removed (was 2027-03-01; management dropped, existing access preserved)") {
		t.Fatalf("unexpected base-config text:\n%s", cmpText)
	}
	cmpJSON := decodeJSONCLIReport(t, runCLI(t, "plan", "--base-config", "base.yaml", "--json"))
	if cmpJSON.BaseComparison == nil || len(cmpJSON.BaseComparison.TemporaryGrants) != 2 || cmpJSON.BaseComparison.BaseReviewID == cmpJSON.ReviewID {
		t.Fatalf("unexpected base-config JSON: %+v", cmpJSON.BaseComparison)
	}

	now = time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	rep := decodeJSONCLIReport(t, runCLI(t, "apply", "--config", "base.yaml", "--verify", "--enforce-offboarding", "--json"))
	if !rep.OK || rep.Apply == nil || rep.Apply.Applied != 3 || rep.Verification == nil || !rep.Verification.OK {
		t.Fatalf("expected org invite cancel + renamed direct revocation + renamed repo invite cancel in one run: %+v", rep)
	}
	if _, ok := sim.repos["app"].collaborators["robert"]; ok || len(sim.repos["app"].invitations) != 0 || len(sim.invitations) != 0 {
		t.Fatalf("expected expired access and invitations cleared: direct=%+v repoInv=%+v orgInv=%+v", sim.repos["app"].collaborators, sim.repos["app"].invitations, sim.invitations)
	}
	if _, ok := sim.repos["app"].collaborators["unrelated"]; !ok {
		t.Fatal("unrelated collaborator on partial repo was removed")
	}
}
