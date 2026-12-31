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

func TestCLITemporaryCollaboratorLifecycleAndReviewID(t *testing.T) {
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
	setTestClock(t, func() time.Time { return now })

	if out := runCLI(t, "validate", "--no-color"); !strings.Contains(out, "Valid configuration for acme") {
		t.Fatalf("unexpected validate output: %q", out)
	}

	beforePlan := decodeJSONCLIReport(t, runCLI(t, "plan", "--json"))
	if !beforePlan.OK || len(beforePlan.Changes) != 1 || beforePlan.Changes[0].Op != "set_collaborator" || beforePlan.Changes[0].Expires != "2027-03-01" || len(beforePlan.Waiting) != 1 {
		t.Fatalf("unexpected pre-expiry plan: %+v", beforePlan)
	}

	applyBefore := decodeJSONCLIReport(t, runCLI(t, "apply", "--verify", "--expect-review-id", beforePlan.ReviewID, "--json"))
	if !applyBefore.OK || applyBefore.Verification == nil || !applyBefore.Verification.OK {
		t.Fatalf("pre-expiry apply failed: %+v", applyBefore)
	}

	now = time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)

	if out := runCLI(t, "validate", "--no-color"); !strings.Contains(out, "Valid configuration for acme") {
		t.Fatalf("expired config should still validate offline: %q", out)
	}

	sim.resetLog()
	if _, err := runCLIErr(t, "apply", "--expect-review-id", beforePlan.ReviewID, "--json"); err == nil || !strings.Contains(err.Error(), "does not match expected") {
		t.Fatalf("expected stale review_id rejection after expiry, got %v", err)
	}
	if _, err := runCLIErr(t, "apply", "--max-removals", "0", "--json"); err == nil || !strings.Contains(err.Error(), "--max-removals=0") {
		t.Fatalf("expected --max-removals=0 to block expired revocation, got %v", err)
	}
	if _, attempts, writes, _, _, _ := sim.snapshotLogs(); len(attempts) != 0 || len(writes) != 0 {
		t.Fatalf("blocked applies performed writes: attempts=%v writes=%v", attempts, writes)
	}

	expiredPlan := decodeJSONCLIReport(t, runCLI(t, "plan", "--json"))
	if !expiredPlan.OK || len(expiredPlan.Changes) != 2 || expiredPlan.Limits.Removals != 2 {
		t.Fatalf("unexpected expired plan: %+v", expiredPlan)
	}

	applyAfter := decodeJSONCLIReport(t, runCLI(t, "apply", "--verify", "--expect-review-id", expiredPlan.ReviewID, "--json"))
	if !applyAfter.OK || applyAfter.Verification == nil || !applyAfter.Verification.OK || applyAfter.Apply.Applied != 2 {
		t.Fatalf("expired apply failed: %+v", applyAfter)
	}
	if _, ok := sim.repos["app"].collaborators["bob"]; ok {
		t.Fatal("bob was not revoked on app")
	}
	if _, ok := sim.repos["app"].collaborators["unrelated"]; !ok {
		t.Fatal("unrelated collaborator on partial repo was removed")
	}
	if _, ok := sim.repos["legacy"].collaborators["bob"]; !ok {
		t.Fatal("unmanaged legacy repo collaborator was removed")
	}
	if len(sim.repos["app"].invitations) != 1 || sim.repos["app"].invitations[0].login != "unrelated" {
		t.Fatalf("unexpected remaining invitations on app: %+v", sim.repos["app"].invitations)
	}
}

func TestCLIConsistentClockAcrossApplyVerify(t *testing.T) {
	sim := newSimGitHub(t, "acme")
	sim.oauthScopes = "admin:org, repo"
	sim.addMember("alice", 1, true)
	sim.addExternalUser("bob", 2)
	sim.addRepo("app", false)

	cfg := `version: 1
organization: acme
management:
  repositories: partial
repositories:
  app:
    collaborators:
      bob: {permission: write, expires: 2027-03-01}
`
	if err := os.WriteFile("hayward.yaml", []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}

	calls := 0
	setTestClock(t, func() time.Time {
		calls++
		if calls == 1 {
			return time.Date(2027, 2, 28, 23, 59, 59, 0, time.UTC)
		}
		return time.Date(2027, 3, 1, 0, 0, 1, 0, time.UTC)
	})

	rep := decodeJSONCLIReport(t, runCLI(t, "apply", "--verify", "--json"))
	if !rep.OK || rep.Apply == nil || rep.Apply.Applied != 1 || rep.Verification == nil || !rep.Verification.OK {
		t.Fatalf("run did not keep a consistent clock across apply and verify: %+v", rep)
	}
	if calls != 1 {
		t.Fatalf("expected clock to be captured once per run, got %d calls", calls)
	}
}
