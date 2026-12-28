package main

import (
	"encoding/json"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jcradock/hayward/internal/access"
)

func TestCLIVerifyMaskedChildGrantAndNoSecondWrite(t *testing.T) {
	sim := newSimGitHub(t, "acme")
	sim.addMember("alice", 1, true)
	sim.addMember("sam", 2, false)
	sim.addTeam("parent", "Parent", "", true, "notifications_enabled")
	sim.addTeam("child", "Child", "parent", true, "notifications_enabled")
	sim.setTeamMember("child", "sam", false)
	sim.addRepo("app", false)
	sim.setTeamGrant("parent", "app", "admin")
	sim.setTeamGrant("child", "app", "push")

	cfg := `version: 1
organization: acme
management:
  repositories: partial
repositories:
  app:
    teams:
      parent: none
      child: none
`
	if err := os.WriteFile("hayward.yaml", []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}

	out, err := runCLIErr(t, "--verify")
	if !strings.Contains(err.Error(), "--verify requires --apply") || out != "" {
		t.Fatalf("--verify without --apply: err=%v out=%q", err, out)
	}
	if reqs, _, _, _, _, _ := sim.snapshotLogs(); len(reqs) != 0 {
		t.Fatalf("invalid --verify contacted GitHub: %v", reqs)
	}

	jsonOut, err := runCLIErr(t, "--apply", "--verify", "--json")
	if !strings.Contains(err.Error(), "post-apply verification found 1 remaining change") {
		t.Fatalf("unexpected verification error: %v\n%s", err, jsonOut)
	}
	_, _, appliedWrites, _, _, _ := sim.snapshotLogs()
	if len(appliedWrites) != 1 || appliedWrites[0] != "DELETE /orgs/acme/teams/parent/repos/acme/app" {
		t.Fatalf("expected exactly one write with no auto-second write, got %v", appliedWrites)
	}

	rep := decodeJSONCLIReport(t, jsonOut)
	if rep.OK || !rep.Verify || rep.Apply == nil || !rep.Apply.Attempted || rep.Apply.Applied != 1 || rep.Apply.Failed != 0 {
		t.Fatalf("original apply report was not preserved: %+v", rep)
	}
	if rep.Verification == nil || !rep.Verification.Attempted || rep.Verification.OK {
		t.Fatalf("unexpected verification status: %+v", rep.Verification)
	}
	if len(rep.Verification.Changes) != 1 || rep.Verification.Changes[0].Op != "remove_team_repo" || rep.Verification.Changes[0].Team != "child" || rep.Verification.Changes[0].Repo != "app" {
		t.Fatalf("expected verification to identify revealed child write grant, got %+v", rep.Verification.Changes)
	}
}

func TestCLIVerifyOnlyInvitesPartialAndReadFailure(t *testing.T) {
	t.Run("only-invites waiting invitation passes", func(t *testing.T) {
		sim := newSimGitHub(t, "acme")
		sim.addMember("alice", 1, true)
		sim.addExternalUser("newuser", 2)
		sim.addTeam("extra", "Extra", "", true, "notifications_enabled")

		cfg := "version: 1\norganization: acme\nmembers:\n  alice: {role: admin}\n  newuser: {}\nteams: {}\n"
		if err := os.WriteFile("hayward.yaml", []byte(cfg), 0600); err != nil {
			t.Fatal(err)
		}

		raw := runCLI(t, "--apply", "--verify", "--only-invites", "--json")
		rep := decodeJSONCLIReport(t, raw)
		if !rep.OK || !rep.OnlyInvites || !rep.Verify || rep.Apply == nil || rep.Apply.Applied != 1 {
			t.Fatalf("unexpected --only-invites apply report: %+v", rep)
		}
		if rep.Verification == nil || !rep.Verification.Attempted || !rep.Verification.OK || len(rep.Verification.Waiting) != 1 || len(rep.Verification.Changes) != 0 {
			t.Fatalf("expected waiting invite to pass verification under --only-invites: %+v", rep.Verification)
		}
	})

	t.Run("partial preserved grants pass and read failure preserves apply report", func(t *testing.T) {
		sim := newSimGitHub(t, "acme")
		sim.oauthScopes = "admin:org, repo"
		sim.addMember("alice", 1, true)
		sim.addExternalUser("guest", 2)
		sim.addTeam("core", "Core", "", true, "notifications_enabled")
		sim.addTeam("legacy", "Legacy", "", true, "notifications_enabled")
		sim.addRepo("app", false)
		sim.addRepo("other", false)
		sim.setTeamGrant("legacy", "other", "admin")
		sim.setCollaborator("app", "guest", "pull")

		cfg := "version: 1\norganization: acme\nmanagement:\n  repositories: partial\nrepositories:\n  app:\n    teams: {core: write}\n"
		if err := os.WriteFile("hayward.yaml", []byte(cfg), 0600); err != nil {
			t.Fatal(err)
		}

		orgGets := 0
		sim.failOnce(func(method, path string, _ []byte) bool {
			if method == http.MethodGet && path == "/orgs/acme" {
				orgGets++
				return orgGets == 2
			}
			return false
		}, http.StatusForbidden, nil, `{"message":"forbidden"}`)

		rawErr, err := runCLIErr(t, "--apply", "--verify", "--json")
		if !strings.Contains(err.Error(), "post-apply verification failed") {
			t.Fatalf("expected verification read failure, got %v", err)
		}
		rep := decodeJSONCLIReport(t, rawErr)
		if rep.OK || rep.Apply == nil || rep.Apply.Applied != 1 || rep.Apply.Failed != 0 {
			t.Fatalf("apply report not preserved on verification read failure: %+v", rep)
		}
		if rep.Verification == nil || !rep.Verification.Attempted || rep.Verification.OK || rep.Verification.Error == "" {
			t.Fatalf("expected failed verification details: %+v", rep.Verification)
		}

		cfg2 := "version: 1\norganization: acme\nmanagement:\n  repositories: partial\nrepositories:\n  app:\n    teams: {core: maintain}\n"
		if err := os.WriteFile("hayward.yaml", []byte(cfg2), 0600); err != nil {
			t.Fatal(err)
		}
		text := runCLI(t, "--apply", "--verify", "--no-color", "--all")
		for _, want := range []string{
			"APPLY",
			"done: give team core maintain on app (was push)",
			"VERIFY",
			"Verified: GitHub matches the managed configuration (2 undeclared).",
			"app: guest has pull",
			"other: team legacy has admin",
		} {
			if !strings.Contains(text, want) {
				t.Errorf("missing %q in:\n%s", want, text)
			}
		}
	})
}

func TestCLIVerifyOffboardingAndStandaloneAudit(t *testing.T) {
	sim := newSimGitHub(t, "acme")
	sim.oauthScopes = "admin:org, repo"
	sim.addMember("alice", 1, true)
	sim.addMember("lee", 2, false)
	sim.addMember("bob", 3, false)
	sim.addTeam("ops", "Ops", "", true, "notifications_enabled")
	sim.setTeamMember("ops", "lee", false)
	sim.addRepo("app", false)
	sim.addRepo("other", false)
	sim.addRepo("secret", false)
	sim.setTeamGrant("ops", "app", "push")
	sim.setTeamGrant("ops", "other", "admin")
	sim.invitations = append(sim.invitations, simOrgInvite{
		id:        70,
		login:     "",
		role:      "direct_member",
		createdAt: time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC),
	})
	sim.repos["secret"].invitations = append(sim.repos["secret"].invitations, simRepoInvitation{
		id:         71,
		login:      "lee",
		permission: "push",
		createdAt:  time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC),
	})

	cfg := `version: 1
organization: acme
members:
  alice: {role: admin, id: 1}
teams:
  ops: {name: Ops}
repositories:
  app:
    teams: {ops: write}
    collaborators: {lee: read}
`
	if err := os.WriteFile("hayward.yaml", []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}

	raw := runCLI(t, "--apply", "--verify", "--check-invitations", "--json")
	rep := decodeJSONCLIReport(t, raw)
	if !rep.OK || rep.Verification == nil || !rep.Verification.OK {
		t.Fatalf("expected clean offboarding apply+verify, got %+v", rep)
	}
	if len(rep.Verification.Offboarding) != 2 {
		t.Fatalf("expected 2 offboarding reports, got %+v", rep.Verification.Offboarding)
	}
	bobRep := rep.Verification.Offboarding[0]
	leeRep := rep.Verification.Offboarding[1]
	if bobRep.User != "bob" || bobRep.Action != "removed" || bobRep.Summary.HasObservedAccess || !slices.Contains(bobRep.Unknowns, "email_only_invitations") {
		t.Fatalf("unexpected bob offboarding report: %+v", bobRep)
	}
	if leeRep.User != "lee" || leeRep.Action != "converted" || leeRep.Summary.UndeclaredRepositories != 1 || leeRep.Summary.AdminRepositories != 1 || len(leeRep.PendingRepoInvitations) != 1 || leeRep.PendingRepoInvitations[0].Repo != "secret" || leeRep.PendingRepoInvitations[0].Declared {
		t.Fatalf("unexpected lee offboarding report: %+v", leeRep)
	}

	sim.resetLog()
	auditJSON := runCLI(t, "audit", "--user", "lee", "--config", "hayward.yaml", "--json")
	auditText := runCLI(t, "audit", "--user", "lee", "--no-color")
	if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
		t.Fatalf("audit made writes: %v", writes)
	}

	var audit access.UserAudit
	if err := json.Unmarshal([]byte(auditJSON), &audit); err != nil {
		t.Fatalf("invalid audit JSON: %v\n%s", err, auditJSON)
	}
	if audit.Mode != "audit" || !audit.OK || audit.User != "lee" || audit.ActiveMember || audit.Summary.UndeclaredRepositories != 1 || audit.Summary.AdminRepositories != 1 || len(audit.PendingRepoInvitations) != 1 {
		t.Fatalf("unexpected standalone audit JSON: %+v", audit)
	}
	for _, want := range []string{
		"acme: audit lee",
		"other (undeclared): admin via direct",
		"app (declared): pull via direct",
		"secret (undeclared): push (sent 3 Jan)",
		"email-only organisation invitation",
		"hidden private repositories",
	} {
		if !strings.Contains(auditText, want) {
			t.Errorf("audit text missing %q:\n%s", want, auditText)
		}
	}

	sim.resetLog()
	badOut, badErr := runCLIErr(t, "audit")
	if !strings.Contains(badErr.Error(), "audit requires a valid --user") || badOut != "" {
		t.Fatalf("expected missing --user error with empty stdout, got err=%v out=%q", badErr, badOut)
	}
	if reqs, _, _, _, _, _ := sim.snapshotLogs(); len(reqs) != 0 {
		t.Fatalf("invalid audit contacted GitHub: %v", reqs)
	}
}
