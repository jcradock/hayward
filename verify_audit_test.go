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

func TestCLIVerifyDriftAndScope(t *testing.T) {
	sim := newSimGitHub(t, "acme")
	sim.oauthScopes = "admin:org, repo"
	sim.addMember("alice", 1, true)
	sim.addExternalUser("guest", 2)
	sim.addExternalUser("newuser", 3)
	sim.addTeam("parent", "Parent", "", true, "notifications_enabled")
	sim.addTeam("child", "Child", "parent", true, "notifications_enabled")
	sim.addTeam("extra", "Extra", "", true, "notifications_enabled")
	sim.addRepo("app", false)
	sim.addRepo("other", false)
	sim.setTeamGrant("parent", "app", "admin")
	sim.setTeamGrant("child", "app", "push")
	sim.setCollaborator("app", "guest", "pull")
	sim.setTeamGrant("extra", "other", "admin")

	cfg := "version: 1\norganization: acme\nmanagement:\n  repositories: partial\nrepositories:\n  app:\n    teams: {parent: none, child: none}\n"
	if err := os.WriteFile("hayward.yaml", []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}

	if out, err := runCLIErr(t, "--verify"); !strings.Contains(err.Error(), "--verify requires --apply") || out != "" {
		t.Fatalf("--verify without --apply: err=%v out=%q", err, out)
	}

	raw, err := runCLIErr(t, "--apply", "--verify", "--json")
	if !strings.Contains(err.Error(), "post-apply verification found 1 remaining change") {
		t.Fatalf("unexpected verification error: %v\n%s", err, raw)
	}
	if _, _, writes, _, _, _ := sim.snapshotLogs(); len(writes) != 1 {
		t.Fatalf("expected one write with no auto-second write, got %v", writes)
	}
	rep := decodeJSONCLIReport(t, raw)
	if rep.OK || !rep.Verify || rep.Apply == nil || rep.Apply.Applied != 1 || rep.Apply.Failed != 0 || rep.Verification == nil || rep.Verification.OK || len(rep.Verification.Changes) != 1 || rep.Verification.Changes[0].Team != "child" {
		t.Fatalf("unexpected masked-child verification report: %+v", rep)
	}

	sim.resetLog()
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
	rep = decodeJSONCLIReport(t, rawErr)
	if rep.OK || rep.Apply == nil || rep.Apply.Applied != 1 || rep.Verification == nil || !rep.Verification.Attempted || rep.Verification.OK || rep.Verification.Error == "" {
		t.Fatalf("apply report not preserved on read failure: %+v", rep)
	}

	partialCfg := "version: 1\norganization: acme\nmanagement:\n  repositories: partial\nrepositories:\n  app:\n    teams: {extra: read}\n"
	if err := os.WriteFile("hayward.yaml", []byte(partialCfg), 0600); err != nil {
		t.Fatal(err)
	}
	if text := runCLI(t, "--apply", "--verify", "--no-color"); !strings.Contains(text, "2 undeclared") {
		t.Fatalf("expected preserved partial grants to pass verification:\n%s", text)
	}

	onlyInvCfg := "version: 1\norganization: acme\nmembers:\n  alice: {role: admin}\n  newuser: {}\nteams: {}\n"
	if err := os.WriteFile("hayward.yaml", []byte(onlyInvCfg), 0600); err != nil {
		t.Fatal(err)
	}
	rep = decodeJSONCLIReport(t, runCLI(t, "--apply", "--verify", "--only-invites", "--json"))
	if !rep.OK || rep.Verification == nil || !rep.Verification.OK || len(rep.Verification.Waiting) != 1 || len(rep.Verification.Changes) != 0 {
		t.Fatalf("expected waiting invite under --only-invites to pass: %+v", rep.Verification)
	}
}

func TestVerifyRechecksCancelledInvitations(t *testing.T) {
	sim := newSimGitHub(t, "acme")
	sim.addMember("alice", 1, true)
	sim.addMember("lee", 2, false)
	sim.addRepo("app", false)
	sim.repos["app"].invitations = []simRepoInvitation{{id: 2, login: "guest", permission: "admin"}}
	sim.failOnce(func(method, path string, _ []byte) bool {
		return method == http.MethodDelete && path == "/repos/acme/app/invitations/2"
	}, http.StatusNoContent, nil, "")
	cfg := "version: 1\norganization: acme\nrepositories: {app: {collaborators: {lee: read}}}\n"
	if err := os.WriteFile("hayward.yaml", []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	raw, _ := runCLIErr(t, "--apply", "--verify", "--json")
	v := decodeJSONCLIReport(t, raw).Verification
	if v == nil || len(v.Changes) != 1 || v.Changes[0].Op != "cancel_repo_invitation" {
		t.Fatal(raw)
	}
}

func TestCLIVerifyOffboardingAndAudit(t *testing.T) {
	sim := newSimGitHub(t, "acme")
	sim.oauthScopes = "admin:org, repo"
	sim.addMember("alice", 1, true)
	sim.addMember("lee", 2, false)
	sim.addMember("bob", 3, false)
	sim.addMember("sam", 4, false)
	sim.addTeam("parent", "Parent", "", true, "notifications_enabled")
	sim.addTeam("child", "Child", "parent", true, "notifications_enabled")
	sim.addTeam("ops", "Ops", "", true, "notifications_enabled")
	sim.setTeamMember("child", "sam", false)
	sim.setTeamMember("ops", "lee", false)
	sim.addRepo("app", false)
	sim.addRepo("other", false)
	sim.addRepo("secret", false)
	sim.setTeamGrant("parent", "app", "admin")
	sim.setTeamGrant("ops", "app", "push")
	sim.setTeamGrant("ops", "other", "admin")
	sim.invitations = append(sim.invitations, simOrgInvite{id: 70, role: "direct_member", createdAt: time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)})
	sim.repos["secret"].invitations = append(sim.repos["secret"].invitations, simRepoInvitation{id: 71, login: "lee", permission: "push", createdAt: time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC)})

	cfg := "version: 1\norganization: acme\nmembers:\n  alice: {role: admin, id: 1}\n  oldsam: {id: 4}\nteams:\n  parent: {name: Parent}\n  child: {name: Child, parent: parent, members: [oldsam]}\n  ops: {name: Ops}\nrepositories:\n  app:\n    teams: {parent: admin, ops: write}\n    collaborators: {lee: read}\n"
	if err := os.WriteFile("hayward.yaml", []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}

	rep := decodeJSONCLIReport(t, runCLI(t, "--apply", "--verify", "--check-invitations", "--json"))
	if !rep.OK || rep.Verification == nil || !rep.Verification.OK || len(rep.Verification.Offboarding) != 2 {
		t.Fatalf("expected clean offboarding verification: %+v", rep)
	}
	bobRep, leeRep := rep.Verification.Offboarding[0], rep.Verification.Offboarding[1]
	if bobRep.User != "bob" || bobRep.Action != "removed" || len(bobRep.Repositories) != 0 || !slices.Contains(bobRep.Unknowns, "email_only_invitations") {
		t.Fatalf("unexpected bob offboarding report: %+v", bobRep)
	}
	if leeRep.User != "lee" || leeRep.Action != "converted" || len(leeRep.Repositories) != 2 || leeRep.Repositories[0].Repo != "other" || leeRep.Repositories[0].Declared || len(leeRep.PendingRepoInvitations) != 1 || leeRep.PendingRepoInvitations[0].Repo != "secret" {
		t.Fatalf("unexpected lee offboarding report: %+v", leeRep)
	}

	sim.resetLog()
	auditJSON := runCLI(t, "audit", "--user", "lee", "--config", "hayward.yaml", "--json")
	auditText := runCLI(t, "audit", "--user", "oldsam", "--no-color")
	if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
		t.Fatalf("audit made writes: %v", writes)
	}
	var audit access.JSONAuditReport
	if err := json.Unmarshal([]byte(auditJSON), &audit); err != nil || audit.Mode != "audit" || !audit.OK || audit.User != "lee" || len(audit.Repositories) != 2 || len(audit.PendingRepoInvitations) != 1 {
		t.Fatalf("unexpected audit JSON: err=%v audit=%+v", err, audit)
	}
	for _, want := range []string{"acme: audit sam", "app (declared): admin via team:child (inherited from parent)", "hidden private repositories"} {
		if !strings.Contains(auditText, want) {
			t.Errorf("audit text missing %q:\n%s", want, auditText)
		}
	}
	if out, err := runCLIErr(t, "audit", "--user", "bad/user"); !strings.Contains(err.Error(), "audit requires a valid --user") || out != "" {
		t.Fatalf("expected invalid --user error with empty stdout: err=%v out=%q", err, out)
	}
}

func TestCLIEnforceOffboarding(t *testing.T) {
	if out, err := runCLIErr(t, "--enforce-offboarding"); !strings.Contains(err.Error(), "--enforce-offboarding requires --apply and --verify") || out != "" {
		t.Fatalf("unexpected flag error: err=%v out=%q", err, out)
	}
	if out, err := runCLIErr(t, "--apply", "--enforce-offboarding"); !strings.Contains(err.Error(), "--enforce-offboarding requires --apply and --verify") || out != "" {
		t.Fatalf("unexpected flag error without --verify: err=%v out=%q", err, out)
	}

	setup := func(t *testing.T, extraAdminOther, secretInvite, emailInvite bool) *simGitHub {
		t.Helper()
		sim := newSimGitHub(t, "acme")
		sim.oauthScopes = "admin:org, repo"
		sim.addMember("alice", 1, true)
		sim.addMember("lee", 2, false)
		sim.addMember("bob", 3, false)
		sim.addTeam("ops", "Ops", "", true, "notifications_enabled")
		sim.setTeamMember("ops", "lee", false)
		sim.addRepo("api", false)
		sim.addRepo("other", false)
		sim.addRepo("secret", false)
		sim.setTeamGrant("ops", "api", "push")
		if extraAdminOther {
			sim.setTeamGrant("ops", "other", "admin")
		}
		if secretInvite {
			sim.repos["secret"].invitations = append(sim.repos["secret"].invitations, simRepoInvitation{
				id: 81, login: "lee", permission: "push", createdAt: time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC),
			})
		}
		if emailInvite {
			sim.invitations = append(sim.invitations, simOrgInvite{
				id: 82, role: "direct_member", createdAt: time.Date(2026, 1, 4, 0, 0, 0, 0, time.UTC),
			})
		}
		cfg := "version: 1\norganization: acme\nmembers:\n  alice: {role: admin, id: 1}\nteams:\n  ops: {name: Ops}\nrepositories:\n  api:\n    teams: {ops: write}\n    collaborators: {lee: read}\n"
		if err := os.WriteFile("hayward.yaml", []byte(cfg), 0600); err != nil {
			t.Fatal(err)
		}
		return sim
	}

	t.Run("fails on unexpected unmanaged access and pending repo invite without --check-invitations and makes no corrective writes", func(t *testing.T) {
		sim := setup(t, true, true, false)
		raw, err := runCLIErr(t, "--apply", "--verify", "--enforce-offboarding", "--json")
		if !strings.Contains(err.Error(), "offboarding violation") {
			t.Fatalf("expected offboarding violation error, got %v\n%s", err, raw)
		}
		rep := decodeJSONCLIReport(t, raw)
		_, _, writes, _, _, _ := sim.snapshotLogs()
		if rep.Apply == nil || len(writes) != rep.Apply.Applied {
			t.Fatalf("expected no extra corrective writes beyond %d applied, got %v", rep.Apply.Applied, writes)
		}
		if rep.OK || !rep.EnforceOffboarding || rep.Verification == nil || rep.Verification.OK || !rep.Verification.OffboardingEnforced {
			t.Fatalf("unexpected enforced verification header: %+v", rep)
		}
		var lee access.OffboardingEntry
		for _, e := range rep.Verification.Offboarding {
			if e.User == "lee" {
				lee = e
			}
		}
		if lee.UncheckedRepos != 0 || lee.OK == nil || *lee.OK || len(lee.Violations) != 2 {
			t.Fatalf("expected full invitation coverage and 2 violations for lee, got %+v", lee)
		}
		joined := strings.Join(lee.Violations, "\n")
		if !strings.Contains(joined, "unexpected admin access on other") || !strings.Contains(joined, "unexpected pending repository invitation on secret") {
			t.Fatalf("unexpected lee violations: %v", lee.Violations)
		}
	})

	t.Run("fails as unverifiable on email-only invitation and renders text diagnostics", func(t *testing.T) {
		sim := setup(t, false, false, true)
		text, err := runCLIErr(t, "--apply", "--verify", "--enforce-offboarding", "--no-color")
		if !strings.Contains(err.Error(), "unverifiable offboarding outcome") {
			t.Fatalf("expected unverifiable error, got %v\n%s", err, text)
		}
		if _, _, writes, _, _, _ := sim.snapshotLogs(); len(writes) != 3 {
			t.Fatalf("expected no extra corrective writes, got %v", writes)
		}
		if !strings.Contains(text, "unverifiable: cannot rule out 1 email-only invitation without a GitHub login") {
			t.Fatalf("missing unverifiable diagnostic in text:\n%s", text)
		}
	})

	t.Run("succeeds when conversion retains only configured direct grant at allowed permission", func(t *testing.T) {
		setup(t, false, false, false)
		rep := decodeJSONCLIReport(t, runCLI(t, "--apply", "--verify", "--enforce-offboarding", "--json"))
		if !rep.OK || rep.Verification == nil || !rep.Verification.OK || !rep.Verification.OffboardingEnforced || len(rep.Verification.Offboarding) != 2 {
			t.Fatalf("expected clean enforced offboarding: %+v", rep)
		}
		for _, e := range rep.Verification.Offboarding {
			if !e.Enforced || e.OK == nil || !*e.OK || len(e.Violations) != 0 || len(e.Unverifiable) != 0 || e.UncheckedRepos != 0 {
				t.Fatalf("unexpected offboarding entry %+v", e)
			}
		}
	})

	t.Run("fails when retained direct grant on allowed repo exceeds configured permission", func(t *testing.T) {
		sim := setup(t, false, false, false)
		sim.failOnce(func(method, path string, _ []byte) bool {
			return method == http.MethodPut && path == "/repos/acme/api/collaborators/lee"
		}, http.StatusNoContent, nil, "")
		raw, err := runCLIErr(t, "--apply", "--verify", "--enforce-offboarding", "--json")
		if !strings.Contains(err.Error(), "offboarding violation") {
			t.Fatalf("expected offboarding violation when lee keeps push > pull on api, got %v\n%s", err, raw)
		}
		rep := decodeJSONCLIReport(t, raw)
		var lee access.OffboardingEntry
		for _, e := range rep.Verification.Offboarding {
			if e.User == "lee" {
				lee = e
			}
		}
		if lee.OK == nil || *lee.OK || !slices.ContainsFunc(lee.Violations, func(s string) bool {
			return strings.Contains(s, "exceeds allowed pull")
		}) {
			t.Fatalf("expected over-privileged grant violation on api, got %+v", lee)
		}
	})
}
