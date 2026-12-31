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

	if out, err := runCLIErr(t, "plan", "--verify"); !strings.Contains(err.Error(), "not defined: -verify") || out != "" {
		t.Fatalf("plan --verify: err=%v out=%q", err, out)
	}

	raw, err := runCLIErr(t, "apply", "--verify", "--json")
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
	rawErr, err := runCLIErr(t, "apply", "--verify", "--json")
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
	if text := runCLI(t, "apply", "--verify", "--no-color"); !strings.Contains(text, "2 undeclared") {
		t.Fatalf("expected preserved partial grants to pass verification:\n%s", text)
	}

	onlyInvCfg := "version: 1\norganization: acme\nmembers:\n  alice: {role: admin}\n  newuser: {}\nteams: {}\n"
	if err := os.WriteFile("hayward.yaml", []byte(onlyInvCfg), 0600); err != nil {
		t.Fatal(err)
	}
	rep = decodeJSONCLIReport(t, runCLI(t, "apply", "--verify", "--only-invites", "--json"))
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
	raw, _ := runCLIErr(t, "apply", "--verify", "--json")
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

	rep := decodeJSONCLIReport(t, runCLI(t, "apply", "--verify", "--check-invitations", "--json"))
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

func TestCLIAuditRepo(t *testing.T) {
	sim := newSimGitHub(t, "acme")
	sim.oauthScopes = "admin:org, repo"
	sim.defaultRepoPermission = "pull"
	sim.addMember("alice", 1, true)
	sim.addMember("bob", 2, false)
	sim.addMember("carol", 3, false)
	sim.addMember("dave", 4, false)
	sim.addExternalUser("guest", 5)
	sim.addTeam("billing", "Billing", "", true, "notifications_enabled")
	sim.addTeam("billing-sub", "Billing Sub", "billing", true, "notifications_enabled")
	sim.setTeamMember("billing", "bob", false)
	sim.setTeamMember("billing-sub", "carol", false)
	sim.addRepo("payments", false)
	sim.addRepo("other", false)
	sim.addRepo("secret", false)
	sim.repoAliases["old-payments"] = "payments"
	sim.setTeamGrant("billing", "payments", "push")
	sim.setCollaborator("payments", "guest", "pull")
	sim.repos["payments"].invitations = []simRepoInvitation{
		{id: 91, login: "heidi", permission: "pull", createdAt: time.Date(2026, 1, 4, 0, 0, 0, 0, time.UTC)},
	}
	sim.repos["secret"].invitations = []simRepoInvitation{
		{id: 92, login: "hidden", permission: "admin"},
	}
	sim.invitations = []simOrgInvite{
		{id: 93, login: "ivan", role: "admin", createdAt: time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC)},
	}

	cfg := "version: 1\norganization: acme\nmembers:\n  alice: {role: admin, id: 1}\n  bob: {id: 2}\nteams:\n  billing: {name: Billing, members: [bob]}\nrepositories:\n  payments:\n    teams: {billing: write}\n"
	if err := os.WriteFile("hayward.yaml", []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}

	sim.resetLog()
	auditJSON := runCLI(t, "audit", "--repo", "payments", "--json")
	reqs, writes, _, _, _, _ := sim.snapshotLogs()
	if len(writes) != 0 {
		t.Fatalf("audit --repo made writes: %v", writes)
	}
	if !slices.Contains(reqs, "GET /repos/acme/payments/invitations") {
		t.Fatalf("expected invitation check for payments, got %v", reqs)
	}
	for _, forbidden := range []string{"GET /repos/acme/other/invitations", "GET /repos/acme/secret/invitations"} {
		if slices.Contains(reqs, forbidden) {
			t.Fatalf("audit --repo checked unrelated repository invitations (%s): %v", forbidden, reqs)
		}
	}

	var report access.JSONRepoAuditReport
	if err := json.Unmarshal([]byte(auditJSON), &report); err != nil {
		t.Fatalf("failed to decode repo audit JSON: %v\n%s", err, auditJSON)
	}
	if report.Mode != "audit" || !report.OK || report.Repo != "payments" || !report.Declared || !report.InvitationsChecked ||
		report.BaseAccess == nil || report.BaseAccess.AdditionalMembers != 1 || len(report.Users) != 4 || len(report.Teams) != 2 ||
		len(report.PendingRepoInvitations) != 1 || len(report.PendingOrgInvitations) != 1 {
		t.Fatalf("unexpected repo audit JSON: %+v", report)
	}

	text := runCLI(t, "audit", "--repo", "old-payments", "--no-color")
	for _, want := range []string{
		"acme: audit payments",
		"Repository: payments (declared)",
		"alice (org owner, declared): admin via org owner, org base permission",
		"carol (member, undeclared): push via org base permission, team:billing-sub (inherited from billing) [masked_team_grant]",
		"guest (outside collaborator, undeclared): pull via direct",
		"+ 1 other active organisation member: pull via org base permission",
		"~ repository: heidi: pull (sent 4 Jan)",
		"~ organisation: ivan (admin): admin (sent 5 Jan)",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("repo audit text missing %q:\n%s", want, text)
		}
	}

	if out, err := runCLIErr(t, "audit", "--repo", "missing-repo", "--json"); !strings.Contains(err.Error(), `repository "missing-repo" was not found in acme`) || out != "" {
		t.Fatalf("expected missing repo error with empty stdout: err=%v out=%q", err, out)
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"audit"}, "audit requires --user or --repo"},
		{[]string{"audit", "--user", "alice", "--repo", "payments"}, "audit accepts either --user or --repo, not both"},
		{[]string{"audit", "--repo", "bad/repo"}, "audit requires a valid --repo"},
		{[]string{"audit", "--repo", ".."}, "audit requires a valid --repo"},
	} {
		if out, err := runCLIErr(t, tc.args...); !strings.Contains(err.Error(), tc.want) || out != "" {
			t.Fatalf("%v: err=%v out=%q, want %q", tc.args, err, out, tc.want)
		}
	}
}

func TestCLIEnforceOffboarding(t *testing.T) {
	for _, scenario := range []string{"declared only", "extra grant and invite", "email only"} {
		t.Run(scenario, func(t *testing.T) {
			sim := newSimGitHub(t, "acme")
			sim.oauthScopes = "admin:org, repo"
			sim.addMember("alice", 1, true)
			sim.addMember("lee", 2, false)
			sim.addTeam("ops", "Ops", "", true, "notifications_enabled")
			sim.setTeamMember("ops", "lee", false)
			sim.addRepo("api", false)
			sim.addRepo("other", false)
			sim.addRepo("secret", false)
			sim.setTeamGrant("ops", "api", "pull")
			if scenario == "extra grant and invite" {
				sim.setTeamGrant("ops", "other", "admin")
				sim.repos["secret"].invitations = []simRepoInvitation{{id: 81, login: "lee", permission: "push"}}
			}
			if scenario == "email only" {
				sim.invitations = []simOrgInvite{{id: 82, role: "direct_member"}}
			}
			cfg := "version: 1\norganization: acme\nmembers: {alice: {role: admin}}\nrepositories: {api: {collaborators: {lee: read}}}\n"
			if err := os.WriteFile("hayward.yaml", []byte(cfg), 0600); err != nil {
				t.Fatal(err)
			}
			var out strings.Builder
			err := run(t.Context(), []string{"apply", "--verify", "--enforce-offboarding", "--json"}, &out)
			rep := decodeJSONCLIReport(t, out.String())
			lee := rep.Verification.Offboarding[0]
			_, _, writes, _, _, _ := sim.snapshotLogs()
			if (err == nil) != (scenario == "declared only") || len(writes) != rep.Apply.Applied ||
				(scenario == "extra grant and invite" && len(lee.Violations) != 2) ||
				(scenario == "email only" && len(lee.Unverifiable) == 0) {
				t.Fatalf("unexpected offboarding result: %v, %+v, writes %v", err, lee, writes)
			}
		})
	}
}

func TestVerifyMemberRemoval(t *testing.T) {
	for _, tc := range []struct {
		name       string
		convert    bool
		staleReads int
		wantOK     bool
		wantReads  int
	}{
		{"immediate", false, 0, true, 2},
		{"delayed", false, 1, true, 3},
		{"persistent", false, 2, false, 3},
		{"conversion delayed", true, 1, true, 3},
		{"conversion persistent", true, 2, false, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sim := newSimGitHub(t, "acme")
			sim.addMember("alice", 1, true)
			sim.addMember("lee", 2, false)
			sim.addRepo("app", false)
			cfg := "version: 1\norganization: acme\nmembers: {alice: {role: admin}}\n"
			if tc.convert {
				sim.oauthScopes = "admin:org, repo"
				sim.setCollaborator("app", "lee", "pull")
				cfg += "repositories: {app: {collaborators: {lee: read}}}\n"
			}
			if err := os.WriteFile("hayward.yaml", []byte(cfg), 0600); err != nil {
				t.Fatal(err)
			}
			reads := 0
			sim.failOnce(func(method, path string, body []byte) bool {
				if path == "/graphql" && strings.Contains(string(body), "membersWithRole(") {
					reads++
				}
				return false
			}, 0, nil, "")
			for range tc.staleReads {
				sim.failOnce(func(method, path string, body []byte) bool {
					return path == "/graphql" && reads > 1 && strings.Contains(string(body), "membersWithRole(")
				}, http.StatusOK, nil, `{"data":{"organization":{"membersWithRole":{"pageInfo":{"hasNextPage":false},"edges":[
					{"role":"ADMIN","node":{"login":"alice","databaseId":1}},
					{"role":"MEMBER","node":{"login":"lee","databaseId":2}}
				]}}}}`)
			}
			var out strings.Builder
			err := run(t.Context(), []string{"apply", "--json", "--verify", "--enforce-offboarding"}, &out)
			rep := decodeJSONCLIReport(t, out.String())
			_, attempts, _, _, _, _ := sim.snapshotLogs()
			if len(attempts) != 1 || reads != tc.wantReads || (err == nil) != tc.wantOK || rep.OK != tc.wantOK {
				t.Fatalf("writes=%v membership reads=%d err=%v", attempts, reads, err)
			}
			v := rep.Verification
			if v == nil || v.OK != tc.wantOK || len(v.Offboarding) != 1 || v.Offboarding[0].ActiveMember == tc.wantOK {
				t.Fatalf("unexpected verification: %+v", v)
			}
		})
	}
}
