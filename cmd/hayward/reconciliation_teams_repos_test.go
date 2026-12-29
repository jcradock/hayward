package main

import (
	"os"
	"slices"
	"testing"
)

func TestCLIInheritedTeamGrantsConvergeInOneRun(t *testing.T) {
	sim := newSimGitHub(t, "acme")
	sim.addMember("alice", 1, true)
	sim.addTeam("engineering", "Engineering", "", true, "notifications_enabled")
	sim.addTeam("platform", "Platform", "engineering", true, "notifications_enabled")
	sim.addTeam("storage", "Storage", "platform", true, "notifications_enabled")
	sim.setTeamMember("engineering", "alice", true)
	sim.addRepo("app", false)
	sim.addRepo("docs", false)
	sim.addRepo("infra", false)
	sim.setTeamGrant("engineering", "app", "push")
	sim.setTeamGrant("engineering", "docs", "admin")
	sim.setTeamGrant("engineering", "infra", "push")

	cfg := `version: 1
organization: acme
members:
  alice: {role: admin, id: 1}
teams:
  engineering:
    name: Engineering
    maintainers: [alice]
  platform:
    name: Platform
  storage:
    name: Storage
    parent: platform
repositories:
  app:
    teams:
      platform: write
  docs:
    teams:
      engineering: read
      storage: write
  infra:
    teams:
      engineering: write
      storage: write
`
	if err := os.WriteFile("hayward.yaml", []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}

	sim.resetLog()
	runCLI(t, "apply")
	if got := sim.effectiveTeamRepo("engineering", "app"); got != "" {
		t.Fatalf("engineering app = %q, want empty", got)
	}
	if got := sim.effectiveTeamRepo("platform", "app"); got != "push" {
		t.Fatalf("platform app = %q, want push", got)
	}
	if got := sim.effectiveTeamRepo("storage", "app"); got != "push" {
		t.Fatalf("storage app = %q, want push (inherited from platform)", got)
	}
	if got := sim.effectiveTeamRepo("engineering", "docs"); got != "pull" {
		t.Fatalf("engineering docs = %q, want pull", got)
	}
	if got := sim.effectiveTeamRepo("storage", "docs"); got != "push" {
		t.Fatalf("storage docs = %q, want push", got)
	}
	if got := sim.effectiveTeamRepo("engineering", "infra"); got != "push" {
		t.Fatalf("engineering infra = %q, want push", got)
	}
	if got := sim.effectiveTeamRepo("storage", "infra"); got != "push" {
		t.Fatalf("storage infra = %q, want push", got)
	}

	sim.resetLog()
	runCLI(t, "plan", "--strict")
	runCLI(t, "apply")
	if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
		t.Fatalf("second run repeated writes after convergence: %v", writes)
	}
}

func TestCLIPartialManagement(t *testing.T) {
	sim := newSimGitHub(t, "acme")
	sim.oauthScopes = "read:org, admin:org, repo"
	sim.addMember("alice", 1, true)
	sim.addMember("bob", 2, false)
	sim.addTeam("core", "Core", "", true, "notifications_enabled")
	sim.addTeam("ops", "Ops", "", true, "notifications_enabled")
	sim.setTeamMember("core", "bob", false)
	sim.addRepo("app", false)
	sim.addRepo("other", false)
	sim.setTeamGrant("core", "app", "admin")
	sim.setTeamGrant("core", "other", "admin")
	sim.setTeamGrant("ops", "app", "push")
	sim.setCollaborator("app", "guest", "pull")
	sim.setCollaborator("app", "bob", "push")
	sim.repos["app"].invitations = []simRepoInvitation{
		{id: 10, login: "old", permission: "push"},
		{id: 11, login: "keep", permission: "pull"},
	}

	cfg := `version: 1
organization: acme
management: {teams: partial, repositories: partial}
teams:
  core: {name: Core}
defaults:
  repositories:
    teams: {ops: read}
repositories:
  app:
    teams: {core: write, ops: none}
    collaborators: {bob: none, old: none}
`
	if err := os.WriteFile("hayward.yaml", []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	runCLI(t, "apply")
	_, _, writes, _, _, _ := sim.snapshotLogs()
	want := []string{
		"DELETE /orgs/acme/teams/core/memberships/bob",
		"PUT /orgs/acme/teams/core/repos/acme/app",
		"DELETE /orgs/acme/teams/ops/repos/acme/app",
		"DELETE /repos/acme/app/collaborators/bob",
		"DELETE /repos/acme/app/invitations/10",
	}
	slices.Sort(writes)
	slices.Sort(want)
	if !slices.Equal(writes, want) || sim.effectiveTeamRepo("core", "app") != "push" {
		t.Fatalf("unexpected writes or grant: %v", writes)
	}
	after := decodeJSONCLIReport(t, runCLI(t, "plan", "--strict", "--json"))
	if after.Summary.TotalChanges != 0 || after.Summary.Undeclared != 4 {
		t.Fatalf("expected preserved team, grant, collaborator and invitation: %+v", after)
	}
}

func TestCLIRenamedMemberCollaboratorAndExternalParent(t *testing.T) {
	sim := newSimGitHub(t, "acme")
	sim.oauthScopes = "read:org, admin:org, repo"
	sim.addMember("alice", 1, true)
	sim.addMember("lee", 2, false)
	sim.addTeam("platform", "Platform", "", true, "notifications_disabled")
	sim.addRepo("app", false)
	sim.setCollaborator("app", "lee", "push")

	cfg := `version: 1
organization: acme
management: {members: authoritative, teams: partial, repositories: partial}
members:
  alice: {role: admin, id: 1}
  oldlee: {id: 2}
teams:
  product:
    name: Product
    parent: platform
    members: [oldlee]
repositories:
  app:
    collaborators: {oldlee: read}
`
	if err := os.WriteFile("hayward.yaml", []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	runCLI(t, "apply")
	reqs, _, writes, _, _, _ := sim.snapshotLogs()
	want := []string{
		"POST /orgs/acme/teams",
		"PUT /orgs/acme/teams/product/memberships/lee",
		"PUT /repos/acme/app/collaborators/lee",
	}
	if !slices.Equal(writes, want) || slices.Contains(reqs, "GET /users/oldlee") || sim.teams["product"].parent != "platform" {
		t.Fatalf("unexpected requests or parent: %v, %v", reqs, sim.teams["product"])
	}
	if report := decodeJSONCLIReport(t, runCLI(t, "plan", "--json")); report.Summary.TotalChanges != 0 || report.Summary.Renamed != 1 {
		t.Fatalf("expected only a rename after apply: %+v", report)
	}
}

func TestCLIRepositoryOverrides(t *testing.T) {
	sim := newSimGitHub(t, "acme")
	sim.oauthScopes = "admin:org, repo"
	sim.addMember("alice", 1, true)
	sim.addTeam("ops", "Ops", "", true, "")
	for _, repo := range []string{"api", "web", "legacy", "other"} {
		sim.addRepo(repo, false)
		sim.setTeamGrant("ops", repo, "admin")
		sim.setCollaborator(repo, "guest", "pull")
	}
	cfg := `version: 1
organization: acme
management: {repositories: partial}
defaults:
  repositories:
    teams: {ops: read}
repositories:
  api: {management: authoritative}
  web: {teams: {ops: none}}
  legacy: {management: unmanaged, collaborators: {ghost: read}}
`
	if err := os.WriteFile("hayward.yaml", []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	runCLI(t, "apply")
	_, _, writes, _, _, _ := sim.snapshotLogs()
	slices.Sort(writes)
	want := []string{
		"DELETE /orgs/acme/teams/ops/repos/acme/web",
		"DELETE /repos/acme/api/collaborators/guest",
		"PUT /orgs/acme/teams/ops/repos/acme/api",
	}
	if !slices.Equal(writes, want) || sim.effectiveTeamRepo("ops", "api") != "pull" {
		t.Fatalf("unexpected writes or grant: %v", writes)
	}
	runCLI(t, "plan", "--strict")
}
