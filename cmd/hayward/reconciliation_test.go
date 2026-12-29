package main

import (
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/jcradock/hayward/internal/config"
)

func TestCLIReconcilesTeamGrant(t *testing.T) {
	sim := newSimGitHub(t, "acme")
	sim.addMember("alice", 1, true)
	sim.addTeam("core", "Core", "", true, "notifications_enabled")
	sim.addRepo("service", false)
	sim.setTeamGrant("core", "service", "push")

	runCLI(t, "import", "--org", "acme")
	exported, err := os.ReadFile("hayward.yaml")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := config.ParseStandalone(exported)
	if err != nil {
		t.Fatalf("imported YAML invalid: %v\n%s", err, string(exported))
	}
	if got := parsed.Repos["service"].Teams["core"]; got != "push" {
		t.Fatalf("imported core grant on service = %q, want push", got)
	}
	runCLI(t, "plan", "--strict")
	if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
		t.Fatalf("import or preview wrote to GitHub: %v", writes)
	}

	// Simulate a manual elevation outside Hayward.
	sim.setTeamGrant("core", "service", "admin")
	runCLI(t, "plan")
	if _, err := runCLIErr(t, "plan", "--strict"); !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("unexpected strict error: %v", err)
	}
	if _, err := runCLIErr(t, "apply", "--max-changes", "0"); !strings.Contains(err.Error(), "--max-changes=0") {
		t.Fatalf("expected --max-changes=0 failure, got: %v", err)
	}
	if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 || sim.effectiveTeamRepo("core", "service") != "admin" {
		t.Fatalf("preview or blocked apply modified access: writes=%v grant=%s", writes, sim.effectiveTeamRepo("core", "service"))
	}

	runCLI(t, "apply")
	_, attempts, applied, _, _, _ := sim.snapshotLogs()
	if len(attempts) != 1 || len(applied) != 1 || sim.effectiveTeamRepo("core", "service") != "push" {
		t.Fatalf("attempts=%v applied=%v grant=%s", attempts, applied, sim.effectiveTeamRepo("core", "service"))
	}

	sim.resetLog()
	runCLI(t, "plan", "--strict")
	runCLI(t, "apply")
	if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
		t.Fatalf("rerun repeated writes: %v", writes)
	}
}

func TestCLIComplexOrgNestedTeamsAndPartialFailureRecovery(t *testing.T) {
	sim := newSimGitHub(t, "northwind")
	sim.addMember("alice", 1, true)
	sim.addMember("bob", 2, false)
	sim.addMember("carol", 3, false)
	sim.addMember("dave", 4, false)
	sim.addExternalUser("eve", 5)

	// 3-level nested team hierarchy plus a secret unnested team.
	sim.addTeam("engineering", "Engineering", "", true, "notifications_enabled")
	sim.setTeamMember("engineering", "alice", true)
	sim.setTeamMember("engineering", "bob", false)

	sim.addTeam("platform", "Platform", "engineering", true, "notifications_enabled")
	sim.setTeamMember("platform", "bob", true)
	sim.setTeamMember("platform", "carol", false)

	sim.addTeam("storage", "Storage", "platform", true, "notifications_enabled")
	sim.setTeamMember("storage", "dave", false)

	sim.addTeam("security", "Security", "", false, "notifications_disabled")
	sim.setTeamMember("security", "alice", true)

	sim.addRepo("api", false)
	sim.addRepo("docs", false)
	sim.addRepo("legacy", true)

	// Parent/child/grandchild grants: docs is inherited through the hierarchy;
	// api has explicit overrides at each level.
	sim.setTeamGrant("engineering", "api", "pull")
	sim.setTeamGrant("platform", "api", "push")
	sim.setTeamGrant("storage", "api", "maintain")
	sim.setTeamGrant("engineering", "docs", "pull")
	sim.setTeamGrant("engineering", "legacy", "pull")

	// Phase 1: Import, verify structural hierarchy & inheritance elision, validate offline, strict preview.
	runCLI(t, "import", "--org", "northwind")
	exported, err := os.ReadFile("hayward.yaml")
	if err != nil {
		t.Fatal(err)
	}
	imported, err := config.ParseStandalone(exported)
	if err != nil {
		t.Fatalf("imported YAML invalid: %v\n%s", err, string(exported))
	}
	if imported.Teams["platform"].Parent != "engineering" || imported.Teams["storage"].Parent != "platform" {
		t.Fatalf("nested team parents not preserved: %+v", imported.Teams)
	}
	if imported.Teams["security"].Privacy != "secret" || imported.Teams["security"].Notifications != "notifications_disabled" {
		t.Fatalf("secret team settings not preserved: %+v", imported.Teams["security"])
	}
	if got := imported.Repos["docs"].Teams; len(got) != 1 || got["engineering"] != "pull" {
		t.Fatalf("expected only root engineering grant on docs (inherited grants elided), got %v", got)
	}
	if got := imported.Repos["api"].Teams; got["engineering"] != "pull" || got["platform"] != "push" || got["storage"] != "maintain" {
		t.Fatalf("unexpected api grants: %v", got)
	}
	if got := imported.Repos["legacy"].Teams; got["engineering"] != "pull" {
		t.Fatalf("archived repo grant not imported: %v", got)
	}

	reqs, writes, _, roleReads, rateLimitReads, sourceQueries := sim.snapshotLogs()
	if len(writes) != 0 || roleReads != 0 || rateLimitReads != 0 || sourceQueries != 0 {
		t.Fatalf("import violated least-privilege reads: writes=%v roles=%d rateLimit=%d permissionSources=%d", writes, roleReads, rateLimitReads, sourceQueries)
	}
	if slices.Contains(reqs, "GET /repos/northwind/legacy/invitations") {
		t.Fatal("import requested invitations for an archived repository")
	}

	sim.resetLog()
	t.Setenv("GITHUB_TOKEN", "")
	runCLI(t, "validate")
	if reqs, _, _, _, _, _ := sim.snapshotLogs(); len(reqs) != 0 {
		t.Fatalf("validate contacted GitHub: %v", reqs)
	}
	t.Setenv("GITHUB_TOKEN", sim.token)
	runCLI(t, "plan", "--strict")
	if _, writes, _, roleReads, _, _ := sim.snapshotLogs(); len(writes) != 0 || roleReads != 0 {
		t.Fatalf("strict preview wrote or read roles: writes=%v roleReads=%d", writes, roleReads)
	}

	// Phase 2: Declare a new nested branch (engineering -> infra -> deploy),
	// invite eve into deploy, and inject live drift on existing teams/repos.
	desiredYAML := `version: 1
organization: northwind
members:
  alice: {role: admin, id: 1}
  bob: {id: 2}
  carol: {id: 3}
  dave: {id: 4}
  eve: {}
teams:
  engineering:
    name: Engineering
    maintainers: [alice]
    members: [bob]
  platform:
    name: Platform
    parent: engineering
    maintainers: [bob]
    members: [carol]
  storage:
    name: Storage
    parent: platform
    members: [dave]
  infra:
    name: Infra
    parent: engineering
    maintainers: [bob]
  deploy:
    name: Deploy
    parent: infra
    members: [carol, eve]
  security:
    name: Security
    privacy: secret
    notification_setting: notifications_disabled
    maintainers: [alice]
repositories:
  api:
    teams:
      engineering: read
      platform: write
      storage: maintain
      deploy: write
  docs:
    teams:
      engineering: read
  legacy:
    teams:
      engineering: read
`
	if err := os.WriteFile("hayward.yaml", []byte(desiredYAML), 0600); err != nil {
		t.Fatal(err)
	}
	// Live drift outside Hayward: storage elevated on api, platform given a direct
	// override on docs (which should revert to inherited read from engineering),
	// and dave added to secret security team.
	sim.setTeamGrant("storage", "api", "admin")
	sim.setTeamGrant("platform", "docs", "push")
	sim.setTeamMember("security", "dave", false)

	sim.resetLog()
	runCLI(t, "plan")
	if _, err := runCLIErr(t, "plan", "--strict"); !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("unexpected strict error: %v", err)
	}
	if _, err := runCLIErr(t, "apply", "--max-removals", "0"); !strings.Contains(err.Error(), "--max-removals=0") {
		t.Fatalf("expected --max-removals=0 failure, got: %v", err)
	}
	if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
		t.Fatalf("preview or removal-capped apply wrote to GitHub: %v", writes)
	}

	// Phase 3: Partial failure during apply.
	// Inject a transient 502 on POST creating team "Deploy" (POST is not retried).
	// Parent "Infra" creation and independent drift fixes should succeed while
	// Deploy and its dependent changes (inviting eve, adding carol, api grant) fail.
	deployFaultHits := 0
	sim.failOnce(func(method, path string, body []byte) bool {
		if method == http.MethodPost && path == "/orgs/northwind/teams" && strings.Contains(string(body), `"Deploy"`) {
			deployFaultHits++
			return true
		}
		return false
	}, http.StatusBadGateway, nil, `{"message":"temporary upstream failure"}`)

	sim.resetLog()
	_, err = runCLIErr(t, "apply")
	if !strings.Contains(err.Error(), "502") || strings.Count(err.Error(), "team deploy was not created") != 3 {
		t.Fatalf("expected 502 and 3 refused dependent writes for deploy, got: %v", err)
	}

	_, run1Attempts, run1Applied, _, _, _ := sim.snapshotLogs()
	if deployFaultHits != 1 {
		t.Fatalf("expected deploy creation 502 fault exactly once, got %d", deployFaultHits)
	}
	wantRun1Attempts := []string{
		"POST /orgs/northwind/teams -> 201",
		"POST /orgs/northwind/teams -> 502",
		"PUT /orgs/northwind/teams/infra/memberships/bob -> 200",
		"DELETE /orgs/northwind/teams/security/memberships/dave -> 204",
		"PUT /orgs/northwind/teams/storage/repos/northwind/api -> 204",
		"DELETE /orgs/northwind/teams/platform/repos/northwind/docs -> 204",
	}
	if !slices.Equal(run1Attempts, wantRun1Attempts) {
		t.Fatalf("run 1 attempted writes =\n  %v\nwant:\n  %v", run1Attempts, wantRun1Attempts)
	}
	wantRun1Applied := []string{
		"POST /orgs/northwind/teams",
		"PUT /orgs/northwind/teams/infra/memberships/bob",
		"DELETE /orgs/northwind/teams/security/memberships/dave",
		"PUT /orgs/northwind/teams/storage/repos/northwind/api",
		"DELETE /orgs/northwind/teams/platform/repos/northwind/docs",
	}
	if !slices.Equal(run1Applied, wantRun1Applied) {
		t.Fatalf("run 1 applied writes = %v, want %v", run1Applied, wantRun1Applied)
	}
	// Verify partial state persisted accurately, including platform falling back to
	// its inherited read grant on docs from engineering.
	sim.mu.Lock()
	infraTeam, hasInfra := sim.teams["infra"]
	_, hasDeploy := sim.teams["deploy"]
	_, daveInSecurity := sim.teams["security"].members["dave"]
	inviteCount := len(sim.invitations)
	sim.mu.Unlock()
	if !hasInfra || infraTeam.parent != "engineering" || !infraTeam.members["bob"].maintainer {
		t.Fatalf("infra team not partially reconciled: %+v", infraTeam)
	}
	if hasDeploy || daveInSecurity || inviteCount != 0 || sim.effectiveTeamRepo("storage", "api") != "maintain" || sim.effectiveTeamRepo("platform", "docs") != "pull" {
		t.Fatalf("unexpected partial state: hasDeploy=%v daveInSecurity=%v invites=%d storageOnAPI=%s platformOnDocs=%s", hasDeploy, daveInSecurity, inviteCount, sim.effectiveTeamRepo("storage", "api"), sim.effectiveTeamRepo("platform", "docs"))
	}

	// Preview must still report drift until recovery finishes.
	sim.resetLog()
	if _, err := runCLIErr(t, "plan", "--strict"); !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("unexpected strict error after partial failure: %v", err)
	}
	if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
		t.Fatalf("strict check after partial failure wrote: %v", writes)
	}

	// Phase 4: Recovery apply must complete only the remaining changes without repeating writes.
	sim.resetLog()
	runCLI(t, "apply")
	_, run2Attempts, run2Applied, _, _, _ := sim.snapshotLogs()
	wantRun2Attempts := []string{
		"POST /orgs/northwind/teams -> 201",
		"POST /orgs/northwind/invitations -> 201",
		"PUT /orgs/northwind/teams/deploy/memberships/carol -> 200",
		"PUT /orgs/northwind/teams/deploy/repos/northwind/api -> 204",
	}
	wantRun2Applied := []string{
		"POST /orgs/northwind/teams",
		"POST /orgs/northwind/invitations",
		"PUT /orgs/northwind/teams/deploy/memberships/carol",
		"PUT /orgs/northwind/teams/deploy/repos/northwind/api",
	}
	if !slices.Equal(run2Attempts, wantRun2Attempts) || !slices.Equal(run2Applied, wantRun2Applied) {
		t.Fatalf("recovery writes repeated or unexpected:\n  attempts=%v (want %v)\n  applied=%v (want %v)", run2Attempts, wantRun2Attempts, run2Applied, wantRun2Applied)
	}

	sim.mu.Lock()
	deployTeam := sim.teams["deploy"]
	var eveInvite *simOrgInvite
	if len(sim.invitations) == 1 {
		inv := sim.invitations[0]
		eveInvite = &inv
	}
	sim.mu.Unlock()
	if deployTeam == nil || deployTeam.parent != "infra" || deployTeam.members["carol"].login != "carol" {
		t.Fatalf("deploy team not properly created/populated: %+v", deployTeam)
	}
	if eveInvite == nil || eveInvite.login != "eve" || !slices.Equal(eveInvite.teamIDs, []int64{deployTeam.id}) {
		t.Fatalf("unexpected eve invitation: %+v (deploy id=%d)", eveInvite, deployTeam.id)
	}
	if sim.effectiveTeamRepo("deploy", "api") != "push" || sim.effectiveTeamRepo("deploy", "docs") != "pull" {
		t.Fatalf("unexpected deploy repo permissions: api=%s docs=%s", sim.effectiveTeamRepo("deploy", "api"), sim.effectiveTeamRepo("deploy", "docs"))
	}

	// Phase 5: Convergence without repeat writes, both before and after invite acceptance.
	sim.resetLog()
	runCLI(t, "plan", "--strict")
	runCLI(t, "apply")
	if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
		t.Fatalf("converged rerun wrote to GitHub: %v", writes)
	}

	sim.acceptOrgInvite("eve")
	sim.resetLog()
	runCLI(t, "plan", "--strict")
	runCLI(t, "apply")
	if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
		t.Fatalf("post-acceptance rerun wrote to GitHub: %v", writes)
	}
	sim.mu.Lock()
	_, eveActive := sim.members["eve"]
	_, eveInDeploy := sim.teams["deploy"].members["eve"]
	sim.mu.Unlock()
	if !eveActive || !eveInDeploy {
		t.Fatalf("eve missing after acceptance: active=%v inDeploy=%v", eveActive, eveInDeploy)
	}
}
