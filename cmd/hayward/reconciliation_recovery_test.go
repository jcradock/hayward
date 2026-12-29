package main

import (
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestCLIRateLimitPartialApplyAndRecovery(t *testing.T) {
	sim := newSimGitHub(t, "acme")
	sim.addMember("alice", 1, true)
	sim.addMember("bob", 2, false)
	sim.addMember("carol", 3, false)
	sim.addMember("dave", 4, false)

	sim.addTeam("engineering", "Engineering", "", true, "notifications_enabled")
	sim.setTeamMember("engineering", "alice", true)

	sim.addTeam("platform", "Platform", "engineering", true, "notifications_enabled")
	sim.setTeamMember("platform", "bob", true)
	sim.setTeamMember("platform", "carol", false)

	sim.addTeam("storage", "Storage", "platform", true, "notifications_enabled")
	sim.setTeamMember("storage", "dave", false)

	sim.addRepo("service", false)
	sim.addRepo("docs", false)
	sim.setTeamGrant("engineering", "docs", "pull")
	sim.setTeamGrant("platform", "service", "push")

	// Start from a clean imported baseline.
	runCLI(t, "import", "--org", "acme")
	runCLI(t, "plan", "--strict")

	// Reparent storage directly under engineering and promote carol on platform,
	// while live GitHub also drifts (dave added to platform, platform elevated on service).
	updatedYAML := `version: 1
organization: acme
members:
  alice: {role: admin, id: 1}
  bob: {id: 2}
  carol: {id: 3}
  dave: {id: 4}
teams:
  engineering:
    name: Engineering
    maintainers: [alice]
  platform:
    name: Platform
    parent: engineering
    maintainers: [bob, carol]
  storage:
    name: Storage
    parent: engineering
    members: [dave]
repositories:
  docs:
    teams:
      engineering: read
  service:
    teams:
      platform: write
`
	if err := os.WriteFile("hayward.yaml", []byte(updatedYAML), 0600); err != nil {
		t.Fatal(err)
	}
	sim.setTeamMember("platform", "dave", false)
	sim.setTeamGrant("platform", "service", "admin")

	// Safety limits block writes before any mutation starts.
	sim.resetLog()
	if _, err := runCLIErr(t, "apply", "--max-changes", "2"); !strings.Contains(err.Error(), "--max-changes=2") {
		t.Fatalf("expected --max-changes=2 failure, got: %v", err)
	}
	if _, err := runCLIErr(t, "apply", "--max-removals", "0"); !strings.Contains(err.Error(), "--max-removals=0") {
		t.Fatalf("expected --max-removals=0 failure, got: %v", err)
	}
	if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
		t.Fatalf("limit-blocked apply wrote to GitHub: %v", writes)
	}

	// Inject a rate limit exceeding --max-wait on the 2nd planned write so Apply
	// stops mid-plan without attempting the 3rd and 4th writes.
	rateLimitHeaders := http.Header{"Retry-After": []string{"120"}}
	sim.failOnce(func(method, path string, _ []byte) bool {
		return method == http.MethodPut && path == "/orgs/acme/teams/platform/memberships/carol"
	}, http.StatusTooManyRequests, rateLimitHeaders, `{"message":"API rate limit exceeded"}`)

	sim.resetLog()
	if _, err := runCLIErr(t, "apply", "--max-wait", "1s"); !strings.Contains(err.Error(), "--max-wait") {
		t.Fatalf("expected rate-limit --max-wait stop error, got: %v", err)
	}

	_, run1Attempts, run1Applied, _, _, _ := sim.snapshotLogs()
	wantRun1Attempts := []string{
		"PATCH /orgs/acme/teams/storage -> 200",
		"PUT /orgs/acme/teams/platform/memberships/carol -> 429",
	}
	wantRun1Applied := []string{"PATCH /orgs/acme/teams/storage"}
	if !slices.Equal(run1Attempts, wantRun1Attempts) || !slices.Equal(run1Applied, wantRun1Applied) {
		t.Fatalf("rate-limited apply did not stop cleanly:\n  attempts=%v (want %v)\n  applied=%v (want %v)", run1Attempts, wantRun1Attempts, run1Applied, wantRun1Applied)
	}

	// Storage has already been reparented under engineering, so it still inherits
	// docs from engineering but no longer inherits service from platform.
	sim.mu.Lock()
	storageParent := sim.teams["storage"].parent
	carolMaintainer := sim.teams["platform"].members["carol"].maintainer
	_, daveStillInPlatform := sim.teams["platform"].members["dave"]
	sim.mu.Unlock()
	if storageParent != "engineering" || carolMaintainer || !daveStillInPlatform || sim.effectiveTeamRepo("platform", "service") != "admin" {
		t.Fatalf("unexpected mid-recovery state: storageParent=%s carolMaint=%v daveInPlatform=%v platformService=%s", storageParent, carolMaintainer, daveStillInPlatform, sim.effectiveTeamRepo("platform", "service"))
	}
	if sim.effectiveTeamRepo("storage", "docs") != "pull" || sim.effectiveTeamRepo("storage", "service") != "" {
		t.Fatalf("reparented inheritance mismatch: docs=%q service=%q", sim.effectiveTeamRepo("storage", "docs"), sim.effectiveTeamRepo("storage", "service"))
	}

	sim.resetLog()
	if _, err := runCLIErr(t, "plan", "--strict"); !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("unexpected strict error after rate-limit stop: %v", err)
	}
	if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
		t.Fatalf("strict check after rate-limit stop wrote: %v", writes)
	}

	// Recovery run completes only the 3 unfinished writes without repeating PATCH storage.
	sim.resetLog()
	runCLI(t, "apply", "--max-wait", "1s")
	_, run2Attempts, run2Applied, _, _, _ := sim.snapshotLogs()
	wantRun2Attempts := []string{
		"PUT /orgs/acme/teams/platform/memberships/carol -> 200",
		"DELETE /orgs/acme/teams/platform/memberships/dave -> 204",
		"PUT /orgs/acme/teams/platform/repos/acme/service -> 204",
	}
	wantRun2Applied := []string{
		"PUT /orgs/acme/teams/platform/memberships/carol",
		"DELETE /orgs/acme/teams/platform/memberships/dave",
		"PUT /orgs/acme/teams/platform/repos/acme/service",
	}
	if !slices.Equal(run2Attempts, wantRun2Attempts) || !slices.Equal(run2Applied, wantRun2Applied) {
		t.Fatalf("recovery writes unexpected:\n  attempts=%v (want %v)\n  applied=%v (want %v)", run2Attempts, wantRun2Attempts, run2Applied, wantRun2Applied)
	}

	// Final convergence check: no writes on strict preview or repeated apply.
	sim.resetLog()
	runCLI(t, "plan", "--strict")
	runCLI(t, "apply")
	if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
		t.Fatalf("converged rerun wrote to GitHub: %v", writes)
	}
	sim.mu.Lock()
	carolMaintainer = sim.teams["platform"].members["carol"].maintainer
	_, daveStillInPlatform = sim.teams["platform"].members["dave"]
	sim.mu.Unlock()
	if !carolMaintainer || daveStillInPlatform || sim.effectiveTeamRepo("platform", "service") != "push" {
		t.Fatalf("final state mismatch: carolMaint=%v daveInPlatform=%v platformService=%s", carolMaintainer, daveStillInPlatform, sim.effectiveTeamRepo("platform", "service"))
	}
}

func TestCLILeastPrivilegeReadsAndSafetyGuards(t *testing.T) {
	t.Run("classic read:org and repo token", func(t *testing.T) {
		sim := newSimGitHub(t, "acme")
		sim.oauthScopes = "read:org, repo"
		sim.addMember("alice", 1, true)
		sim.addTeam("engineering", "Engineering", "", true, "notifications_enabled")
		sim.addTeam("platform", "Platform", "engineering", true, "notifications_enabled")
		sim.setTeamMember("engineering", "alice", true)
		sim.addRepo("service", false)
		sim.addRepo("archive", true)
		sim.setTeamGrant("engineering", "service", "pull")
		sim.setTeamGrant("engineering", "archive", "pull")

		// Ordinary import never touches org roles, rate limit, permissionSources, or archived repo invitations.
		runCLI(t, "import", "--org", "acme")
		reqs, writes, _, roleReads, rateLimitReads, sourceQueries := sim.snapshotLogs()
		if len(writes) != 0 || roleReads != 0 || rateLimitReads != 0 || sourceQueries != 0 {
			t.Fatalf("import exceeded least-privilege reads: writes=%v roles=%d rateLimit=%d permissionSources=%d", writes, roleReads, rateLimitReads, sourceQueries)
		}
		if slices.Contains(reqs, "GET /repos/acme/archive/invitations") {
			t.Fatal("import queried invitations for archived repository")
		}

		// Offline validation needs no token and makes zero HTTP calls.
		sim.resetLog()
		t.Setenv("GITHUB_TOKEN", "")
		runCLI(t, "validate")
		if reqs, _, _, _, _, _ := sim.snapshotLogs(); len(reqs) != 0 {
			t.Fatalf("validate made HTTP requests: %v", reqs)
		}
		t.Setenv("GITHUB_TOKEN", sim.token)

		// Strict preview with --check-invitations stays read-only and skips archived repos and org roles.
		sim.resetLog()
		runCLI(t, "plan", "--strict", "--check-invitations")
		reqs, writes, _, roleReads, rateLimitReads, sourceQueries = sim.snapshotLogs()
		if len(writes) != 0 || roleReads != 0 || rateLimitReads != 0 || sourceQueries != 0 {
			t.Fatalf("strict preview exceeded least-privilege reads: writes=%v roles=%d rateLimit=%d permissionSources=%d", writes, roleReads, rateLimitReads, sourceQueries)
		}
		if slices.Contains(reqs, "GET /repos/acme/archive/invitations") {
			t.Fatal("preview queried invitations for archived repository")
		}

		// Explicit --include-roles fails cleanly under a least-privilege token without emitting YAML.
		sim.resetLog()
		out, err := runCLIErr(t, "import", "--org", "acme", "--include-roles", "--output", "roles.yaml")
		if out != "" || !strings.Contains(err.Error(), "organisation roles") {
			t.Fatalf("expected organisation roles error with empty stdout, got err=%v out=%q", err, out)
		}
		if _, statErr := os.Stat("roles.yaml"); !os.IsNotExist(statErr) {
			t.Fatalf("failed import created roles.yaml: %v", statErr)
		}
		if _, writes, _, roleReads, _, _ := sim.snapshotLogs(); len(writes) != 0 || roleReads == 0 {
			t.Fatalf("expected role read attempt and no writes: writes=%v roleReads=%d", writes, roleReads)
		}

		// Attempting to modify an archived repo blocks apply before any writes occur.
		blockedYAML := `version: 1
organization: acme
members:
  alice: {role: admin, id: 1}
teams:
  engineering:
    name: Engineering
    maintainers: [alice]
  platform:
    name: Platform
    parent: engineering
repositories:
  service:
    teams:
      engineering: read
  archive:
    teams:
      engineering: write
`
		if err := os.WriteFile("hayward.yaml", []byte(blockedYAML), 0600); err != nil {
			t.Fatal(err)
		}
		sim.resetLog()
		out, err = runCLIErr(t, "apply")
		if !strings.Contains(err.Error(), "blocked") || !strings.Contains(out, "repository archive is archived") {
			t.Fatalf("expected archived-repo blocker, got err=%v\n%s", err, out)
		}
		if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
			t.Fatalf("archived-repo blocked apply wrote to GitHub: %v", writes)
		}
	})

	t.Run("scopeless token permissionSources fallback and ambiguous collaborator guard", func(t *testing.T) {
		sim := newSimGitHub(t, "acme")
		sim.oauthScopes = ""
		sim.denyPermissionSources = true
		sim.addMember("alice", 1, true)
		sim.addTeam("core", "Core", "", true, "notifications_enabled")
		sim.setTeamMember("core", "alice", true)
		sim.addRepo("service", false)
		sim.setTeamGrant("core", "service", "push")

		// Without direct collaborators, fallback without permissionSources succeeds for import and preview.
		runCLI(t, "import", "--org", "acme")
		_, writes, _, roleReads, _, sourceQueries := sim.snapshotLogs()
		if len(writes) != 0 || roleReads != 0 || sourceQueries != 1 {
			t.Fatalf("unexpected fallback behavior: writes=%v roles=%d sourceQueries=%d", writes, roleReads, sourceQueries)
		}
		sim.resetLog()
		runCLI(t, "plan", "--strict")
		if _, writes, _, _, _, sourceQueries := sim.snapshotLogs(); len(writes) != 0 || sourceQueries != 1 {
			t.Fatalf("strict preview fallback mismatch: writes=%v sourceQueries=%d", writes, sourceQueries)
		}

		// When a direct collaborator exists and permissionSources is unavailable,
		// import refuses to emit ambiguous YAML and apply blocks with zero writes.
		sim.setCollaborator("service", "guest", "pull")
		sim.resetLog()
		out, err := runCLIErr(t, "import", "--org", "acme", "--output", "ambiguous.yaml")
		if out != "" || !strings.Contains(err.Error(), "cannot verify direct access for guest") {
			t.Fatalf("expected ambiguous collaborator import error with empty stdout, got err=%v out=%q", err, out)
		}
		if _, statErr := os.Stat("ambiguous.yaml"); !os.IsNotExist(statErr) {
			t.Fatalf("failed import created ambiguous.yaml: %v", statErr)
		}
		out, err = runCLIErr(t, "apply")
		if !strings.Contains(err.Error(), "blocked") || !strings.Contains(out, "cannot verify direct access for guest") {
			t.Fatalf("expected ambiguous collaborator blocker, got err=%v\n%s", err, out)
		}
		if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
			t.Fatalf("ambiguous direct collaborator did not block writes: %v", writes)
		}
	})
}
