package main

import (
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestCLIConvertMemberConvergesAcrossManagedAndUnmanagedRepos(t *testing.T) {
	sim := newSimGitHub(t, "acme")
	sim.oauthScopes = "admin:org, repo"
	sim.addMember("alice", 1, true)
	sim.addMember("guest", 2, false)
	sim.addTeam("core", "Core", "", true, "notifications_enabled")
	sim.setTeamMember("core", "alice", true)
	sim.setTeamMember("core", "guest", false)
	sim.addRepo("app", false)
	sim.addRepo("secret", false)
	sim.addRepo("side", false)
	sim.setTeamGrant("core", "app", "push")
	sim.setTeamGrant("core", "secret", "admin")
	sim.setTeamGrant("core", "side", "pull")
	sim.setCollaborator("app", "guest", "pull")
	sim.setCollaborator("secret", "guest", "push")

	cfg := `version: 1
organization: acme
members:
  alice: {role: admin, id: 1}
teams:
  core:
    name: Core
    maintainers: [alice]
repositories:
  app:
    teams:
      core: write
    collaborators:
      guest: read
  secret:
    teams:
      core: admin
`
	if err := os.WriteFile("hayward.yaml", []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}

	sim.resetLog()
	runCLI(t, "apply")
	sim.mu.Lock()
	_, guestIsMember := sim.members["guest"]
	appCollab, hasApp := sim.repos["app"].collaborators["guest"]
	_, hasSecret := sim.repos["secret"].collaborators["guest"]
	_, hasSide := sim.repos["side"].collaborators["guest"]
	sim.mu.Unlock()
	if guestIsMember || !hasApp || appCollab.permission != "pull" || hasSecret || !hasSide {
		t.Fatalf("unexpected post-conversion state: member=%v app=%v/%q secret=%v side=%v", guestIsMember, hasApp, appCollab.permission, hasSecret, hasSide)
	}

	sim.resetLog()
	runCLI(t, "plan", "--strict")
	runCLI(t, "apply")
	if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
		t.Fatalf("converged rerun wrote to GitHub: %v", writes)
	}

	sim2 := newSimGitHub(t, "acme")
	sim2.oauthScopes = "admin:org, repo"
	sim2.addMember("alice", 1, true)
	sim2.addMember("bob", 2, false)
	sim2.addTeam("a", "A", "", true, "notifications_enabled")
	sim2.addTeam("b", "B", "", true, "notifications_enabled")
	sim2.addTeam("z", "Z", "b", true, "notifications_enabled")
	sim2.setTeamMember("z", "bob", false)
	sim2.addRepo("app", false)
	sim2.setCollaborator("app", "bob", "pull")
	sim2.addRepo("secret", false)
	sim2.setTeamGrant("a", "secret", "admin")
	cfg2 := `version: 1
organization: acme
members:
  alice: {role: admin}
teams:
  a: {name: A}
  b: {name: B, parent: a}
  z: {name: Z, parent: b}
repositories:
  app:
    collaborators: {bob: read}
  secret:
    teams: {a: admin}
`
	if err := os.WriteFile("hayward.yaml", []byte(cfg2), 0600); err != nil {
		t.Fatal(err)
	}
	runCLI(t, "apply")
	sim2.mu.Lock()
	_, bobOnSecret := sim2.repos["secret"].collaborators["bob"]
	sim2.mu.Unlock()
	if bobOnSecret {
		t.Fatal("converted member retained admin on secret via ancestor reparenting")
	}
	sim2.resetLog()
	runCLI(t, "plan", "--strict")
	if _, writes, _, _, _, _ := sim2.snapshotLogs(); len(writes) != 0 {
		t.Fatalf("converged rerun wrote to GitHub: %v", writes)
	}
}

func TestCLIPendingInvitationMismatchesBlockAndMatchingWaits(t *testing.T) {
	sim := newSimGitHub(t, "acme")
	sim.oauthScopes = "admin:org, repo"
	sim.addMember("alice", 1, true)
	sim.addExternalUser("newuser", 2)
	sim.addExternalUser("guest", 3)
	sim.addRepo("app", false)
	sim.invitations = []simOrgInvite{{id: 10, login: "newuser", role: "admin", createdAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}}
	sim.repos["app"].invitations = []simRepoInvitation{{id: 20, login: "guest", permission: "admin", createdAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}}

	cfg := `version: 1
organization: acme
members:
  alice: {role: admin, id: 1}
  newuser: {role: member}
repositories:
  app:
    collaborators:
      guest: read
`
	if err := os.WriteFile("hayward.yaml", []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}

	sim.resetLog()
	out, err := runCLIErr(t, "plan", "--strict")
	if !strings.Contains(err.Error(), "blocked") || !strings.Contains(out, "newuser") || !strings.Contains(out, "guest") {
		t.Fatalf("expected strict preview to block on mismatched invitations, got err=%v\n%s", err, out)
	}
	out, err = runCLIErr(t, "apply")
	if !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("expected apply to refuse mismatched invitations, got err=%v\n%s", err, out)
	}
	if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
		t.Fatalf("blocked invitation mismatch wrote to GitHub: %v", writes)
	}

	sim.invitations[0].role = "direct_member"
	sim.repos["app"].invitations[0].permission = "pull"
	sim.resetLog()
	out = runCLI(t, "plan", "--strict")
	if !strings.Contains(out, "WAITING (2)") {
		t.Fatalf("expected matching invitations in WAITING, got:\n%s", out)
	}
	if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
		t.Fatalf("matching invitations wrote to GitHub: %v", writes)
	}
}

func TestCLIOnlyInvitesUsesActualSeatsAndExistingTeams(t *testing.T) {
	t.Run("phantom seat from filtered removal blocks preview and apply identically", func(t *testing.T) {
		sim := newSimGitHub(t, "acme")
		sim.seats = 2
		sim.filledSeats = 2
		sim.addMember("alice", 1, true)
		sim.addMember("departing", 2, false)
		sim.addExternalUser("newuser", 3)

		cfg := `version: 1
organization: acme
members:
  alice: {role: admin, id: 1}
  newuser: {}
`
		if err := os.WriteFile("hayward.yaml", []byte(cfg), 0600); err != nil {
			t.Fatal(err)
		}

		sim.resetLog()
		previewOut, previewErr := runCLIErr(t, "plan", "--only-invites")
		if !strings.Contains(previewErr.Error(), "blocked") || !strings.Contains(previewOut, "no seat left to invite newuser") {
			t.Fatalf("expected --only-invites preview to block for 0 actual seats, got err=%v\n%s", previewErr, previewOut)
		}
		if strings.Contains(previewOut, "invite newuser as") {
			t.Fatalf("preview must not plan invite when 0 actual seats exist:\n%s", previewOut)
		}

		applyOut, applyErr := runCLIErr(t, "apply", "--only-invites")
		if !strings.Contains(applyErr.Error(), "blocked") || !strings.Contains(applyOut, "no seat left to invite newuser") {
			t.Fatalf("expected apply --only-invites to block identically, got err=%v\n%s", applyErr, applyOut)
		}
		if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
			t.Fatalf("blocked --only-invites wrote to GitHub: %v", writes)
		}
	})

	t.Run("blocks missing team required by new invite and leaves unrelated missing teams out of scope", func(t *testing.T) {
		sim := newSimGitHub(t, "acme")
		sim.seats = 5
		sim.filledSeats = 1
		sim.addMember("alice", 1, true)
		sim.addExternalUser("newuser", 3)
		core := sim.addTeam("core", "Core", "", true, "notifications_enabled")
		sim.setTeamMember("core", "alice", true)

		blockedCfg := `version: 1
organization: acme
members:
  alice: {role: admin, id: 1}
  newuser: {}
teams:
  core:
    name: Core
    maintainers: [alice]
    members: [newuser]
  graviton:
    name: Graviton
    members: [newuser]
`
		if err := os.WriteFile("hayward.yaml", []byte(blockedCfg), 0600); err != nil {
			t.Fatal(err)
		}

		sim.resetLog()
		previewOut, previewErr := runCLIErr(t, "plan", "--only-invites")
		if !strings.Contains(previewErr.Error(), "blocked") || !strings.Contains(previewOut, "graviton") {
			t.Fatalf("expected --only-invites preview to block for missing team graviton, got err=%v\n%s", previewErr, previewOut)
		}
		applyOut, applyErr := runCLIErr(t, "apply", "--only-invites", "--json")
		if !strings.Contains(applyErr.Error(), "blocked") || !strings.Contains(applyOut, "graviton") {
			t.Fatalf("expected apply --only-invites --json to block identically, got err=%v\n%s", applyErr, applyOut)
		}
		if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
			t.Fatalf("blocked --only-invites wrote to GitHub: %v", writes)
		}

		allowedCfg := `version: 1
organization: acme
members:
  alice: {role: admin, id: 1}
  newuser: {}
teams:
  core:
    name: Core
    maintainers: [alice]
    members: [newuser]
  unrelated:
    name: Unrelated
    maintainers: [alice]
`
		if err := os.WriteFile("hayward.yaml", []byte(allowedCfg), 0600); err != nil {
			t.Fatal(err)
		}

		sim.resetLog()
		previewOut = runCLI(t, "plan", "--only-invites")
		if !strings.Contains(previewOut, "+ invite newuser as a member, joining core") || strings.Contains(previewOut, "unrelated") {
			t.Fatalf("preview must list only existing team core, got:\n%s", previewOut)
		}
		previewJSON := runCLI(t, "plan", "--only-invites", "--json")
		if !strings.Contains(previewJSON, `"teams": [`) || !strings.Contains(previewJSON, `"core"`) || strings.Contains(previewJSON, "unrelated") {
			t.Fatalf("JSON preview must list only existing team core, got:\n%s", previewJSON)
		}
		if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
			t.Fatalf("preview wrote to GitHub: %v", writes)
		}

		applyOut = runCLI(t, "apply", "--only-invites")
		if !strings.Contains(applyOut, "done: invite newuser as a member, joining core") {
			t.Fatalf("apply output did not match preview:\n%s", applyOut)
		}
		sim.mu.Lock()
		invs := slices.Clone(sim.invitations)
		_, unrelatedCreated := sim.teams["unrelated"]
		sim.mu.Unlock()
		if unrelatedCreated || len(invs) != 1 || invs[0].login != "newuser" || !slices.Equal(invs[0].teamIDs, []int64{core.id}) {
			t.Fatalf("unexpected post-apply invite state: unrelatedCreated=%v invs=%+v", unrelatedCreated, invs)
		}
	})
}
