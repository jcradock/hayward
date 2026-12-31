package access

import (
	"slices"
	"testing"

	"github.com/jcradock/hayward/internal/config"
	"github.com/jcradock/hayward/internal/github"
)

func TestUnmanagedTeamMembers(t *testing.T) {
	t.Run("preserves roster and projects observed members", func(t *testing.T) {
		head, live := declared(), matching()
		head.Management = config.Management{Members: config.Unmanaged, Teams: config.Partial, Repositories: config.Partial}
		head.Members = nil
		live.Teams["engineering"].Repos["legacy"] = "pull"
		live.Repos["legacy"] = &github.Repo{ID: 101, Name: "legacy", Direct: map[string]github.DirectAccess{}}
		live.Teams["core"].Members["boss"] = github.TeamMember{Login: "boss", Maintainer: true}
		live.Teams["core"].Parent = ""
		live.Teams["ops"] = &github.Team{
			ID: 12, Slug: "ops", Name: "Ops", Closed: true, Notifications: "notifications_enabled",
			Members: map[string]github.TeamMember{"ann": {Login: "ann"}}, Repos: map[string]string{},
		}
		head.Teams = map[string]config.Team{
			"core": {Name: "Core", Description: "Synced", Parent: "engineering", Management: config.TeamManagement{Members: config.Unmanaged}, OrgRoles: []string{"all_repo_read"}},
			"ops":  {Name: "Ops"},
		}
		head.Repos = map[string]config.Repo{"app": {Name: "app", Teams: map[string]string{"core": "admin"}}}

		plan := Build(head, live)
		if len(plan.Blocked) != 0 {
			t.Fatalf("unexpected blockers: %v", plan.Blocked)
		}
		var ops []Op
		for _, c := range plan.Changes {
			if (c.Op == SetTeamMember || c.Op == RemoveTeamMember) && c.Team == "core" {
				t.Fatalf("unexpected roster write on unmanaged team: %+v", c)
			}
			ops = append(ops, c.Op)
		}
		if !slices.Equal(ops, []Op{UpdateTeam, RemoveTeamMember, AddTeamRole, SetTeamRepo}) || plan.Changes[1].Team != "ops" {
			t.Fatalf("unexpected plan: %v", lines(plan))
		}
		if plan.EffectiveAccess.Summary.AdminExposures != 1 || plan.EffectiveAccess.Summary.Repositories != 2 {
			t.Fatalf("expected observed roster projections on app (admin) and inherited legacy, got %+v", plan.EffectiveAccess)
		}
	})

	t.Run("org semantics and invite isolation", func(t *testing.T) {
		head, live := declared(), matching()
		live.Members["carol"] = github.Member{Login: "carol", ID: 4}
		live.Teams["core"].Members["carol"] = github.TeamMember{Login: "carol"}
		live.Teams["core"].Members["boss"] = github.TeamMember{Login: "boss", Maintainer: true}
		head.Members = map[string]config.Member{"boss": {Login: "boss", Admin: true}, "new": {Login: "new"}}
		head.Teams["core"] = config.Team{Name: "Core", Parent: "engineering", Management: config.TeamManagement{Members: config.Unmanaged}, Members: []string{"new"}}
		head.Teams["engineering"] = config.Team{Name: "Engineering", Members: []string{"new"}}
		app := head.Repos["app"]
		app.Teams = map[string]string{"core": "admin"}
		app.Collaborators = map[string]config.Collaborator{"carol": {Login: "carol", Permission: "pull"}}
		head.Repos["app"] = app

		plan := Build(head, live)
		remAnn := slices.IndexFunc(plan.Changes, func(c Change) bool { return c.Op == RemoveMember && c.User == "ann" })
		convCarol := slices.IndexFunc(plan.Changes, func(c Change) bool { return c.Op == ConvertMember && c.User == "carol" })
		setApp := slices.IndexFunc(plan.Changes, func(c Change) bool { return c.Op == SetTeamRepo && c.Team == "core" && c.Permission == "admin" })
		invNew := slices.IndexFunc(plan.Changes, func(c Change) bool { return c.Op == Invite && c.User == "new" })
		setCarol := slices.IndexFunc(plan.Changes, func(c Change) bool { return c.Op == SetCollaborator && c.User == "carol" && c.Permission == "pull" })

		if len(plan.Blocked) != 0 || remAnn < 0 || convCarol < 0 || setApp < 0 || invNew < 0 || setCarol < 0 {
			t.Fatalf("unexpected plan: %v", lines(plan))
		}
		if !slices.Equal(plan.Changes[invNew].Teams, []string{"engineering"}) {
			t.Fatalf("invite teams = %v, want [engineering]", plan.Changes[invNew].Teams)
		}
		if !slices.Contains(plan.Changes[setApp].requires, changeKey(plan.Changes[remAnn])) ||
			!slices.Contains(plan.Changes[setApp].requires, changeKey(plan.Changes[convCarol])) ||
			!plan.Changes[setCarol].Removal {
			t.Fatalf("missing departure dependencies or conversion downgrade removal: %+v", plan.Changes)
		}

		delete(live.Teams, "core")
		inviteOnly := BuildWithOptions(head, live, BuildOptions{OnlyInvites: true})
		if len(inviteOnly.Blocked) != 0 || len(inviteOnly.Changes) != 1 || !slices.Equal(inviteOnly.Changes[0].Teams, []string{"engineering"}) {
			t.Fatalf("only-invites unexpectedly included or blocked on unmanaged team: %+v", inviteOnly)
		}
	})

	t.Run("review scope", func(t *testing.T) {
		head, live := declared(), matching()
		defaultID := Build(head, live).ReviewID()

		eng := head.Teams["engineering"]
		eng.Management.Members = config.Authoritative
		head.Teams["engineering"] = eng
		if Build(head, live).ReviewID() != defaultID {
			t.Fatal("explicit authoritative changed review_id")
		}

		eng.Management.Members = config.Unmanaged
		head.Teams["engineering"] = eng
		unmanagedID := Build(head, live).ReviewID()
		if unmanagedID == defaultID {
			t.Fatal("unmanaged team members did not change review_id")
		}

		core := head.Teams["core"]
		core.Management.Members = config.Unmanaged
		core.Members = nil
		head.Teams["core"] = core
		first := Build(head, live).ReviewID()
		if Build(head, live).ReviewID() != first {
			t.Fatal("review_id not deterministic with multiple unmanaged teams")
		}

		head.Repos["app"].Teams["engineering"] = "admin"
		before := Build(head, live).ReviewID()
		live.Teams["engineering"].Members = map[string]github.TeamMember{"ann": {Login: "ann"}}
		if Build(head, live).ReviewID() == before {
			t.Fatal("external roster change did not invalidate review_id")
		}
	})
}
