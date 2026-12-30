package access

import (
	"slices"
	"strings"
	"testing"

	"github.com/jcradock/hayward/internal/config"
	"github.com/jcradock/hayward/internal/github"
)

func TestBasePermissionEffectiveAccess(t *testing.T) {
	t.Run("distinguishes loss of source from loss of access and clears uncertainty when known", func(t *testing.T) {
		head := &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Unmanaged, Teams: config.Authoritative, Repositories: config.Authoritative},
			Teams: map[string]config.Team{
				"docs": {Name: "Docs"},
				"ops":  {Name: "Ops", Members: []string{"sam"}},
			},
			Repos: map[string]config.Repo{
				"app":      {Name: "app", Teams: map[string]string{"ops": "admin"}},
				"handbook": {Name: "handbook", Teams: map[string]string{"docs": "pull"}},
			},
		}
		live := baseEffectiveLive()
		live.DefaultRepoPermission = "pull"
		live.Repos["app"] = &github.Repo{
			Name:   "app",
			Direct: map[string]github.DirectAccess{"guest": {Login: "guest", Permission: "pull"}},
		}
		live.Repos["handbook"] = &github.Repo{Name: "handbook", Direct: map[string]github.DirectAccess{}}
		live.Teams["docs"] = &github.Team{
			ID: 10, Slug: "docs", Name: "Docs", Closed: true, Notifications: "notifications_enabled",
			Members: map[string]github.TeamMember{"lee": {Login: "lee"}},
			Repos:   map[string]string{"handbook": "pull"},
		}
		live.Teams["ops"] = &github.Team{
			ID: 11, Slug: "ops", Name: "Ops", Closed: true, Notifications: "notifications_enabled",
			Members: map[string]github.TeamMember{"lee": {Login: "lee"}},
			Repos:   map[string]string{"app": "admin"},
		}

		plan := Build(head, live)
		if plan.DefaultRepoPermission != "pull" {
			t.Fatalf("DefaultRepoPermission = %q, want pull", plan.DefaultRepoPermission)
		}

		retained, ok := findEffective(plan.EffectiveAccess.Changes, "lee", "handbook", false)
		if !ok || retained.Direction != AccessRetained || retained.Before != "pull" || retained.After != "pull" ||
			len(retained.AfterSources) != 1 || retained.AfterSources[0].Kind != "org_base" {
			t.Fatalf("expected lee/handbook retained via org_base: %+v", retained)
		}

		downgrade, ok := findEffective(plan.EffectiveAccess.Changes, "lee", "app", false)
		if !ok || downgrade.Direction != AccessDowngrade || downgrade.Before != "admin" || downgrade.After != "pull" ||
			slices.Contains(downgrade.Uncertainties, "org_base_permission") {
			t.Fatalf("expected lee/app downgrade to pull without base uncertainty: %+v", downgrade)
		}

		upgrade, ok := findEffective(plan.EffectiveAccess.Changes, "sam", "app", false)
		if !ok || upgrade.Direction != AccessUpgrade || upgrade.Before != "pull" || upgrade.After != "admin" ||
			!upgrade.AdminExposure || slices.Contains(upgrade.Uncertainties, "org_base_permission") {
			t.Fatalf("expected sam/app upgrade pull->admin without base uncertainty: %+v", upgrade)
		}

		guestLoss, ok := findEffective(plan.EffectiveAccess.Changes, "guest", "app", false)
		if !ok || guestLoss.Direction != AccessLoss || guestLoss.Before != "pull" || guestLoss.After != "" {
			t.Fatalf("outside collaborator must lose access regardless of base permission: %+v", guestLoss)
		}

		var out strings.Builder
		plan.Render(&out, false, Limits{Changes: 25, Removals: 10})
		for _, want := range []string{
			"Organisation base permission: pull (active members)",
			"lee: retains pull on handbook via org base permission (was org base permission, team:docs)",
			"lee: downgrades admin -> pull on app via org base permission (was team:ops)",
			"sam: upgrades pull -> admin on app via team:ops [known admin path]",
			"guest: loses known pull on app (was direct)",
		} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("missing %q in:\n%s", want, out.String())
			}
		}
	})

	t.Run("none removes uncertainty while unknown preserves it", func(t *testing.T) {
		head := &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Unmanaged, Teams: config.Authoritative, Repositories: config.Unmanaged},
			Teams:      map[string]config.Team{"ops": {Name: "Ops"}},
		}
		for _, tc := range []struct {
			raw           string
			wantUncertain bool
		}{
			{"none", false},
			{"", true},
			{"custom", true},
		} {
			live := baseEffectiveLive()
			live.DefaultRepoPermission = tc.raw
			live.Repos["app"] = &github.Repo{Name: "app", Direct: map[string]github.DirectAccess{}}
			live.Teams["ops"] = &github.Team{
				ID: 10, Slug: "ops", Name: "Ops", Closed: true, Notifications: "notifications_enabled",
				Members: map[string]github.TeamMember{"lee": {Login: "lee"}},
				Repos:   map[string]string{"app": "admin"},
			}
			plan := Build(head, live)
			ch, ok := findEffective(plan.EffectiveAccess.Changes, "lee", "app", false)
			if !ok || ch.Direction != AccessLoss {
				t.Fatalf("%q: expected AccessLoss, got %+v", tc.raw, ch)
			}
			if got := slices.Contains(ch.Uncertainties, "org_base_permission"); got != tc.wantUncertain {
				t.Errorf("%q: org_base_permission uncertain=%v, want %v (unc=%v)", tc.raw, got, tc.wantUncertain, ch.Uncertainties)
			}
		}
	})

	t.Run("admin baseline exposes invited member and prevents duplicate exposure for active member", func(t *testing.T) {
		head := &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Authoritative, Teams: config.Authoritative, Repositories: config.Unmanaged},
			Members: map[string]config.Member{
				"alice":   {Login: "alice", Admin: true},
				"lee":     {Login: "lee"},
				"sam":     {Login: "sam"},
				"newuser": {Login: "newuser"},
			},
			Teams: map[string]config.Team{
				"ops": {Name: "Ops", Members: []string{"lee"}},
			},
		}
		live := baseEffectiveLive()
		live.DefaultRepoPermission = "admin"
		live.Repos["app"] = &github.Repo{Name: "app", Direct: map[string]github.DirectAccess{}}
		live.Repos["api"] = &github.Repo{Name: "api", Direct: map[string]github.DirectAccess{}}
		live.Teams["ops"] = &github.Team{
			ID: 10, Slug: "ops", Name: "Ops", Closed: true, Notifications: "notifications_enabled",
			Members: map[string]github.TeamMember{},
			Repos:   map[string]string{"app": "admin"},
		}
		plan := Build(head, live)
		if _, ok := findEffective(plan.EffectiveAccess.Changes, "lee", "app", false); ok {
			t.Fatalf("lee already had admin via org base permission: %+v", plan.EffectiveAccess.Changes)
		}
		if s := plan.EffectiveAccess.Summary; s.PendingAdminPaths != 2 || s.AdminExposures != 2 || plan.AdminExposures() != 2 {
			t.Fatalf("expected 2 pending admin exposures for newuser, got %+v", s)
		}
		cap := 0
		if err := (Limits{Changes: 25, Removals: 10, MaxAdminExposures: &cap}).Check(plan); err == nil {
			t.Fatal("expected --max-admin-exposures=0 to block member invite under admin base permission")
		}
	})

	t.Run("member removal and conversion drop baseline access", func(t *testing.T) {
		head := &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Authoritative, Teams: config.Unmanaged, Repositories: config.Authoritative},
			Members:    map[string]config.Member{"alice": {Login: "alice", Admin: true}},
			Repos: map[string]config.Repo{
				"app": {Name: "app", Collaborators: map[string]config.Collaborator{"lee": {Login: "lee", Permission: "pull"}}},
			},
		}
		live := baseEffectiveLive()
		live.DefaultRepoPermission = "push"
		live.Repos["app"] = &github.Repo{
			Name:   "app",
			Direct: map[string]github.DirectAccess{"lee": {Login: "lee", Permission: "pull"}},
		}
		live.Repos["other"] = &github.Repo{Name: "other", Direct: map[string]github.DirectAccess{}}
		plan := Build(head, live)

		leeApp, ok := findEffective(plan.EffectiveAccess.Changes, "lee", "app", false)
		if !ok || leeApp.Direction != AccessDowngrade || leeApp.Before != "push" || leeApp.After != "pull" {
			t.Fatalf("expected lee/app downgrade push->pull on conversion: %+v", leeApp)
		}
		leeOther, ok := findEffective(plan.EffectiveAccess.Changes, "lee", "other", false)
		if !ok || leeOther.Direction != AccessLoss || leeOther.Before != "push" || leeOther.After != "" {
			t.Fatalf("expected lee/other loss of push on conversion: %+v", leeOther)
		}
		samOther, ok := findEffective(plan.EffectiveAccess.Changes, "sam", "other", false)
		if !ok || samOther.Direction != AccessLoss || samOther.Before != "push" || samOther.After != "" {
			t.Fatalf("expected sam/other loss of push on removal: %+v", samOther)
		}
	})

	t.Run("compacts large baseline invites and removals while preserving exceptions, limits, and review binding", func(t *testing.T) {
		buildLarge := func(perm string, inviteMode bool) (*config.Org, *github.Live) {
			live := baseEffectiveLive()
			delete(live.Members, "lee")
			delete(live.Members, "sam")
			live.DefaultRepoPermission = perm
			head := &config.Org{
				Name:       "acme",
				Management: config.Management{Members: config.Authoritative, Teams: config.Unmanaged, Repositories: config.Unmanaged},
				Members:    map[string]config.Member{"alice": {Login: "alice", Admin: true}},
			}
			for i := range 20 {
				name := strings.Join([]string{"repo", string(rune('a' + i))}, "-")
				live.Repos[name] = &github.Repo{ID: int64(500 + i), Name: name, Direct: map[string]github.DirectAccess{}}
			}
			for i := range 14 {
				login := strings.Join([]string{"user", string(rune('a' + i))}, "-")
				if inviteMode {
					live.UserIDs[login] = int64(100 + i)
					head.Members[login] = config.Member{Login: login}
				} else {
					live.Members[login] = github.Member{Login: login, ID: int64(100 + i)}
				}
			}
			return head, live
		}

		headInv, liveInv := buildLarge("pull", true)
		headInv.Management.Teams = config.Authoritative
		headInv.Teams = map[string]config.Team{"ops": {Name: "Ops", Members: []string{"user-a"}}}
		liveInv.Teams["ops"] = &github.Team{
			ID: 10, Slug: "ops", Name: "Ops", Closed: true, Notifications: "notifications_enabled",
			Members: map[string]github.TeamMember{},
			Repos:   map[string]string{"repo-b": "admin"},
		}
		liveInv.Repos["repo-a"].Direct["user-a"] = github.DirectAccess{Login: "user-a", ID: 100, Permission: "push"}

		planInv := Build(headInv, liveInv)
		if len(planInv.EffectiveAccess.Changes) != 15 {
			t.Fatalf("expected 1 explicit + 14 compact rows, got %d", len(planInv.EffectiveAccess.Changes))
		}
		if s := planInv.EffectiveAccess.Summary; s.People != 14 || s.Repositories != 20 || s.Total != 279 || s.AdminExposures != 1 || s.PendingAdminPaths != 1 {
			t.Fatalf("unexpected compact invite summary: %+v", s)
		}
		var out strings.Builder
		planInv.Render(&out, true, Limits{Changes: 25, Removals: 10})
		for _, want := range []string{
			"user-a: pending admin on repo-b via team:ops [pending admin path]",
			"user-a: pending pull on 18 other organisation repositories via org base permission [pending acceptance]",
			"user-b: pending pull on 20 organisation repositories via org base permission [pending acceptance]",
		} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("missing %q in:\n%s", want, out.String())
			}
		}

		beforeID := planInv.ReviewID()
		liveInv.Repos["repo-j"].ID++
		if afterID := Build(headInv, liveInv).ReviewID(); afterID == beforeID {
			t.Fatal("changing a baseline-covered repository ID did not invalidate ReviewID")
		}
		movedID := Build(headInv, liveInv).ReviewID()
		delete(liveInv.Repos["repo-a"].Direct, "user-a")
		liveInv.Repos["repo-c"].Direct["user-a"] = github.DirectAccess{Login: "user-a", ID: 100, Permission: "push"}
		if nextID := Build(headInv, liveInv).ReviewID(); nextID == movedID {
			t.Fatal("moving an excluded repository exception with identical repo_count did not invalidate ReviewID")
		}

		headAdmin, liveAdmin := buildLarge("admin", true)
		planAdmin := Build(headAdmin, liveAdmin)
		if len(planAdmin.EffectiveAccess.Changes) != 14 || planAdmin.AdminExposures() != 280 {
			t.Fatalf("expected 14 compact rows and 280 admin exposures, got rows=%d exposures=%d", len(planAdmin.EffectiveAccess.Changes), planAdmin.AdminExposures())
		}
		cap := 200
		if err := (Limits{Changes: 25, Removals: 10, MaxAdminExposures: &cap}).Check(planAdmin); err == nil {
			t.Fatal("expected --max-admin-exposures=200 to reject 280 compacted pending admin exposures")
		}

		headRem, liveRem := buildLarge("pull", false)
		liveRem.Teams["ops"] = &github.Team{
			ID: 10, Slug: "ops", Name: "Ops", Closed: true, Notifications: "notifications_enabled",
			Members: map[string]github.TeamMember{"user-a": {Login: "user-a"}},
			Repos:   map[string]string{"repo-a": "admin"},
		}
		planRem := Build(headRem, liveRem)
		if len(planRem.EffectiveAccess.Changes) != 15 {
			t.Fatalf("expected 1 explicit + 14 compact removal rows, got %d", len(planRem.EffectiveAccess.Changes))
		}
		if s := planRem.EffectiveAccess.Summary; s.People != 14 || s.Repositories != 20 || s.Losses != 280 || s.Total != 280 {
			t.Fatalf("unexpected compact removal summary: %+v", s)
		}
	})
}

func TestBasePermissionComparisonCompactRows(t *testing.T) {
	live := baseEffectiveLive()
	delete(live.Members, "lee")
	delete(live.Members, "sam")
	live.DefaultRepoPermission = "admin"
	for i := range 20 {
		name := strings.Join([]string{"repo", string(rune('a' + i))}, "-")
		live.Repos[name] = &github.Repo{ID: int64(500 + i), Name: name, Direct: map[string]github.DirectAccess{}}
	}
	baseMembers := map[string]config.Member{"alice": {Login: "alice", Admin: true}}
	headMembers := map[string]config.Member{"alice": {Login: "alice", Admin: true}}
	for i := range 14 {
		login := strings.Join([]string{"user", string(rune('a' + i))}, "-")
		live.UserIDs[login] = int64(100 + i)
		if i < 12 {
			baseMembers[login] = config.Member{Login: login}
		}
		headMembers[login] = config.Member{Login: login}
	}
	live.Repos["repo-a"].Direct["user-a"] = github.DirectAccess{Login: "user-a", ID: 100, Permission: "admin"}

	baseOrg := &config.Org{
		Name:       "acme",
		Management: config.Management{Members: config.Authoritative, Teams: config.Authoritative, Repositories: config.Unmanaged},
		Members:    baseMembers,
		Teams:      map[string]config.Team{"ops": {Name: "Ops"}},
	}
	headOrg := &config.Org{
		Name:       "acme",
		Management: config.Management{Members: config.Authoritative, Teams: config.Authoritative, Repositories: config.Unmanaged},
		Members:    headMembers,
		Teams:      map[string]config.Team{"ops": {Name: "Ops", Members: []string{"user-a"}}},
	}
	live.Teams["ops"] = &github.Team{
		ID: 10, Slug: "ops", Name: "Ops", Closed: true, Notifications: "notifications_enabled",
		Members: map[string]github.TeamMember{},
		Repos:   map[string]string{"repo-b": "admin"},
	}

	basePlan := Build(baseOrg, live)
	headPlan := Build(headOrg, live)
	comp := ComparePlans("base.yaml", basePlan, headPlan)
	ea := comp.EffectiveAccess
	if ea.Summary.Introduced != 41 || ea.Summary.Changed != 18 || ea.Summary.Cancelled != 0 || ea.Summary.PreExisting != 220 || ea.Summary.AdminExposures != 59 {
		t.Fatalf("unexpected weighted comparison summary: %+v", ea.Summary)
	}
	if len(ea.Changed) != 1 || ea.Changed[0].Before.RepoCount != 19 || ea.Changed[0].After.RepoCount != 18 ||
		!slices.Equal(ea.Changed[0].Before.ExcludedRepos, []string{"repo-a"}) ||
		!slices.Equal(ea.Changed[0].After.ExcludedRepos, []string{"repo-a", "repo-b"}) {
		t.Fatalf("unexpected changed compact row: %+v", ea.Changed)
	}

	jsonComp := comp.ToJSON()
	if jsonComp.EffectiveAccess.Summary != ea.Summary || len(jsonComp.EffectiveAccess.Changed) != 1 {
		t.Fatalf("unexpected JSON comparison: %+v", jsonComp.EffectiveAccess)
	}

	var out strings.Builder
	RenderComparisonWithOptions(&out, comp, RenderOptions{All: true})
	for _, want := range []string{
		"Organisation base permission: admin (active members)",
		"EFFECTIVE ACCESS (PROPOSED CONFIG) (3 people, 20 repositories; 59 pending admin paths)",
		"user-a: pending admin on 18 other organisation repositories via org base permission [pending admin path]",
		"user-m: pending admin on 20 organisation repositories via org base permission [pending admin path]",
		"EFFECTIVE ACCESS (PRE-EXISTING DRIFT) (11 people, 20 repositories; 220 pending admin paths)",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("comparison text missing %q:\n%s", want, out.String())
		}
	}
}

func TestBasePermissionReviewBinding(t *testing.T) {
	head, live := declared(), matching()
	delete(live.Teams["core"].Members, "ann")
	seen := map[string]string{}
	for _, perm := range []string{"", "none", "pull", "push", "admin"} {
		live.DefaultRepoPermission = perm
		id := Build(head, live).ReviewID()
		if prev, dup := seen[id]; dup {
			t.Fatalf("ReviewID collided for %q and %q: %s", prev, perm, id)
		}
		seen[id] = perm
	}
	live.DefaultRepoPermission = "custom"
	if got := Build(head, live).ReviewID(); seen[got] != "" {
		t.Fatalf("unrecognised base permission should match unknown ReviewID, got %s", got)
	}
}

func TestBasePermissionAuditAndOffboarding(t *testing.T) {
	head := &config.Org{
		Name:       "acme",
		Management: config.Management{Members: config.Authoritative, Teams: config.Unmanaged, Repositories: config.Authoritative},
		Members:    map[string]config.Member{"alice": {Login: "alice", Admin: true}},
		Repos: map[string]config.Repo{
			"app": {Name: "app", Collaborators: map[string]config.Collaborator{"guest": {Login: "guest", Permission: "pull"}}},
		},
	}
	live := baseEffectiveLive()
	live.DefaultRepoPermission = "push"
	live.Repos["app"] = &github.Repo{
		Name:   "app",
		Direct: map[string]github.DirectAccess{"guest": {Login: "guest", Permission: "pull"}},
	}
	live.Repos["other"] = &github.Repo{Name: "other", Direct: map[string]github.DirectAccess{}}
	live.Teams["ops"] = &github.Team{
		ID: 10, Slug: "ops", Name: "Ops", Closed: true, Notifications: "notifications_enabled",
		Members: map[string]github.TeamMember{"lee": {Login: "lee"}},
		Repos:   map[string]string{"app": "admin"},
	}

	memberAudit := AuditUser(head, live, "lee")
	if memberAudit.DefaultRepoPermission != "push" || memberAudit.BasePermission != "push" || slices.Contains(memberAudit.Unknowns, "org_base_permission") {
		t.Fatalf("unexpected member audit: %+v", memberAudit)
	}
	if len(memberAudit.Repositories) != 2 || memberAudit.Repositories[0].Repo != "app" || memberAudit.Repositories[0].Permission != "admin" ||
		memberAudit.Repositories[1].Repo != "other" || memberAudit.Repositories[1].Permission != "push" ||
		len(memberAudit.Repositories[1].Sources) != 1 || memberAudit.Repositories[1].Sources[0].Kind != "org_base" {
		t.Fatalf("unexpected member audit repos: %+v", memberAudit.Repositories)
	}

	guestAudit := AuditUser(head, live, "guest")
	if guestAudit.DefaultRepoPermission != "push" || guestAudit.BasePermission != "" || len(guestAudit.Repositories) != 1 ||
		guestAudit.Repositories[0].Repo != "app" || guestAudit.Repositories[0].Permission != "pull" {
		t.Fatalf("outside collaborator audit must not include base permission: %+v", guestAudit)
	}

	live.DefaultRepoPermission = "none"
	noneAudit := AuditUser(head, live, "lee")
	if noneAudit.DefaultRepoPermission != "none" || noneAudit.BasePermission != "" || slices.Contains(noneAudit.Unknowns, "org_base_permission") || len(noneAudit.Repositories) != 1 {
		t.Fatalf("unexpected none base permission audit: %+v", noneAudit)
	}

	live.DefaultRepoPermission = ""
	unknownAudit := AuditUser(head, live, "lee")
	if unknownAudit.DefaultRepoPermission != "" || unknownAudit.BasePermission != "" || !slices.Contains(unknownAudit.Unknowns, "org_base_permission") {
		t.Fatalf("missing base permission must preserve uncertainty: %+v", unknownAudit)
	}

	appliedPlan := &Plan{
		Org: "acme",
		Changes: []Change{
			{Op: ConvertMember, User: "guest", UserID: 44, Removal: true},
			{Op: RemoveMember, User: "lee", UserID: 2, Removal: true},
		},
	}
	postLive := baseEffectiveLive()
	delete(postLive.Members, "sam")
	postLive.DefaultRepoPermission = "push"
	postLive.Repos["app"] = &github.Repo{
		Name:   "app",
		Direct: map[string]github.DirectAccess{"guest": {Login: "guest", Permission: "pull"}},
	}
	postLive.Repos["other"] = &github.Repo{Name: "other", Direct: map[string]github.DirectAccess{}}
	postLive.RepoInvitations["app"] = []github.RepoInvitation{}
	postLive.RepoInvitations["other"] = []github.RepoInvitation{}

	v, err := VerifyPostApply(head, appliedPlan, postLive, BuildOptions{}, true)
	if err == nil || v == nil || len(v.Offboarding) != 2 {
		t.Fatalf("expected failed offboarding for still-active lee: err=%v v=%+v", err, v)
	}
	guestEntry, leeEntry := v.Offboarding[0], v.Offboarding[1]
	if guestEntry.User != "guest" || guestEntry.OK == nil || !*guestEntry.OK || guestEntry.BasePermission != "" {
		t.Fatalf("converted outside collaborator must pass under push base permission: %+v", guestEntry)
	}
	if leeEntry.User != "lee" || leeEntry.OK == nil || *leeEntry.OK || leeEntry.BasePermission != "push" ||
		!slices.Contains(leeEntry.Violations, "retains organisation base permission (push)") {
		t.Fatalf("still-active member must report retained base permission violation: %+v", leeEntry)
	}
	var out strings.Builder
	RenderVerification(&out, v, RenderOptions{})
	if !strings.Contains(out.String(), "organisation base permission: push (all organisation repositories)") {
		t.Fatalf("missing base permission in offboarding output:\n%s", out.String())
	}
}
