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
