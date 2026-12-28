package access

import (
	"slices"
	"testing"
	"time"

	"github.com/jcradock/hayward/internal/config"
	"github.com/jcradock/hayward/internal/github"
)

func TestEffectiveAccessInvitationsOwnersConversionAndRemoval(t *testing.T) {
	t.Run("org invite and external collaborator are pending while cancellations have no active loss", func(t *testing.T) {
		head := &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Authoritative, Teams: config.Authoritative, Repositories: config.Authoritative},
			Members: map[string]config.Member{
				"alice":   {Login: "alice", Admin: true},
				"lee":     {Login: "lee"},
				"newuser": {Login: "newuser"},
			},
			Teams: map[string]config.Team{
				"ops": {Name: "Ops", Members: []string{"newuser"}},
			},
			Repos: map[string]config.Repo{
				"app": {
					Name:          "app",
					Teams:         map[string]string{"ops": "admin"},
					Collaborators: map[string]config.Collaborator{"outsider": {Login: "outsider", Permission: "admin"}},
				},
			},
		}
		live := baseEffectiveLive()
		delete(live.Members, "sam")
		live.UserIDs["outsider"] = 101
		live.Invitations = []github.Invitation{
			{ID: 1, Login: "stale-org-invite", Role: "direct_member", CreatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)},
		}
		live.Teams["ops"] = &github.Team{
			ID: 10, Slug: "ops", Name: "Ops", Closed: true, Notifications: "notifications_enabled",
			Members: map[string]github.TeamMember{},
			Repos:   map[string]string{"app": "admin"},
		}
		live.Repos["app"] = &github.Repo{Name: "app", Direct: map[string]github.DirectAccess{}}
		live.RepoInvitations["app"] = []github.RepoInvitation{
			{ID: 2, Login: "stale-repo-invite", Permission: "admin", CreatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)},
		}

		plan := Build(head, live)
		s := plan.EffectiveAccess.Summary
		if s.Total != 2 || s.Pending != 2 || s.PendingAdminPaths != 2 || s.KnownAdminPaths != 0 || s.DefiniteAdminEscalations != 0 || s.Losses != 0 {
			t.Fatalf("unexpected pending summary: %+v (changes=%+v)", s, plan.EffectiveAccess.Changes)
		}
		invEntry, ok := findEffective(plan.EffectiveAccess.Changes, "newuser", "app", true)
		if !ok || invEntry.Certainty != CertaintyPending || !invEntry.AdminExposure || !slices.Contains(invEntry.Uncertainties, "pending_invitation") {
			t.Fatalf("unexpected org invite entry: %+v", invEntry)
		}
		colEntry, ok := findEffective(plan.EffectiveAccess.Changes, "outsider", "app", true)
		if !ok || colEntry.Certainty != CertaintyPending || !colEntry.AdminExposure {
			t.Fatalf("unexpected external collaborator entry: %+v", colEntry)
		}
		for _, ch := range plan.EffectiveAccess.Changes {
			if ch.User == "stale-org-invite" || ch.User == "stale-repo-invite" {
				t.Fatalf("cancelled invitation must not report active access loss: %+v", ch)
			}
		}
	})

	t.Run("owner promotion and demotion", func(t *testing.T) {
		head := &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Authoritative, Teams: config.Unmanaged, Repositories: config.Unmanaged},
			Members: map[string]config.Member{
				"alice": {Login: "alice", Admin: false},
				"lee":   {Login: "lee", Admin: true},
				"sam":   {Login: "sam", Admin: false},
			},
		}
		live := baseEffectiveLive()
		live.Repos["app"] = &github.Repo{Name: "app", Direct: map[string]github.DirectAccess{}}
		live.Repos["secret"] = &github.Repo{Name: "secret", Direct: map[string]github.DirectAccess{}}
		live.Teams["core"] = &github.Team{
			ID: 10, Slug: "core", Name: "Core", Closed: true, Notifications: "notifications_enabled",
			Members: map[string]github.TeamMember{"alice": {Login: "alice"}},
			Repos:   map[string]string{"app": "push"},
		}
		plan := Build(head, live)

		leeApp, ok := findEffective(plan.EffectiveAccess.Changes, "lee", "app", false)
		if !ok || leeApp.Direction != AccessGain || leeApp.After != "admin" || !leeApp.AdminExposure || leeApp.Certainty != CertaintyKnownPath {
			t.Fatalf("expected lee owner promotion gain on app: %+v", leeApp)
		}
		if len(leeApp.AfterSources) != 1 || leeApp.AfterSources[0].Kind != "org_owner" {
			t.Fatalf("expected org_owner source: %+v", leeApp.AfterSources)
		}

		aliceApp, ok := findEffective(plan.EffectiveAccess.Changes, "alice", "app", false)
		if !ok || aliceApp.Direction != AccessDowngrade || aliceApp.Before != "admin" || aliceApp.After != "push" {
			t.Fatalf("expected alice demotion downgrade to team push on app: %+v", aliceApp)
		}
		aliceSecret, ok := findEffective(plan.EffectiveAccess.Changes, "alice", "secret", false)
		if !ok || aliceSecret.Direction != AccessLoss || aliceSecret.Before != "admin" || aliceSecret.After != "" {
			t.Fatalf("expected alice demotion loss on secret: %+v", aliceSecret)
		}
	})

	t.Run("member conversion retains unmanaged repo and reconciles managed repos", func(t *testing.T) {
		head := &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Authoritative, Teams: config.Authoritative, Repositories: config.Authoritative},
			Members: map[string]config.Member{
				"alice": {Login: "alice", Admin: true},
			},
			Teams: map[string]config.Team{
				"ops": {Name: "Ops", Maintainers: []string{"alice"}},
			},
			Repos: map[string]config.Repo{
				"app": {
					Name:          "app",
					Teams:         map[string]string{"ops": "push"},
					Collaborators: map[string]config.Collaborator{"lee": {Login: "lee", Permission: "pull"}},
				},
				"secret": {
					Name:  "secret",
					Teams: map[string]string{"ops": "admin"},
				},
			},
		}
		live := baseEffectiveLive()
		delete(live.Members, "sam")
		live.Teams["ops"] = &github.Team{
			ID: 10, Slug: "ops", Name: "Ops", Closed: true, Notifications: "notifications_enabled",
			Members: map[string]github.TeamMember{"alice": {Login: "alice", Maintainer: true}, "lee": {Login: "lee"}},
			Repos:   map[string]string{"app": "push", "secret": "admin", "other": "admin"},
		}
		live.Repos["app"] = &github.Repo{Name: "app", Direct: map[string]github.DirectAccess{"lee": {Login: "lee", Permission: "pull"}}}
		live.Repos["secret"] = &github.Repo{Name: "secret", Direct: map[string]github.DirectAccess{}}
		live.Repos["other"] = &github.Repo{Name: "other", Direct: map[string]github.DirectAccess{}}

		plan := Build(head, live)

		appCh, ok := findEffective(plan.EffectiveAccess.Changes, "lee", "app", false)
		if !ok || appCh.Direction != AccessDowngrade || appCh.Before != "push" || appCh.After != "pull" || appCh.Certainty != CertaintyDefinite {
			t.Fatalf("unexpected lee/app conversion entry: %+v", appCh)
		}
		secretCh, ok := findEffective(plan.EffectiveAccess.Changes, "lee", "secret", false)
		if !ok || secretCh.Direction != AccessLoss || secretCh.Before != "admin" || secretCh.After != "" {
			t.Fatalf("unexpected lee/secret conversion entry: %+v", secretCh)
		}
		otherCh, ok := findEffective(plan.EffectiveAccess.Changes, "lee", "other", false)
		if !ok || otherCh.Direction != AccessRetained || otherCh.Before != "admin" || otherCh.After != "admin" {
			t.Fatalf("unexpected lee/other retained entry: %+v", otherCh)
		}
		if len(otherCh.AfterSources) != 1 || otherCh.AfterSources[0].Kind != "direct_retained" {
			t.Fatalf("expected direct_retained source on unmanaged other: %+v", otherCh.AfterSources)
		}
	})

	t.Run("active member removal removes direct and team routes", func(t *testing.T) {
		head := &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Authoritative, Teams: config.Unmanaged, Repositories: config.Unmanaged},
			Members: map[string]config.Member{
				"alice": {Login: "alice", Admin: true},
				"sam":   {Login: "sam"},
			},
		}
		live := baseEffectiveLive()
		live.Repos["app"] = &github.Repo{
			Name:   "app",
			Direct: map[string]github.DirectAccess{"lee": {Login: "lee", Permission: "admin"}},
		}
		plan := Build(head, live)
		loss, ok := findEffective(plan.EffectiveAccess.Changes, "lee", "app", false)
		if !ok || loss.Direction != AccessLoss || loss.Before != "admin" || loss.After != "" || !slices.Equal(loss.Uncertainties, []string{"repo_visibility"}) {
			t.Fatalf("unexpected member removal entry: %+v", loss)
		}
	})

	t.Run("inherited grant preservation retains child access while parent loses access", func(t *testing.T) {
		head := &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Unmanaged, Teams: config.Authoritative, Repositories: config.Authoritative},
			Teams: map[string]config.Team{
				"eng":  {Name: "Eng", Members: []string{"sam"}},
				"core": {Name: "Core", Parent: "eng", Members: []string{"lee"}},
			},
			Repos: map[string]config.Repo{
				"app": {Name: "app", Teams: map[string]string{"core": "push"}},
			},
		}
		live := baseEffectiveLive()
		live.Repos["app"] = &github.Repo{Name: "app", Direct: map[string]github.DirectAccess{}}
		live.Teams["eng"] = &github.Team{
			ID: 10, Slug: "eng", Name: "Eng", Closed: true, Notifications: "notifications_enabled",
			Members: map[string]github.TeamMember{"sam": {Login: "sam"}},
			Repos:   map[string]string{"app": "push"},
		}
		live.Teams["core"] = &github.Team{
			ID: 11, Slug: "core", Name: "Core", Parent: "eng", Closed: true, Notifications: "notifications_enabled",
			Members: map[string]github.TeamMember{"lee": {Login: "lee"}},
			Repos:   map[string]string{"app": "push"},
		}
		plan := Build(head, live)
		leeCh, ok := findEffective(plan.EffectiveAccess.Changes, "lee", "app", false)
		if !ok || leeCh.Direction != AccessRetained || leeCh.After != "push" || len(leeCh.AfterSources) != 1 || leeCh.AfterSources[0].Label != "team:core" {
			t.Fatalf("expected lee to retain push via team:core: %+v", leeCh)
		}
		samCh, ok := findEffective(plan.EffectiveAccess.Changes, "sam", "app", false)
		if !ok || samCh.Direction != AccessLoss || samCh.Before != "push" {
			t.Fatalf("expected sam to lose push on app: %+v", samCh)
		}
	})
}
