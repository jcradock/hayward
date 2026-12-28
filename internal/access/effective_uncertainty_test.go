package access

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/jcradock/hayward/internal/config"
	"github.com/jcradock/hayward/internal/github"
)

func TestEffectiveAccessUncertaintiesAmbiguousCustomAndOrgRoles(t *testing.T) {
	t.Run("ambiguous direct access does not claim definite loss or definite retention", func(t *testing.T) {
		head := &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Unmanaged, Teams: config.Authoritative, Repositories: config.Unmanaged},
			Teams: map[string]config.Team{
				"ops": {Name: "Ops"},
			},
		}
		live := baseEffectiveLive()
		live.Teams["ops"] = &github.Team{
			ID: 10, Slug: "ops", Name: "Ops", Closed: true, Notifications: "notifications_enabled",
			Members: map[string]github.TeamMember{"lee": {Login: "lee"}},
			Repos:   map[string]string{"app": "admin"},
		}
		live.Repos["app"] = &github.Repo{
			Name: "app",
			Direct: map[string]github.DirectAccess{
				"lee": {Login: "lee", Permission: "admin", Overall: true},
			},
		}
		plan := Build(head, live)
		ch, ok := findEffective(plan.EffectiveAccess.Changes, "lee", "app", false)
		if !ok || ch.Direction != AccessChange || ch.Before != "admin" || ch.After != "" || ch.Certainty != CertaintyKnownPath {
			t.Fatalf("unexpected ambiguous entry: %+v", ch)
		}
		if !slices.Contains(ch.Uncertainties, "ambiguous_direct_access") {
			t.Fatalf("expected ambiguous_direct_access uncertainty: %+v", ch.Uncertainties)
		}
		var out strings.Builder
		plan.Render(&out, false, Limits{Changes: 25, Removals: 10})
		if !strings.Contains(out.String(), "[ambiguous direct access]") {
			t.Fatalf("expected ambiguous tag in output:\n%s", out.String())
		}
	})

	t.Run("custom repository role reports uncertain rank", func(t *testing.T) {
		head := &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Unmanaged, Teams: config.Unmanaged, Repositories: config.Authoritative},
			Repos: map[string]config.Repo{
				"app": {
					Name: "app",
					Collaborators: map[string]config.Collaborator{
						"guest": {Login: "guest", Permission: "push"},
						"ops":   {Login: "ops", Permission: "admin"},
					},
				},
			},
		}
		live := baseEffectiveLive()
		live.Repos["app"] = &github.Repo{
			Name: "app",
			Direct: map[string]github.DirectAccess{
				"guest": {Login: "guest", Permission: "incident-manager"},
				"ops":   {Login: "ops", Permission: "incident-manager"},
			},
		}
		plan := Build(head, live)
		guest, ok := findEffective(plan.EffectiveAccess.Changes, "guest", "app", false)
		if !ok || guest.Direction != AccessChange || guest.Before != "incident-manager" || guest.After != "push" || guest.Certainty != CertaintyKnownPath || !slices.Contains(guest.Uncertainties, "custom_role") {
			t.Fatalf("unexpected custom role entry: %+v", guest)
		}
		ops, ok := findEffective(plan.EffectiveAccess.Changes, "ops", "app", false)
		if !ok || ops.Direction != AccessChange || !ops.AdminExposure || ops.Certainty != CertaintyKnownPath || !slices.Contains(ops.Uncertainties, "custom_role") {
			t.Fatalf("unexpected custom role to admin entry: %+v", ops)
		}
	})

	t.Run("org role changes emit explicit caveat note", func(t *testing.T) {
		head := &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Authoritative, Teams: config.Unmanaged, Repositories: config.Unmanaged},
			Members: map[string]config.Member{
				"alice": {Login: "alice", Admin: true},
				"lee":   {Login: "lee", OrgRoles: []string{"all_repo_read"}},
				"sam":   {Login: "sam"},
			},
		}
		live := baseEffectiveLive()
		plan := Build(head, live)
		if len(plan.EffectiveAccess.Changes) != 0 {
			t.Fatalf("expected no direct/team changes, got %+v", plan.EffectiveAccess.Changes)
		}
		if len(plan.EffectiveAccess.Notes) != 1 || !strings.Contains(plan.EffectiveAccess.Notes[0], "all_repo_read") {
			t.Fatalf("expected org role caveat note, got %+v", plan.EffectiveAccess.Notes)
		}
		var out strings.Builder
		plan.Render(&out, false, Limits{Changes: 25, Removals: 10})
		if !strings.Contains(out.String(), "EFFECTIVE ACCESS") || !strings.Contains(out.String(), "all_repo_read") {
			t.Fatalf("expected EFFECTIVE ACCESS note in rendered output:\n%s", out.String())
		}
	})

	t.Run("non-access edits produce no effective access noise", func(t *testing.T) {
		head := &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Unmanaged, Teams: config.Authoritative, Repositories: config.Unmanaged},
			Teams: map[string]config.Team{
				"ops": {Name: "Ops", Description: "updated", Maintainers: []string{"lee"}},
			},
		}
		live := baseEffectiveLive()
		live.Repos["app"] = &github.Repo{Name: "app", Direct: map[string]github.DirectAccess{}}
		live.Teams["ops"] = &github.Team{
			ID: 10, Slug: "ops", Name: "Ops", Closed: true, Notifications: "notifications_enabled",
			Members: map[string]github.TeamMember{"lee": {Login: "lee", Maintainer: false}},
			Repos:   map[string]string{"app": "admin"},
		}
		plan := Build(head, live)
		if len(plan.Changes) != 2 {
			t.Fatalf("expected description + maintainer changes, got %v", lines(plan))
		}
		if plan.EffectiveAccess.Summary.Total != 0 || len(plan.EffectiveAccess.Notes) != 0 {
			t.Fatalf("expected zero effective access impact, got %+v", plan.EffectiveAccess)
		}
	})
}

func TestEffectiveAccessMaskedChildTeamGrants(t *testing.T) {
	setupParentLeaf := func() *github.Live {
		live := baseEffectiveLive()
		live.Repos["app"] = &github.Repo{Name: "app", Direct: map[string]github.DirectAccess{}}
		live.Teams["parent"] = &github.Team{
			ID: 10, Slug: "parent", Name: "Parent", Closed: true, Notifications: "notifications_enabled",
			Members: map[string]github.TeamMember{"sam": {Login: "sam"}},
			Repos:   map[string]string{"app": "admin"},
		}
		live.Teams["leaf"] = &github.Team{
			ID: 11, Slug: "leaf", Name: "Leaf", Parent: "parent", Closed: true, Notifications: "notifications_enabled",
			Members: map[string]github.TeamMember{"lee": {Login: "lee"}},
			Repos:   map[string]string{"app": "admin"},
		}
		return live
	}

	t.Run("disconnecting leaf surfaces possible masked grant instead of confirmed loss", func(t *testing.T) {
		head := &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Unmanaged, Teams: config.Authoritative, Repositories: config.Unmanaged},
			Teams: map[string]config.Team{
				"parent": {Name: "Parent", Members: []string{"sam"}},
				"leaf":   {Name: "Leaf", Members: []string{"lee"}},
			},
		}
		plan := Build(head, setupParentLeaf())
		ch, ok := findEffective(plan.EffectiveAccess.Changes, "lee", "app", false)
		if !ok || ch.Direction != AccessChange || ch.Before != "admin" || ch.After != "" || ch.Certainty != CertaintyKnownPath {
			t.Fatalf("unexpected disconnect entry: %+v", ch)
		}
		if ch.AdminExposure || ch.PossibleAdminExposure || plan.EffectiveAccess.Summary.PossibleAdminPaths != 0 {
			t.Fatalf("existing admin losing inherited grant must not be flagged as possible admin gain: %+v (summary=%+v)", ch, plan.EffectiveAccess.Summary)
		}
		if !slices.Contains(ch.Uncertainties, "masked_team_grant") {
			t.Fatalf("missing masked_team_grant uncertainty: %+v", ch.Uncertainties)
		}
		var out strings.Builder
		plan.Render(&out, false, Limits{Changes: 25, Removals: 10})
		if strings.Contains(out.String(), "loses known admin") {
			t.Fatalf("must not claim confirmed loss when child survives:\n%s", out.String())
		}
		for _, want := range []string{
			"lee: uncertain admin -> team:leaf (at most admin) on app (was team:leaf (inherited from parent)) [possible masked team grant]",
			"Surviving child teams without an explicit repository update may retain direct grants",
		} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("missing %q in:\n%s", want, out.String())
			}
		}
	})

	t.Run("reparenting leaf to lower parent surfaces possible masked grant instead of downgrade", func(t *testing.T) {
		head := &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Unmanaged, Teams: config.Authoritative, Repositories: config.Unmanaged},
			Teams: map[string]config.Team{
				"parent": {Name: "Parent", Members: []string{"sam"}},
				"other":  {Name: "Other"},
				"leaf":   {Name: "Leaf", Parent: "other", Members: []string{"lee"}},
			},
		}
		live := setupParentLeaf()
		live.Teams["other"] = &github.Team{
			ID: 12, Slug: "other", Name: "Other", Closed: true, Notifications: "notifications_enabled",
			Members: map[string]github.TeamMember{},
			Repos:   map[string]string{"app": "push"},
		}
		plan := Build(head, live)
		ch, ok := findEffective(plan.EffectiveAccess.Changes, "lee", "app", false)
		if !ok || ch.Direction != AccessChange || ch.Before != "admin" || ch.After != "push" || !slices.Contains(ch.Uncertainties, "masked_team_grant") {
			t.Fatalf("unexpected reparent entry: %+v", ch)
		}
		var out strings.Builder
		plan.Render(&out, false, Limits{Changes: 25, Removals: 10})
		if strings.Contains(out.String(), "downgrades admin -> push") {
			t.Fatalf("must not claim confirmed downgrade when child survives:\n%s", out.String())
		}
		if !strings.Contains(out.String(), "lee: uncertain admin -> at least push on app via team:leaf (inherited from other), team:leaf (at most admin) (was team:leaf (inherited from parent)) [possible masked team grant]") {
			t.Fatalf("unexpected reparent text:\n%s", out.String())
		}
	})

	t.Run("parent grant reduction marks surviving child uncertain while parent member downgrades cleanly", func(t *testing.T) {
		head := &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Unmanaged, Teams: config.Unmanaged, Repositories: config.Authoritative},
			Repos: map[string]config.Repo{
				"app": {Name: "app", Teams: map[string]string{"parent": "push"}},
			},
		}
		plan := Build(head, setupParentLeaf())
		leeCh, ok := findEffective(plan.EffectiveAccess.Changes, "lee", "app", false)
		if !ok || leeCh.Direction != AccessChange || leeCh.Before != "admin" || leeCh.After != "push" || !slices.Contains(leeCh.Uncertainties, "masked_team_grant") {
			t.Fatalf("expected lee masked_team_grant uncertainty on parent reduction: %+v", leeCh)
		}
		samCh, ok := findEffective(plan.EffectiveAccess.Changes, "sam", "app", false)
		if !ok || samCh.Direction != AccessDowngrade || samCh.Before != "admin" || samCh.After != "push" || slices.Contains(samCh.Uncertainties, "masked_team_grant") {
			t.Fatalf("expected sam direct parent member to downgrade cleanly without masked_team_grant: %+v", samCh)
		}
	})

	t.Run("explicit replacement grant on child clears masked uncertainty", func(t *testing.T) {
		head := &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Unmanaged, Teams: config.Authoritative, Repositories: config.Authoritative},
			Teams: map[string]config.Team{
				"parent": {Name: "Parent", Members: []string{"sam"}},
				"leaf":   {Name: "Leaf", Members: []string{"lee"}},
			},
			Repos: map[string]config.Repo{
				"app": {Name: "app", Teams: map[string]string{"parent": "admin", "leaf": "push"}},
			},
		}
		plan := Build(head, setupParentLeaf())
		leeCh, ok := findEffective(plan.EffectiveAccess.Changes, "lee", "app", false)
		if !ok || leeCh.Direction != AccessDowngrade || leeCh.Before != "admin" || leeCh.After != "push" || slices.Contains(leeCh.Uncertainties, "masked_team_grant") {
			t.Fatalf("explicit SetTeamRepo on leaf should clear masked_team_grant: %+v", leeCh)
		}
	})

	t.Run("removing member from leaf or deleting leaf is not masked", func(t *testing.T) {
		headRemoveMember := &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Unmanaged, Teams: config.Authoritative, Repositories: config.Unmanaged},
			Teams: map[string]config.Team{
				"parent": {Name: "Parent", Members: []string{"sam"}},
				"leaf":   {Name: "Leaf", Parent: "parent"},
			},
		}
		planMember := Build(headRemoveMember, setupParentLeaf())
		ch1, ok := findEffective(planMember.EffectiveAccess.Changes, "lee", "app", false)
		if !ok || ch1.Direction != AccessLoss || slices.Contains(ch1.Uncertainties, "masked_team_grant") {
			t.Fatalf("removing lee from leaf must report loss without masked_team_grant: %+v", ch1)
		}

		headDeleteLeaf := &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Unmanaged, Teams: config.Authoritative, Repositories: config.Unmanaged},
			Teams: map[string]config.Team{
				"parent": {Name: "Parent", Members: []string{"sam"}},
			},
		}
		planDelete := Build(headDeleteLeaf, setupParentLeaf())
		ch2, ok := findEffective(planDelete.EffectiveAccess.Changes, "lee", "app", false)
		if !ok || ch2.Direction != AccessLoss || slices.Contains(ch2.Uncertainties, "masked_team_grant") {
			t.Fatalf("deleting leaf must report loss without masked_team_grant: %+v", ch2)
		}
	})

	t.Run("active and invited joins to detaching or reparented leaf surface possible admin gain", func(t *testing.T) {
		live := baseEffectiveLive()
		live.Repos["app"] = &github.Repo{
			Name:   "app",
			Direct: map[string]github.DirectAccess{"sam": {Login: "sam", Permission: "pull"}},
		}
		live.Teams["parent"] = &github.Team{
			ID: 10, Slug: "parent", Name: "Parent", Closed: true, Notifications: "notifications_enabled",
			Members: map[string]github.TeamMember{},
			Repos:   map[string]string{"app": "admin"},
		}
		live.Teams["other"] = &github.Team{
			ID: 12, Slug: "other", Name: "Other", Closed: true, Notifications: "notifications_enabled",
			Members: map[string]github.TeamMember{},
			Repos:   map[string]string{"app": "push"},
		}
		live.Teams["leaf"] = &github.Team{
			ID: 11, Slug: "leaf", Name: "Leaf", Parent: "parent", Closed: true, Notifications: "notifications_enabled",
			Members: map[string]github.TeamMember{},
			Repos:   map[string]string{"app": "admin"},
		}

		headDetach := &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Authoritative, Teams: config.Authoritative, Repositories: config.Unmanaged},
			Members: map[string]config.Member{
				"alice":   {Login: "alice", Admin: true},
				"lee":     {Login: "lee"},
				"sam":     {Login: "sam"},
				"newuser": {Login: "newuser"},
			},
			Teams: map[string]config.Team{
				"parent": {Name: "Parent"},
				"other":  {Name: "Other"},
				"leaf":   {Name: "Leaf", Members: []string{"lee", "sam", "newuser"}},
			},
		}
		planDetach := Build(headDetach, live)
		s := planDetach.EffectiveAccess.Summary
		if s.AdminExposures != 0 || s.PossibleAdminPaths != 3 || s.Pending != 1 {
			t.Fatalf("unexpected detach-and-join summary: %+v (changes=%+v)", s, planDetach.EffectiveAccess.Changes)
		}

		leeCh, ok := findEffective(planDetach.EffectiveAccess.Changes, "lee", "app", false)
		if !ok || leeCh.Direction != AccessChange || leeCh.Before != "" || leeCh.After != "" || leeCh.AdminExposure || !leeCh.PossibleAdminExposure || leeCh.Certainty != CertaintyKnownPath {
			t.Fatalf("unexpected active lee detach-and-join entry: %+v", leeCh)
		}
		samCh, ok := findEffective(planDetach.EffectiveAccess.Changes, "sam", "app", false)
		if !ok || samCh.Direction != AccessChange || samCh.Before != "pull" || samCh.After != "pull" || samCh.AdminExposure || !samCh.PossibleAdminExposure {
			t.Fatalf("unexpected active sam weaker-path entry: %+v", samCh)
		}
		invCh, ok := findEffective(planDetach.EffectiveAccess.Changes, "newuser", "app", true)
		if !ok || invCh.Direction != AccessChange || invCh.Before != "" || invCh.After != "" || !invCh.Pending || invCh.AdminExposure || !invCh.PossibleAdminExposure || invCh.Certainty != CertaintyPending || !slices.Contains(invCh.Uncertainties, "masked_team_grant") || !slices.Contains(invCh.Uncertainties, "pending_invitation") {
			t.Fatalf("unexpected pending detach-and-join entry: %+v", invCh)
		}

		var out strings.Builder
		planDetach.Render(&out, false, Limits{Changes: 25, Removals: 10})
		rendered := out.String()
		if strings.Contains(rendered, "uncertain  ->") {
			t.Fatalf("rendered broken empty before text:\n%s", rendered)
		}
		for _, want := range []string{
			"EFFECTIVE ACCESS (3 people, 1 repository; 3 possible masked admin paths)",
			"lee: possible access on app via team:leaf (at most admin) [possible masked admin path]",
			"sam: uncertain pull -> at least pull on app via direct, team:leaf (at most admin) [possible masked admin path]",
			"newuser: pending possible access on app via team:leaf (at most admin) [pending possible masked admin path]",
			"Review the 3 possible masked admin paths in EFFECTIVE ACCESS before applying.",
		} {
			if !strings.Contains(rendered, want) {
				t.Errorf("missing %q in:\n%s", want, rendered)
			}
		}

		headReparent := &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Authoritative, Teams: config.Authoritative, Repositories: config.Unmanaged},
			Members: map[string]config.Member{
				"alice":   {Login: "alice", Admin: true},
				"lee":     {Login: "lee"},
				"sam":     {Login: "sam"},
				"newuser": {Login: "newuser"},
			},
			Teams: map[string]config.Team{
				"parent": {Name: "Parent"},
				"other":  {Name: "Other"},
				"leaf":   {Name: "Leaf", Parent: "other", Members: []string{"lee", "newuser"}},
			},
		}
		planReparent := Build(headReparent, live)
		leeRep, ok := findEffective(planReparent.EffectiveAccess.Changes, "lee", "app", false)
		if !ok || leeRep.Before != "" || leeRep.After != "push" || leeRep.AdminExposure || !leeRep.PossibleAdminExposure {
			t.Fatalf("unexpected active reparent-and-join entry: %+v", leeRep)
		}
		invRep, ok := findEffective(planReparent.EffectiveAccess.Changes, "newuser", "app", true)
		if !ok || invRep.Before != "" || invRep.After != "push" || !invRep.Pending || invRep.AdminExposure || !invRep.PossibleAdminExposure {
			t.Fatalf("unexpected pending reparent-and-join entry: %+v", invRep)
		}
		out.Reset()
		planReparent.Render(&out, false, Limits{Changes: 25, Removals: 10})
		for _, want := range []string{
			"lee: gains at least push on app via team:leaf (inherited from other), team:leaf (at most admin) [possible masked admin path]",
			"newuser: pending at least push on app via team:leaf (inherited from other), team:leaf (at most admin) [pending possible masked admin path]",
		} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("missing %q in:\n%s", want, out.String())
			}
		}
	})

	t.Run("possible masked admin gains stay visible above compact truncation", func(t *testing.T) {
		live := baseEffectiveLive()
		live.Repos["app"] = &github.Repo{Name: "app", Direct: map[string]github.DirectAccess{}}
		live.Repos["docs"] = &github.Repo{Name: "docs", Direct: map[string]github.DirectAccess{}}
		live.Teams["parent"] = &github.Team{
			ID: 10, Slug: "parent", Name: "Parent", Closed: true, Notifications: "notifications_enabled",
			Members: map[string]github.TeamMember{},
			Repos:   map[string]string{"app": "admin"},
		}
		live.Teams["leaf"] = &github.Team{
			ID: 11, Slug: "leaf", Name: "Leaf", Parent: "parent", Closed: true, Notifications: "notifications_enabled",
			Members: map[string]github.TeamMember{},
			Repos:   map[string]string{"app": "admin"},
		}
		live.Teams["readers"] = &github.Team{
			ID: 12, Slug: "readers", Name: "Readers", Closed: true, Notifications: "notifications_enabled",
			Members: map[string]github.TeamMember{},
			Repos:   map[string]string{"docs": "pull"},
		}
		readerMembers := make([]string, 0, 15)
		headMembers := map[string]config.Member{
			"alice":   {Login: "alice", Admin: true},
			"lee":     {Login: "lee"},
			"sam":     {Login: "sam"},
			"newuser": {Login: "newuser"},
		}
		for i := 1; i <= 15; i++ {
			login := fmt.Sprintf("aaa-reader-%02d", i)
			live.Members[login] = github.Member{Login: login, ID: int64(200 + i)}
			headMembers[login] = config.Member{Login: login}
			readerMembers = append(readerMembers, login)
		}
		head := &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Authoritative, Teams: config.Authoritative, Repositories: config.Unmanaged},
			Members:    headMembers,
			Teams: map[string]config.Team{
				"parent":  {Name: "Parent"},
				"leaf":    {Name: "Leaf", Members: []string{"lee", "newuser"}},
				"readers": {Name: "Readers", Members: readerMembers},
			},
		}
		plan := Build(head, live)
		var compact strings.Builder
		plan.Render(&compact, false, Limits{Changes: 25, Removals: 10})
		for _, want := range []string{
			"lee: possible access on app via team:leaf (at most admin) [possible masked admin path]",
			"newuser: pending possible access on app via team:leaf (at most admin) [pending possible masked admin path]",
			"... 7 more entries omitted.",
			"Review the 2 possible masked admin paths in EFFECTIVE ACCESS before applying.",
		} {
			if !strings.Contains(compact.String(), want) {
				t.Errorf("missing %q in compact truncated output:\n%s", want, compact.String())
			}
		}
	})
}
