package access

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jcradock/hayward/internal/config"
	"github.com/jcradock/hayward/internal/github"
)

func TestOwnerProtectionPlannerBlocksUnsafeSequences(t *testing.T) {
	inviteTime := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

	tests := []struct {
		name            string
		edit            func(head *config.Org, live *github.Live)
		wantChanges     []Op
		wantBlockedSubs []string
		wantWaitingSubs []string
	}{
		{
			name: "pending admin invitation blocks removing sole active owner",
			edit: func(head *config.Org, live *github.Live) {
				delete(head.Members, "boss")
				head.Members["newadmin"] = config.Member{Login: "newadmin", Admin: true}
				live.Invitations = []github.Invitation{{ID: 1, Login: "newadmin", Role: "admin", CreatedAt: inviteTime}}
			},
			wantBlockedSubs: []string{"cannot remove boss from the organisation: no active organisation owner would remain"},
			wantWaitingSubs: []string{"newadmin has not accepted the invitation"},
		},
		{
			name: "pending admin invitation blocks demoting sole active owner",
			edit: func(head *config.Org, live *github.Live) {
				head.Members["boss"] = config.Member{Login: "boss", Admin: false}
				head.Members["newadmin"] = config.Member{Login: "newadmin", Admin: true}
				live.Invitations = []github.Invitation{{ID: 1, Login: "newadmin", Role: "admin", CreatedAt: inviteTime}}
			},
			wantBlockedSubs: []string{"cannot demote boss to a member: no active organisation owner would remain"},
			wantWaitingSubs: []string{"newadmin has not accepted the invitation"},
		},
		{
			name: "pending admin invitation blocks converting sole active owner",
			edit: func(head *config.Org, live *github.Live) {
				delete(head.Members, "boss")
				head.Members["newadmin"] = config.Member{Login: "newadmin", Admin: true}
				head.Repos["app"].Collaborators["boss"] = config.Collaborator{Login: "boss", Permission: "pull"}
				live.Invitations = []github.Invitation{{ID: 1, Login: "newadmin", Role: "admin", CreatedAt: inviteTime}}
			},
			wantChanges:     []Op{SetCollaborator},
			wantBlockedSubs: []string{"cannot convert boss to an outside collaborator: no active organisation owner would remain"},
			wantWaitingSubs: []string{"newadmin has not accepted the invitation"},
		},
		{
			name: "pending member invitation declared admin blocks demoting sole active owner",
			edit: func(head *config.Org, live *github.Live) {
				head.Members["boss"] = config.Member{Login: "boss", Admin: false}
				head.Members["newadmin"] = config.Member{Login: "newadmin", Admin: true}
				live.Invitations = []github.Invitation{{ID: 1, Login: "newadmin", Role: "direct_member", CreatedAt: inviteTime}}
			},
			wantBlockedSubs: []string{
				"cannot demote boss to a member: no active organisation owner would remain",
				"pending invitation for newadmin has role direct_member, but declared admin",
			},
		},
		{
			name: "email-only admin invitation does not count as active owner",
			edit: func(head *config.Org, live *github.Live) {
				head.Members["boss"] = config.Member{Login: "boss", Admin: false}
				live.Invitations = []github.Invitation{{ID: 99, Login: "", Role: "admin", CreatedAt: inviteTime}}
			},
			wantBlockedSubs: []string{"cannot demote boss to a member: no active organisation owner would remain"},
		},
		{
			name: "new uninvited admin blocks removing sole owner and does not free seat when full",
			edit: func(head *config.Org, live *github.Live) {
				delete(head.Members, "boss")
				head.Members["new"] = config.Member{Login: "new", Admin: true}
				live.Seats = 2
				live.FilledSeats = 2
			},
			wantBlockedSubs: []string{
				"cannot remove boss from the organisation: no active organisation owner would remain",
				"no seat left to invite new",
			},
		},
		{
			name: "new uninvited admin with spare seat still blocks removing sole owner",
			edit: func(head *config.Org, live *github.Live) {
				delete(head.Members, "boss")
				head.Members["new"] = config.Member{Login: "new", Admin: true}
			},
			wantChanges:     []Op{Invite},
			wantBlockedSubs: []string{"cannot remove boss from the organisation: no active organisation owner would remain"},
		},
		{
			name: "missing GitHub user declared admin blocks demoting sole active owner",
			edit: func(head *config.Org, live *github.Live) {
				head.Members["boss"] = config.Member{Login: "boss", Admin: false}
				head.Members["ghost"] = config.Member{Login: "ghost", Admin: true}
				live.MissingUsers["ghost"] = true
			},
			wantBlockedSubs: []string{
				"cannot demote boss to a member: no active organisation owner would remain",
				"user ghost does not exist on GitHub",
			},
		},
		{
			name: "missing GitHub user declared admin blocks converting sole active owner",
			edit: func(head *config.Org, live *github.Live) {
				delete(head.Members, "boss")
				head.Members["ghost"] = config.Member{Login: "ghost", Admin: true}
				head.Repos["app"].Collaborators["boss"] = config.Collaborator{Login: "boss", Permission: "pull"}
				live.MissingUsers["ghost"] = true
			},
			wantChanges: []Op{SetCollaborator},
			wantBlockedSubs: []string{
				"cannot convert boss to an outside collaborator: no active organisation owner would remain",
				"user ghost does not exist on GitHub",
			},
		},
		{
			name: "missing GitHub user declared admin holds removing sole active owner",
			edit: func(head *config.Org, live *github.Live) {
				delete(head.Members, "boss")
				head.Members["ghost"] = config.Member{Login: "ghost", Admin: true}
				live.MissingUsers["ghost"] = true
			},
			wantBlockedSubs: []string{
				"boss is undeclared but may be a renamed user",
				"user ghost does not exist on GitHub",
			},
		},
		{
			name: "active member with mismatched ID cannot satisfy owner requirement",
			edit: func(head *config.Org, live *github.Live) {
				head.Members["ann"] = config.Member{Login: "ann", ID: 999, Admin: true}
				head.Members["boss"] = config.Member{Login: "boss", Admin: false}
			},
			wantBlockedSubs: []string{
				"cannot demote boss to a member: no active organisation owner would remain",
				"login ann has a different id",
			},
		},
		{
			name: "unresolved user ID cannot be invited or satisfy owner requirement",
			edit: func(head *config.Org, live *github.Live) {
				head.Members["unknown"] = config.Member{Login: "unknown", Admin: true}
				delete(head.Members, "boss")
			},
			wantBlockedSubs: []string{
				"cannot remove boss from the organisation: no active organisation owner would remain",
				"user unknown could not be resolved to a GitHub account id",
			},
		},
		{
			name: "reused login with wrong ID cannot satisfy owner requirement",
			edit: func(head *config.Org, live *github.Live) {
				head.Members["new"] = config.Member{Login: "new", ID: 44, Admin: true}
				head.Members["boss"] = config.Member{Login: "boss", Admin: false}
			},
			wantBlockedSubs: []string{
				"cannot demote boss to a member: no active organisation owner would remain",
				"login new now belongs to a different account than id 44",
			},
		},
		{
			name: "multiple active owners all targeted are all protected when no active owner remains",
			edit: func(head *config.Org, live *github.Live) {
				live.Members["carol"] = github.Member{Login: "carol", ID: 10, Admin: true}
				live.Members["dave"] = github.Member{Login: "dave", ID: 11, Admin: true}
				delete(head.Members, "boss")
				head.Members["carol"] = config.Member{Login: "carol", Admin: false}
				head.Repos["app"].Collaborators["dave"] = config.Collaborator{Login: "dave", Permission: "pull"}
				head.Members["newadmin"] = config.Member{Login: "newadmin", Admin: true}
				live.Invitations = []github.Invitation{{ID: 5, Login: "newadmin", Role: "admin", CreatedAt: inviteTime}}
			},
			wantChanges: []Op{SetCollaborator},
			wantBlockedSubs: []string{
				"cannot remove boss from the organisation: no active organisation owner would remain",
				"cannot demote carol to a member: no active organisation owner would remain",
				"cannot convert dave to an outside collaborator: no active organisation owner would remain",
			},
		},
		{
			name: "programmatic zero-admin config blocks removing sole owner",
			edit: func(head *config.Org, _ *github.Live) {
				delete(head.Members, "boss")
			},
			wantBlockedSubs: []string{"cannot remove boss from the organisation: no active organisation owner would remain"},
		},
		{
			name: "active member without resolved live ID cannot satisfy owner requirement",
			edit: func(head *config.Org, live *github.Live) {
				live.Members["ann"] = github.Member{Login: "ann", ID: 0}
				head.Members["ann"] = config.Member{Login: "ann", Admin: true}
				head.Members["boss"] = config.Member{Login: "boss", Admin: false}
			},
			wantChanges:     []Op{SetMemberRole},
			wantBlockedSubs: []string{"cannot demote boss to a member: no active organisation owner would remain"},
		},
		{
			name: "rename collision with active member blocks both promotion and sole owner demotion",
			edit: func(head *config.Org, live *github.Live) {
				head.Members["old-ann"] = config.Member{Login: "old-ann", ID: 1, Admin: true}
				head.Members["ann"] = config.Member{Login: "ann", Admin: false}
				head.Members["boss"] = config.Member{Login: "boss", Admin: false}
			},
			wantBlockedSubs: []string{
				"user old-ann was renamed to ann, which is also declared",
				"cannot demote boss to a member: no active organisation owner would remain",
			},
		},
		{
			name: "rename collision on sole active owner leaves owner untouched regardless of alphabetical order",
			edit: func(head *config.Org, live *github.Live) {
				live.Members["amy"] = github.Member{Login: "amy", ID: 2, Admin: true}
				delete(live.Members, "boss")
				delete(head.Members, "boss")
				head.Members["zoe"] = config.Member{Login: "zoe", ID: 2, Admin: true}
				head.Members["amy"] = config.Member{Login: "amy", Admin: false}
			},
			wantBlockedSubs: []string{"user zoe was renamed to amy, which is also declared"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			head, live := declared(), matching()
			tc.edit(head, live)
			plan := Build(head, live)

			var gotOps []Op
			for _, c := range plan.Changes {
				gotOps = append(gotOps, c.Op)
				if c.Op == RemoveMember || c.Op == ConvertMember || (c.Op == SetMemberRole && c.Permission != "admin") {
					t.Errorf("unexpected owner-losing change planned: %+v", c)
				}
			}
			if !slices.Equal(gotOps, tc.wantChanges) {
				t.Errorf("change ops = %v, want %v (lines: %v)", gotOps, tc.wantChanges, lines(plan))
			}
			for _, sub := range tc.wantBlockedSubs {
				if !slices.ContainsFunc(plan.Blocked, func(s string) bool { return strings.Contains(s, sub) }) {
					t.Errorf("missing blocker containing %q; got blocked: %v", sub, plan.Blocked)
				}
			}
			for _, sub := range tc.wantWaitingSubs {
				if !slices.ContainsFunc(plan.Waiting, func(s string) bool { return strings.Contains(s, sub) }) {
					t.Errorf("missing waiting entry containing %q; got waiting: %v", sub, plan.Waiting)
				}
			}
		})
	}
}

func TestOwnerHandoverOrdering(t *testing.T) {
	t.Run("promotion runs before demotion even when alphabetically later", func(t *testing.T) {
		head, live := declared(), matching()
		live.Members["zara"] = github.Member{Login: "zara", ID: 20}
		head.Members["zara"] = config.Member{Login: "zara", Admin: true}
		head.Members["boss"] = config.Member{Login: "boss", Admin: false}

		plan := Build(head, live)
		if len(plan.Blocked) != 0 {
			t.Fatalf("unexpected blockers: %v", plan.Blocked)
		}
		if len(plan.Changes) != 2 {
			t.Fatalf("want 2 changes, got %v", lines(plan))
		}
		if plan.Changes[0].Op != SetMemberRole || plan.Changes[0].User != "zara" || plan.Changes[0].Permission != "admin" || plan.Changes[0].Removal {
			t.Fatalf("first change must be admin promotion for zara, got %+v", plan.Changes[0])
		}
		if plan.Changes[1].Op != SetMemberRole || plan.Changes[1].User != "boss" || plan.Changes[1].Permission != "member" || !plan.Changes[1].Removal {
			t.Fatalf("second change must be demotion for boss, got %+v", plan.Changes[1])
		}
	})

	t.Run("promotion runs before removal and removal runs before invite", func(t *testing.T) {
		head, live := declared(), matching()
		live.Seats = 2
		live.FilledSeats = 2
		head.Members["ann"] = config.Member{Login: "ann", Admin: true}
		delete(head.Members, "boss")
		head.Members["new"] = config.Member{Login: "new"}

		plan := Build(head, live)
		if len(plan.Blocked) != 0 {
			t.Fatalf("unexpected blockers: %v", plan.Blocked)
		}
		wantOps := []Op{SetMemberRole, RemoveMember, Invite}
		var gotOps []Op
		for _, c := range plan.Changes {
			gotOps = append(gotOps, c.Op)
		}
		if !slices.Equal(gotOps, wantOps) {
			t.Fatalf("got ops %v (%v), want %v", gotOps, lines(plan), wantOps)
		}
		if plan.Changes[0].User != "ann" || plan.Changes[0].Permission != "admin" {
			t.Fatalf("expected ann promotion first, got %+v", plan.Changes[0])
		}
		if plan.Changes[1].User != "boss" {
			t.Fatalf("expected boss removal second, got %+v", plan.Changes[1])
		}
	})

	t.Run("promotion runs before conversion to outside collaborator", func(t *testing.T) {
		head, live := declared(), matching()
		head.Members["ann"] = config.Member{Login: "ann", Admin: true}
		delete(head.Members, "boss")
		head.Repos["app"].Collaborators["boss"] = config.Collaborator{Login: "boss", Permission: "pull"}

		plan := Build(head, live)
		if len(plan.Blocked) != 0 {
			t.Fatalf("unexpected blockers: %v", plan.Blocked)
		}
		wantOps := []Op{SetMemberRole, ConvertMember, SetCollaborator}
		var gotOps []Op
		for _, c := range plan.Changes {
			gotOps = append(gotOps, c.Op)
		}
		if !slices.Equal(gotOps, wantOps) {
			t.Fatalf("got ops %v (%v), want %v", gotOps, lines(plan), wantOps)
		}
	})

	t.Run("renamed active member matched by ID can receive ownership", func(t *testing.T) {
		head, live := declared(), matching()
		live.Members["ann-new"] = github.Member{Login: "ann-new", ID: 1}
		delete(live.Members, "ann")
		live.Teams["core"].Members = map[string]github.TeamMember{"ann-new": {Login: "ann-new"}}
		head.Members["ann"] = config.Member{Login: "ann", ID: 1, Admin: true}
		head.Members["boss"] = config.Member{Login: "boss", Admin: false}

		plan := Build(head, live)
		if len(plan.Blocked) != 0 {
			t.Fatalf("unexpected blockers: %v", plan.Blocked)
		}
		if len(plan.Changes) != 2 || plan.Changes[0].User != "ann-new" || plan.Changes[0].Permission != "admin" || plan.Changes[1].User != "boss" {
			t.Fatalf("unexpected changes: %+v", plan.Changes)
		}
	})

	t.Run("removing one of two active owners is allowed", func(t *testing.T) {
		head, live := declared(), matching()
		live.Members["carol"] = github.Member{Login: "carol", ID: 10, Admin: true}
		head.Members["carol"] = config.Member{Login: "carol", Admin: true}
		delete(head.Members, "boss")

		plan := Build(head, live)
		if len(plan.Blocked) != 0 {
			t.Fatalf("unexpected blockers: %v", plan.Blocked)
		}
		if len(plan.Changes) != 1 || plan.Changes[0].Op != RemoveMember || plan.Changes[0].User != "boss" {
			t.Fatalf("unexpected changes: %+v", plan.Changes)
		}
	})
}
