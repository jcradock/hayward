package access

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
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

func TestApplyOwnerHandoverSucceedsInOrder(t *testing.T) {
	cases := []struct {
		name      string
		edit      func(head *config.Org, live *github.Live)
		promoPath string
		promoBody string
		wantCalls []string
	}{
		{
			name: "verified active promotion then remove sole owner",
			edit: func(head *config.Org, _ *github.Live) {
				head.Members["ann"] = config.Member{Login: "ann", Admin: true}
				delete(head.Members, "boss")
			},
			promoPath: "/orgs/acme/memberships/ann",
			promoBody: `{"state":"active","role":"admin","user":{"login":"ann","id":1}}`,
			wantCalls: []string{
				`PUT /orgs/acme/memberships/ann {"role":"admin"}`,
				`DELETE /orgs/acme/memberships/boss `,
			},
		},
		{
			name: "verified active promotion with different login casing then demote sole owner",
			edit: func(head *config.Org, _ *github.Live) {
				head.Members["ann"] = config.Member{Login: "ann", Admin: true}
				head.Members["boss"] = config.Member{Login: "boss", Admin: false}
			},
			promoPath: "/orgs/acme/memberships/ann",
			promoBody: `{"state":"active","role":"admin","user":{"login":"Ann","id":1}}`,
			wantCalls: []string{
				`PUT /orgs/acme/memberships/ann {"role":"admin"}`,
				`PUT /orgs/acme/memberships/boss {"role":"member"}`,
			},
		},
		{
			name: "verified active promotion then convert sole owner to collaborator",
			edit: func(head *config.Org, _ *github.Live) {
				head.Members["ann"] = config.Member{Login: "ann", Admin: true}
				delete(head.Members, "boss")
				head.Repos["app"].Collaborators["boss"] = config.Collaborator{Login: "boss", Permission: "pull"}
			},
			promoPath: "/orgs/acme/memberships/ann",
			promoBody: `{"state":"active","role":"admin","user":{"login":"ann","id":1}}`,
			wantCalls: []string{
				`PUT /orgs/acme/memberships/ann {"role":"admin"}`,
				`PUT /orgs/acme/outside_collaborators/boss `,
				`PUT /repos/acme/app/collaborators/boss {"permission":"pull"}`,
			},
		},
		{
			name: "verified active promotion of renamed member matched by ID then demote sole owner",
			edit: func(head *config.Org, live *github.Live) {
				live.Members["ann-new"] = github.Member{Login: "ann-new", ID: 1}
				delete(live.Members, "ann")
				live.Teams["core"].Members = map[string]github.TeamMember{"ann-new": {Login: "ann-new"}}
				head.Members["ann"] = config.Member{Login: "ann", ID: 1, Admin: true}
				head.Members["boss"] = config.Member{Login: "boss", Admin: false}
			},
			promoPath: "/orgs/acme/memberships/ann-new",
			promoBody: `{"state":"active","role":"admin","user":{"login":"ann-new","id":1}}`,
			wantCalls: []string{
				`PUT /orgs/acme/memberships/ann-new {"role":"admin"}`,
				`PUT /orgs/acme/memberships/boss {"role":"member"}`,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			head, live := declared(), matching()
			tc.edit(head, live)
			plan := Build(head, live)
			if len(plan.Blocked) != 0 {
				t.Fatalf("unexpected blockers: %v", plan.Blocked)
			}

			var calls []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/rate_limit" {
					io.WriteString(w, `{"resources":{"core":{"remaining":100}}}`)
					return
				}
				body, _ := io.ReadAll(r.Body)
				calls = append(calls, r.Method+" "+r.URL.Path+" "+string(body))
				if r.Method == http.MethodPut && r.URL.Path == tc.promoPath {
					io.WriteString(w, tc.promoBody)
					return
				}
				if r.Method == http.MethodPut && r.URL.Path == "/orgs/acme/memberships/boss" {
					io.WriteString(w, `{"state":"active","role":"member","user":{"login":"boss","id":2}}`)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			t.Cleanup(server.Close)
			client := github.NewClient("token", time.Minute, io.Discard)
			client.BaseURL = server.URL

			if err := Apply(context.Background(), client, plan, live, Limits{Changes: 10, Removals: 10}, io.Discard); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(calls, tc.wantCalls) {
				t.Fatalf("calls = %q, want %q", calls, tc.wantCalls)
			}
		})
	}
}

func TestApplyUnconfirmedPromotionProtectsSoleActiveOwner(t *testing.T) {
	ownerActions := []struct {
		name string
		edit func(head *config.Org)
	}{
		{
			name: "remove sole owner",
			edit: func(head *config.Org) {
				head.Members["ann"] = config.Member{Login: "ann", Admin: true}
				delete(head.Members, "boss")
			},
		},
		{
			name: "demote sole owner",
			edit: func(head *config.Org) {
				head.Members["ann"] = config.Member{Login: "ann", Admin: true}
				head.Members["boss"] = config.Member{Login: "boss", Admin: false}
			},
		},
		{
			name: "convert sole owner",
			edit: func(head *config.Org) {
				head.Members["ann"] = config.Member{Login: "ann", Admin: true}
				delete(head.Members, "boss")
				head.Repos["app"].Collaborators["boss"] = config.Collaborator{Login: "boss", Permission: "pull"}
			},
		},
	}

	responses := []struct {
		name       string
		status     int
		body       string
		wantErrSub string
	}{
		{
			name:       "pending 200 with login only",
			status:     http.StatusOK,
			body:       `{"state":"pending","role":"admin","user":{"login":"ann"}}`,
			wantErrSub: `expected active membership for ann, got state "pending"`,
		},
		{
			name:       "pending 200 with full user identity",
			status:     http.StatusOK,
			body:       `{"state":"pending","role":"admin","user":{"login":"ann","id":1}}`,
			wantErrSub: `expected active membership for ann, got state "pending"`,
		},
		{
			name:       "incorrect role member",
			status:     http.StatusOK,
			body:       `{"state":"active","role":"member","user":{"login":"ann","id":1}}`,
			wantErrSub: `expected admin role for ann, got role "member"`,
		},
		{
			name:       "empty 200 body",
			status:     http.StatusOK,
			body:       ``,
			wantErrSub: `expected active membership for ann, got state ""`,
		},
		{
			name:       "empty 204 response",
			status:     http.StatusNoContent,
			body:       ``,
			wantErrSub: `expected active membership for ann, got state ""`,
		},
		{
			name:       "empty json object",
			status:     http.StatusOK,
			body:       `{}`,
			wantErrSub: `expected active membership for ann, got state ""`,
		},
		{
			name:       "json null body",
			status:     http.StatusOK,
			body:       `null`,
			wantErrSub: `expected active membership for ann, got state ""`,
		},
		{
			name:       "invalid json body",
			status:     http.StatusOK,
			body:       `not-json`,
			wantErrSub: `PUT /orgs/acme/memberships/ann`,
		},
		{
			name:       "missing user object",
			status:     http.StatusOK,
			body:       `{"state":"active","role":"admin"}`,
			wantErrSub: `expected membership for ann, got login ""`,
		},
		{
			name:       "missing user id",
			status:     http.StatusOK,
			body:       `{"state":"active","role":"admin","user":{"login":"ann"}}`,
			wantErrSub: `missing user id in membership response for ann`,
		},
		{
			name:       "wrong account login",
			status:     http.StatusOK,
			body:       `{"state":"active","role":"admin","user":{"login":"mallory","id":1}}`,
			wantErrSub: `expected membership for ann, got login "mallory"`,
		},
		{
			name:       "wrong account id",
			status:     http.StatusOK,
			body:       `{"state":"active","role":"admin","user":{"login":"ann","id":999}}`,
			wantErrSub: `expected account id 1 for ann, got 999`,
		},
	}

	for _, resp := range responses {
		for _, action := range ownerActions {
			t.Run(resp.name+"/"+action.name, func(t *testing.T) {
				head, live := declared(), matching()
				action.edit(head)
				plan := Build(head, live)
				if len(plan.Blocked) != 0 {
					t.Fatalf("unexpected blockers: %v", plan.Blocked)
				}

				var calls []string
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/rate_limit" {
						io.WriteString(w, `{"resources":{"core":{"remaining":100}}}`)
						return
					}
					body, _ := io.ReadAll(r.Body)
					calls = append(calls, r.Method+" "+r.URL.Path+" "+string(body))
					if r.Method == http.MethodPut && r.URL.Path == "/orgs/acme/memberships/ann" {
						w.WriteHeader(resp.status)
						io.WriteString(w, resp.body)
						return
					}
					w.WriteHeader(http.StatusNoContent)
				}))
				t.Cleanup(server.Close)
				client := github.NewClient("token", time.Minute, io.Discard)
				client.BaseURL = server.URL

				var out strings.Builder
				err := Apply(context.Background(), client, plan, live, Limits{Changes: 10, Removals: 10}, &out)
				if err == nil {
					t.Fatal("expected Apply to fail closed on unconfirmed promotion")
				}
				if !strings.Contains(err.Error(), resp.wantErrSub) {
					t.Errorf("expected error containing %q, got: %v", resp.wantErrSub, err)
				}
				if !strings.Contains(err.Error(), "would leave no active organisation owner") {
					t.Errorf("expected last-owner refusal error, got: %v", err)
				}
				if !strings.Contains(out.String(), "refused:") {
					t.Errorf("expected refused log line, got:\n%s", out.String())
				}
				for _, call := range calls {
					if strings.Contains(call, "/memberships/boss") || strings.Contains(call, "/outside_collaborators/boss") {
						t.Fatalf("applier must not modify sole active owner boss after unconfirmed promotion; calls: %q", calls)
					}
				}
			})
		}
	}
}

func TestApplyFailedPromotionProtectsSoleActiveOwner(t *testing.T) {
	cases := []struct {
		name string
		edit func(head *config.Org)
	}{
		{
			name: "remove sole owner",
			edit: func(head *config.Org) {
				head.Members["ann"] = config.Member{Login: "ann", Admin: true}
				delete(head.Members, "boss")
			},
		},
		{
			name: "demote sole owner",
			edit: func(head *config.Org) {
				head.Members["ann"] = config.Member{Login: "ann", Admin: true}
				head.Members["boss"] = config.Member{Login: "boss", Admin: false}
			},
		},
		{
			name: "convert sole owner",
			edit: func(head *config.Org) {
				head.Members["ann"] = config.Member{Login: "ann", Admin: true}
				delete(head.Members, "boss")
				head.Repos["app"].Collaborators["boss"] = config.Collaborator{Login: "boss", Permission: "pull"}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			head, live := declared(), matching()
			tc.edit(head)
			plan := Build(head, live)
			if len(plan.Blocked) != 0 {
				t.Fatalf("unexpected blockers: %v", plan.Blocked)
			}

			var calls []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/rate_limit" {
					io.WriteString(w, `{"resources":{"core":{"remaining":100}}}`)
					return
				}
				body, _ := io.ReadAll(r.Body)
				calls = append(calls, r.Method+" "+r.URL.Path+" "+string(body))
				if r.Method == http.MethodPut && r.URL.Path == "/orgs/acme/memberships/ann" {
					w.WriteHeader(http.StatusUnprocessableEntity)
					io.WriteString(w, `{"message":"2FA required"}`)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			t.Cleanup(server.Close)
			client := github.NewClient("token", time.Minute, io.Discard)
			client.BaseURL = server.URL

			var out strings.Builder
			err := Apply(context.Background(), client, plan, live, Limits{Changes: 10, Removals: 10}, &out)
			if err == nil {
				t.Fatal("expected Apply to fail")
			}
			if !strings.Contains(err.Error(), "would leave no active organisation owner") {
				t.Errorf("expected owner protection error, got: %v", err)
			}
			if !strings.Contains(out.String(), "refused:") {
				t.Errorf("expected refused log line, got:\n%s", out.String())
			}
			for _, call := range calls {
				if strings.Contains(call, "/memberships/boss") || strings.Contains(call, "/outside_collaborators/boss") {
					t.Fatalf("applier must not modify sole active owner boss after failed promotion; calls: %q", calls)
				}
			}
		})
	}
}

func TestApplyFailedPromotionWithTwoOwnersKeepsLastActiveOwner(t *testing.T) {
	head, live := declared(), matching()
	live.Members["carol"] = github.Member{Login: "carol", ID: 10, Admin: true}
	head.Members["ann"] = config.Member{Login: "ann", Admin: true}
	delete(head.Members, "boss")
	head.Members["carol"] = config.Member{Login: "carol", Admin: false}

	var calls []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/rate_limit" {
			io.WriteString(w, `{"resources":{"core":{"remaining":100}}}`)
			return
		}
		body, _ := io.ReadAll(r.Body)
		calls = append(calls, r.Method+" "+r.URL.Path+" "+string(body))
		if r.Method == http.MethodPut && r.URL.Path == "/orgs/acme/memberships/ann" {
			w.WriteHeader(http.StatusForbidden)
			io.WriteString(w, `{"message":"denied"}`)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	client := github.NewClient("token", time.Minute, io.Discard)
	client.BaseURL = server.URL

	plan := Build(head, live)
	err := Apply(context.Background(), client, plan, live, Limits{Changes: 10, Removals: 10}, io.Discard)
	if err == nil {
		t.Fatal("expected error")
	}
	// ann promotion failed, boss removal ran (leaving carol), carol demotion was refused.
	want := []string{
		`PUT /orgs/acme/memberships/ann {"role":"admin"}`,
		`DELETE /orgs/acme/memberships/boss `,
	}
	if !slices.Equal(calls, want) {
		t.Fatalf("calls = %q, want %q", calls, want)
	}
}

func TestApplyFailedOwnerRemovalConservativelyProtectsRemainingOwner(t *testing.T) {
	live := matching()
	live.Members["carol"] = github.Member{Login: "carol", ID: 10, Admin: true}
	plan := &Plan{
		Org: "acme",
		Changes: []Change{
			{Op: SetMemberRole, User: "ann", Permission: "admin", Text: "make ann an admin (was a member)"},
			{Op: RemoveMember, User: "boss", Removal: true, Text: "remove boss from the organisation"},
			{Op: RemoveMember, User: "carol", Removal: true, Text: "remove carol from the organisation"},
		},
	}

	var calls []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/rate_limit" {
			io.WriteString(w, `{"resources":{"core":{"remaining":100}}}`)
			return
		}
		calls = append(calls, r.Method+" "+r.URL.Path)
		switch r.URL.Path {
		case "/orgs/acme/memberships/ann":
			w.WriteHeader(http.StatusForbidden)
			io.WriteString(w, `{"message":"denied"}`)
		case "/orgs/acme/memberships/boss":
			// Non-retriable error on boss removal: conservatively assume boss may no longer be an owner.
			w.WriteHeader(http.StatusUnprocessableEntity)
			io.WriteString(w, `{"message":"uncertain state"}`)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	t.Cleanup(server.Close)
	client := github.NewClient("token", time.Minute, io.Discard)
	client.BaseURL = server.URL

	err := Apply(context.Background(), client, plan, live, Limits{Changes: 10, Removals: 10}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "would leave no active organisation owner") {
		t.Fatalf("expected conservative owner refusal, got: %v", err)
	}
	for _, call := range calls {
		if strings.Contains(call, "/memberships/carol") {
			t.Fatalf("must not remove carol after uncertain failure removing boss; calls: %q", calls)
		}
	}
}

func TestApplyPreflightRefusesUnsafeHandCraftedPlansWithZeroCalls(t *testing.T) {
	tests := []struct {
		name string
		plan *Plan
	}{
		{
			name: "remove sole owner directly",
			plan: &Plan{Org: "acme", Changes: []Change{{Op: RemoveMember, User: "boss", Removal: true, Text: "remove boss"}}},
		},
		{
			name: "case-insensitive login match",
			plan: &Plan{Org: "acme", Changes: []Change{{Op: SetMemberRole, User: "BOSS", Permission: "member", Removal: true, Text: "demote BOSS"}}},
		},
		{
			name: "convert sole owner directly",
			plan: &Plan{Org: "acme", Changes: []Change{{Op: ConvertMember, User: "boss", Removal: true, Text: "convert boss"}}},
		},
		{
			name: "wrong order remove before promote",
			plan: &Plan{Org: "acme", Changes: []Change{
				{Op: RemoveMember, User: "boss", Removal: true, Text: "remove boss"},
				{Op: SetMemberRole, User: "ann", Permission: "admin", Text: "promote ann"},
			}},
		},
		{
			name: "promoting a non-member does not create an active owner",
			plan: &Plan{Org: "acme", Changes: []Change{
				{Op: SetMemberRole, User: "outsider", Permission: "admin", Text: "promote outsider"},
				{Op: RemoveMember, User: "boss", Removal: true, Text: "remove boss"},
			}},
		},
		{
			name: "removing then re-promoting an active member does not create an active owner",
			plan: &Plan{Org: "acme", Changes: []Change{
				{Op: RemoveMember, User: "ann", Removal: true, Text: "remove ann"},
				{Op: SetMemberRole, User: "ann", Permission: "admin", Text: "promote ann"},
				{Op: RemoveMember, User: "boss", Removal: true, Text: "remove boss"},
			}},
		},
		{
			name: "duplicate promotion of sole owner does not double count",
			plan: &Plan{Org: "acme", Changes: []Change{
				{Op: SetMemberRole, User: "boss", Permission: "admin", Text: "promote boss"},
				{Op: RemoveMember, User: "boss", Removal: true, Text: "remove boss"},
			}},
		},
		{
			name: "invite admin then remove sole owner",
			plan: &Plan{Org: "acme", Changes: []Change{
				{Op: Invite, User: "new", UserID: 3, Permission: "admin", Text: "invite new"},
				{Op: RemoveMember, User: "boss", Removal: true, Text: "remove boss"},
			}},
		},
		{
			name: "conflicting planned and live account ids on promotion refused before API calls",
			plan: &Plan{Org: "acme", Changes: []Change{
				{Op: SetMemberRole, User: "ann", UserID: 999, Permission: "admin", Text: "promote ann"},
				{Op: RemoveMember, User: "boss", Removal: true, Text: "remove boss"},
			}},
		},
		{
			name: "blocked plan refused before any API calls",
			plan: &Plan{
				Org:     "acme",
				Changes: []Change{{Op: Invite, User: "new", UserID: 3, Permission: "admin", Text: "invite new"}},
				Blocked: []string{"cannot remove boss from the organisation: no active organisation owner would remain"},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			live := matching()
			requests := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests++
				w.WriteHeader(http.StatusInternalServerError)
			}))
			t.Cleanup(server.Close)
			client := github.NewClient("token", time.Minute, io.Discard)
			client.BaseURL = server.URL

			err := Apply(context.Background(), client, tc.plan, live, Limits{Changes: 10, Removals: 10}, io.Discard)
			if err == nil {
				t.Fatal("expected Apply to refuse unsafe plan")
			}
			if requests != 0 {
				t.Fatalf("expected 0 HTTP requests, got %d", requests)
			}
		})
	}

	t.Run("missing known account id on promotion refused before API calls", func(t *testing.T) {
		live := matching()
		live.Members["ann"] = github.Member{Login: "ann", ID: 0}
		plan := &Plan{Org: "acme", Changes: []Change{
			{Op: SetMemberRole, User: "ann", Permission: "admin", Text: "promote ann"},
			{Op: RemoveMember, User: "boss", Removal: true, Text: "remove boss"},
		}}
		requests := 0
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests++
			w.WriteHeader(http.StatusInternalServerError)
		}))
		t.Cleanup(server.Close)
		client := github.NewClient("token", time.Minute, io.Discard)
		client.BaseURL = server.URL

		if err := Apply(context.Background(), client, plan, live, Limits{Changes: 10, Removals: 10}, io.Discard); err == nil {
			t.Fatal("expected Apply to refuse promotion with missing known account id")
		}
		if requests != 0 {
			t.Fatalf("expected 0 HTTP requests, got %d", requests)
		}
	})
}

func TestPermissionDowngradesCountedAgainstRemovalLimits(t *testing.T) {
	tests := []struct {
		name         string
		edit         func(head *config.Org, live *github.Live)
		wantRemovals int
		wantChanges  int
	}{
		{
			name: "org admin demotion counts as removal",
			edit: func(head *config.Org, live *github.Live) {
				live.Members["carol"] = github.Member{Login: "carol", ID: 10, Admin: true}
				head.Members["carol"] = config.Member{Login: "carol", Admin: false}
			},
			wantRemovals: 1,
			wantChanges:  1,
		},
		{
			name: "org member promotion does not count as removal",
			edit: func(head *config.Org, _ *github.Live) {
				head.Members["ann"] = config.Member{Login: "ann", Admin: true}
			},
			wantRemovals: 0,
			wantChanges:  1,
		},
		{
			name: "team maintainer demotion counts as removal",
			edit: func(head *config.Org, live *github.Live) {
				live.Teams["core"].Members["ann"] = github.TeamMember{Login: "ann", Maintainer: true}
			},
			wantRemovals: 1,
			wantChanges:  1,
		},
		{
			name: "team member promotion to maintainer does not count as removal",
			edit: func(head *config.Org, _ *github.Live) {
				head.Teams["core"] = config.Team{Name: "Core", Parent: "engineering", Maintainers: []string{"ann"}}
			},
			wantRemovals: 0,
			wantChanges:  1,
		},
		{
			name: "team repo downgrade admin to push counts as removal",
			edit: func(_ *config.Org, live *github.Live) {
				live.Teams["core"].Repos["app"] = "admin"
			},
			wantRemovals: 1,
			wantChanges:  1,
		},
		{
			name: "team repo downgrade maintain to triage counts as removal",
			edit: func(head *config.Org, live *github.Live) {
				live.Teams["core"].Repos["app"] = "maintain"
				head.Repos["app"].Teams["core"] = "triage"
			},
			wantRemovals: 1,
			wantChanges:  1,
		},
		{
			name: "team repo upgrade push to admin does not count as removal",
			edit: func(head *config.Org, _ *github.Live) {
				head.Repos["app"].Teams["core"] = "admin"
			},
			wantRemovals: 0,
			wantChanges:  1,
		},
		{
			name: "team repo unknown custom role conservatively counts as removal",
			edit: func(head *config.Org, live *github.Live) {
				live.Teams["core"].Repos["app"] = "release_manager"
				head.Repos["app"].Teams["core"] = "admin"
			},
			wantRemovals: 1,
			wantChanges:  1,
		},
		{
			name: "collaborator downgrade admin to pull counts as removal",
			edit: func(_ *config.Org, live *github.Live) {
				live.Repos["app"].Direct["guest"] = github.DirectAccess{Login: "guest", Permission: "admin"}
			},
			wantRemovals: 1,
			wantChanges:  1,
		},
		{
			name: "collaborator upgrade pull to push does not count as removal",
			edit: func(head *config.Org, _ *github.Live) {
				head.Repos["app"].Collaborators["guest"] = config.Collaborator{Login: "guest", Permission: "push"}
			},
			wantRemovals: 0,
			wantChanges:  1,
		},
		{
			name: "new collaborator grant does not count as removal",
			edit: func(head *config.Org, _ *github.Live) {
				head.Repos["app"].Collaborators["new"] = config.Collaborator{Login: "new", Permission: "pull"}
			},
			wantRemovals: 0,
			wantChanges:  1,
		},
		{
			name: "collaborator unknown custom role conservatively counts as removal",
			edit: func(head *config.Org, live *github.Live) {
				live.Repos["app"].Direct["guest"] = github.DirectAccess{Login: "guest", Permission: "security_reviewer"}
				head.Repos["app"].Collaborators["guest"] = config.Collaborator{Login: "guest", Permission: "push"}
			},
			wantRemovals: 1,
			wantChanges:  1,
		},
		{
			name: "removing team parent conservatively counts as removal",
			edit: func(head *config.Org, _ *github.Live) {
				core := head.Teams["core"]
				core.Parent = ""
				head.Teams["core"] = core
			},
			wantRemovals: 1,
			wantChanges:  1,
		},
		{
			name: "reparenting team to unrelated branch conservatively counts as removal",
			edit: func(head *config.Org, live *github.Live) {
				live.Teams["ops"] = &github.Team{ID: 12, Slug: "ops", Name: "Ops", Closed: true, Notifications: "notifications_enabled", Repos: map[string]string{}}
				head.Teams["ops"] = config.Team{Name: "Ops"}
				core := head.Teams["core"]
				core.Parent = "ops"
				head.Teams["core"] = core
			},
			wantRemovals: 1,
			wantChanges:  1,
		},
		{
			name: "reparenting team upward away from intermediate parent conservatively counts as removal",
			edit: func(head *config.Org, live *github.Live) {
				live.Teams["backend"] = &github.Team{ID: 12, Slug: "backend", Name: "Backend", Parent: "engineering", Closed: true, Notifications: "notifications_enabled", Repos: map[string]string{}}
				live.Teams["core"].Parent = "backend"
				head.Teams["backend"] = config.Team{Name: "Backend", Parent: "engineering"}
				core := head.Teams["core"]
				core.Parent = "engineering"
				head.Teams["core"] = core
			},
			wantRemovals: 1,
			wantChanges:  1,
		},
		{
			name: "reparenting team under descendant of existing parent does not count as removal",
			edit: func(head *config.Org, live *github.Live) {
				live.Teams["backend"] = &github.Team{ID: 12, Slug: "backend", Name: "Backend", Parent: "engineering", Closed: true, Notifications: "notifications_enabled", Repos: map[string]string{}}
				head.Teams["backend"] = config.Team{Name: "Backend", Parent: "engineering"}
				core := head.Teams["core"]
				core.Parent = "backend"
				head.Teams["core"] = core
			},
			wantRemovals: 0,
			wantChanges:  1,
		},
		{
			name: "attaching parent to top-level team does not count as removal",
			edit: func(head *config.Org, live *github.Live) {
				live.Teams["ops"] = &github.Team{ID: 12, Slug: "ops", Name: "Ops", Closed: true, Notifications: "notifications_enabled", Repos: map[string]string{}}
				head.Teams["ops"] = config.Team{Name: "Ops", Parent: "engineering"}
			},
			wantRemovals: 0,
			wantChanges:  1,
		},
		{
			name: "team metadata update does not count as removal",
			edit: func(head *config.Org, _ *github.Live) {
				eng := head.Teams["engineering"]
				eng.Description = "Core engineering org"
				head.Teams["engineering"] = eng
			},
			wantRemovals: 0,
			wantChanges:  1,
		},
		{
			name: "overlapping direct admin grant does not exempt team downgrade from removal limit",
			edit: func(head *config.Org, live *github.Live) {
				live.Repos["app"].Direct["ann"] = github.DirectAccess{Login: "ann", Permission: "admin"}
				head.Repos["app"].Collaborators["ann"] = config.Collaborator{Login: "ann", Permission: "admin"}
				live.Teams["core"].Repos["app"] = "admin"
			},
			wantRemovals: 1,
			wantChanges:  1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			head, live := declared(), matching()
			tc.edit(head, live)
			plan := Build(head, live)
			if len(plan.Blocked) != 0 {
				t.Fatalf("unexpected blockers: %v", plan.Blocked)
			}
			if len(plan.Changes) != tc.wantChanges {
				t.Fatalf("changes = %d (%v), want %d", len(plan.Changes), lines(plan), tc.wantChanges)
			}
			if got := plan.Removals(); got != tc.wantRemovals {
				t.Fatalf("Removals() = %d, want %d (changes: %v)", got, tc.wantRemovals, lines(plan))
			}

			// Verify Limits.Check enforces exact threshold.
			if err := (Limits{Changes: 10, Removals: tc.wantRemovals}).Check(plan); err != nil {
				t.Fatalf("expected limit %d to allow plan, got: %v", tc.wantRemovals, err)
			}
			if tc.wantRemovals > 0 {
				if err := (Limits{Changes: 10, Removals: tc.wantRemovals - 1}).Check(plan); err == nil || !strings.Contains(err.Error(), "--max-removals") {
					t.Fatalf("expected limit %d to reject plan, got: %v", tc.wantRemovals-1, err)
				}
			}
		})
	}
}

func TestApplyRefusesPermissionDowngradeWhenMaxRemovalsZero(t *testing.T) {
	head, live := declared(), matching()
	live.Teams["core"].Repos["app"] = "admin" // downgrade admin -> push

	var calls []string
	client := recorder(t, &calls)
	plan := Build(head, live)
	err := Apply(context.Background(), client, plan, live, Limits{Changes: 10, Removals: 0}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "planned removals (1) exceed --max-removals=0") {
		t.Fatalf("expected removal limit refusal, got: %v", err)
	}
	if len(calls) != 0 {
		t.Fatalf("expected zero HTTP writes, got: %v", calls)
	}
}

func TestApplyContextCancelOnPromotionStopsBeforeOwnerRemoval(t *testing.T) {
	head, live := declared(), matching()
	head.Members["ann"] = config.Member{Login: "ann", Admin: true}
	delete(head.Members, "boss")
	plan := Build(head, live)

	ctx, cancel := context.WithCancel(context.Background())
	var calls []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/rate_limit" {
			io.WriteString(w, `{"resources":{"core":{"remaining":100}}}`)
			return
		}
		calls = append(calls, r.Method+" "+r.URL.Path)
		if r.Method == http.MethodPut && r.URL.Path == "/orgs/acme/memberships/ann" {
			cancel()
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	client := github.NewClient("token", time.Minute, io.Discard)
	client.BaseURL = server.URL

	err := Apply(ctx, client, plan, live, Limits{Changes: 10, Removals: 10}, io.Discard)
	if err == nil {
		t.Fatal("expected Apply to stop on cancellation")
	}
	for _, call := range calls {
		if strings.Contains(call, "/memberships/boss") {
			t.Fatalf("must not remove boss after cancelled promotion; calls: %q", calls)
		}
	}
}

func TestRenderMatchesConservativeRemovalCount(t *testing.T) {
	head, live := declared(), matching()
	live.Members["carol"] = github.Member{Login: "carol", ID: 10, Admin: true}
	head.Members["carol"] = config.Member{Login: "carol", Admin: false}                   // downgrade (-1)
	live.Teams["core"].Repos["app"] = "admin"                                             // downgrade (-1)
	live.Teams["core"].Members["ann"] = github.TeamMember{Login: "ann", Maintainer: true} // downgrade (-1)
	head.Members["new"] = config.Member{Login: "new"}                                     // additive (+0)

	plan := Build(head, live)
	if len(plan.Changes) != 4 || plan.Removals() != 3 {
		t.Fatalf("changes=%d removals=%d (%v)", len(plan.Changes), plan.Removals(), lines(plan))
	}
	var out strings.Builder
	plan.Render(&out, false, Limits{Changes: 10, Removals: 2})
	rendered := out.String()
	if !strings.Contains(rendered, "planned removals (3) exceed --max-removals=2") {
		t.Fatalf("expected limit warning in render output:\n%s", rendered)
	}
	if !strings.Contains(rendered, "1 addition, 0 modifications, 3 removals") {
		t.Fatalf("summary must match the removal limit count:\n%s", rendered)
	}
	minusLines := 0
	for _, line := range strings.Split(rendered, "\n") {
		if strings.HasPrefix(line, "  - ") {
			minusLines++
		}
	}
	if minusLines != plan.Removals() {
		t.Fatalf("rendered %d minus lines, want %d:\n%s", minusLines, plan.Removals(), rendered)
	}
}
