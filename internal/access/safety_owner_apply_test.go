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
