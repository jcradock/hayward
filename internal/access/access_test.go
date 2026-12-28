package access

import (
	"context"
	"encoding/json"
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

func declared() *config.Org {
	return &config.Org{
		Name: "acme", Management: config.Management{Members: config.Authoritative, Teams: config.Authoritative, Repositories: config.Authoritative},
		Members: map[string]config.Member{"ann": {Login: "ann"}, "boss": {Login: "boss", Admin: true}},
		Teams:   map[string]config.Team{"engineering": {Name: "Engineering"}, "core": {Name: "Core", Parent: "engineering", Members: []string{"ann"}}},
		Repos: map[string]config.Repo{"app": {
			Name: "app", Teams: map[string]string{"core": "push"},
			Collaborators: map[string]config.Collaborator{"guest": {Login: "guest", Permission: "pull"}},
		}},
	}
}

func matching() *github.Live {
	return &github.Live{
		Seats: 10, FilledSeats: 3,
		Members: map[string]github.Member{"ann": {Login: "ann", ID: 1}, "boss": {Login: "boss", ID: 2, Admin: true}},
		Teams: map[string]*github.Team{
			"engineering": {ID: 10, Slug: "engineering", Name: "Engineering", Closed: true, Notifications: "notifications_enabled", Repos: map[string]string{}},
			"core": {ID: 11, Slug: "core", Name: "Core", Closed: true, Notifications: "notifications_enabled", Parent: "engineering",
				Members: map[string]github.TeamMember{"ann": {Login: "ann"}}, Repos: map[string]string{"app": "push"}},
		},
		Repos:     map[string]*github.Repo{"app": {Name: "app", Direct: map[string]github.DirectAccess{"guest": {Login: "guest", Permission: "pull"}}}},
		RoleIDs:   map[string]int64{"all_repo_read": 7},
		TeamRoles: map[string][]string{}, UserRoles: map[string][]string{},
		RepoAliases: map[string]string{}, MissingUsers: map[string]bool{}, UserIDs: map[string]int64{"new": 3},
		RepoInvitations: map[string][]github.RepoInvitation{},
	}
}

func lines(p *Plan) []string {
	var all []string
	for _, change := range p.Changes {
		sign := "+ "
		if change.Removal {
			sign = "- "
		}
		all = append(all, sign+change.Text)
	}
	for _, group := range []struct {
		sign  string
		lines []string
	}{{"x ", p.Blocked}, {"> ", p.Renamed}, {"~ ", p.Waiting}} {
		for _, line := range group.lines {
			all = append(all, group.sign+line)
		}
	}
	for _, finding := range p.Undeclared {
		all = append(all, "! "+finding.Text)
	}
	return all
}

func TestBuild(t *testing.T) {
	for name, test := range map[string]struct {
		edit func(head *config.Org, live *github.Live)
		want []string
	}{
		"matching": {func(_ *config.Org, _ *github.Live) {}, nil},
		"new team and grant in one plan": {func(head *config.Org, _ *github.Live) {
			head.Teams["platform"] = config.Team{Name: "Platform", Parent: "engineering", Members: []string{"ann"}, OrgRole: "all_repo_read"}
			head.Repos["app"].Teams["platform"] = "push"
		}, []string{"+ create team platform", "+ add ann to team platform", "+ give team platform the organisation role all_repo_read", "+ give team platform push on app"}},
		"invite carries teams": {func(head *config.Org, _ *github.Live) {
			head.Members["new"] = config.Member{Login: "new"}
			head.Teams["core"] = config.Team{Name: "Core", Parent: "engineering", Members: []string{"ann", "new"}}
		}, []string{"+ invite new as a member, joining core"}},
		"no seat": {func(head *config.Org, live *github.Live) {
			head.Members["new"] = config.Member{Login: "new"}
			live.FilledSeats = 10
		}, []string{"x no seat left to invite new"}},
		"leaver frees a seat": {func(head *config.Org, live *github.Live) {
			head.Members["new"] = config.Member{Login: "new"}
			delete(head.Members, "ann")
			head.Teams["core"] = config.Team{Name: "Core", Parent: "engineering"}
			live.FilledSeats = 10
		}, []string{"- remove ann from the organisation", "+ invite new as a member"}},
		"pending invitation": {func(head *config.Org, live *github.Live) {
			head.Members["new"] = config.Member{Login: "new"}
			live.Invitations = []github.Invitation{{Login: "new", Role: "direct_member", CreatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}}
		}, []string{"~ new has not accepted the invitation sent 1 Dec"}},
		"undeclared access is removed": {func(_ *config.Org, live *github.Live) {
			addUndeclared(live)
		}, []string{
			"- remove eve from the organisation", "- delete team old",
			"- take direct access to app from zed, who has admin", "- take push on side from team core", "! side: zed has admin",
		}},
		"member declared as a collaborator is converted": {func(_ *config.Org, live *github.Live) {
			live.Members["guest"] = github.Member{Login: "guest", ID: 6}
		}, []string{"- make guest an outside collaborator instead of a member"}},
		"ambiguous declared grant blocks comparison": {func(head *config.Org, live *github.Live) {
			live.Repos["app"].Direct["guest"] = github.DirectAccess{Login: "guest", Permission: "pull", Overall: true}
		}, []string{"x repository app: cannot verify direct access for guest (classic tokens require admin:org)"}},
		"ambiguous undeclared grant blocks removal": {func(head *config.Org, live *github.Live) {
			live.Repos["app"].Direct["ann"] = github.DirectAccess{Login: "ann", Permission: "admin", Overall: true}
		}, []string{"x repository app: cannot verify direct access for ann (classic tokens require admin:org)"}},
		"possible rename holds removals": {func(head *config.Org, live *github.Live) {
			head.Members["old"] = config.Member{Login: "old"}
			head.Teams["core"] = config.Team{Name: "Core", Parent: "engineering", Members: []string{"ann", "old"}}
			live.MissingUsers["old"] = true
			live.Members["renamed"] = github.Member{Login: "renamed", ID: 5}
			live.Teams["core"].Members["renamed"] = github.TeamMember{Login: "renamed"}
		}, []string{
			"x user old does not exist on GitHub, probably renamed or deleted",
			"x renamed is undeclared but may be a renamed user, so nothing is removed from them until these logins are fixed: old",
		}},
		"reused login is not invited": {func(head *config.Org, _ *github.Live) {
			head.Members["new"] = config.Member{Login: "new", ID: 44}
		}, []string{"x login new now belongs to a different account than id 44"}},
		"undeclared repository invitation is cancelled": {func(_ *config.Org, live *github.Live) {
			live.RepoInvitations["app"] = []github.RepoInvitation{{ID: 8, Login: "zed", Permission: "push"}}
		}, []string{"- cancel the invitation for zed to app"}},
		"undeclared access on an archived repository is reported": {func(_ *config.Org, live *github.Live) {
			live.Repos["app"].Archived = true
			live.Repos["app"].Direct["zed"] = github.DirectAccess{Login: "zed", Permission: "pull"}
		}, []string{"! app: zed has pull"}},
		"partial teams do not restrict authoritative repository management": {func(head *config.Org, live *github.Live) {
			head.Management.Teams = config.Partial
			live.Teams["external"] = &github.Team{Slug: "external", Repos: map[string]string{"app": "admin"}}
		}, []string{"! team external", "- take admin on app from team external"}},
		"partial repositories preserve converted access unless revoked": {func(head *config.Org, live *github.Live) {
			head.Management.Repositories = config.Partial
			live.Members["guest"] = github.Member{Login: "guest", ID: 6}
			live.Teams["core"].Members["guest"] = github.TeamMember{Login: "guest"}
			for _, name := range []string{"keep", "drop"} {
				live.Repos[name] = &github.Repo{Name: name}
				live.Teams["core"].Repos[name] = "admin"
			}
			head.Repos["keep"] = config.Repo{Name: "keep", Teams: map[string]string{"core": "admin"}}
			head.Repos["drop"] = config.Repo{
				Name: "drop", Teams: map[string]string{"core": "admin"},
				RevokedCollaborators: map[string]bool{"guest": true},
			}
			head.Repos["app"].Collaborators["guest"] = config.Collaborator{Login: "guest", Permission: "push"}
		}, []string{
			"- make guest an outside collaborator instead of a member",
			"- take direct access to drop from guest, retained from team access (admin)",
			"! keep: guest would retain admin after conversion",
		}},
		"authoritative override under global partial enforces one repo": {func(head *config.Org, live *github.Live) {
			head.Management.Teams = config.Partial
			head.Management.Repositories = config.Partial
			app := head.Repos["app"]
			app.Management = config.Authoritative
			head.Repos["app"] = app
			live.Teams["ops"] = &github.Team{Slug: "ops", Repos: map[string]string{"app": "admin", "other": "push"}}
			live.Members["guest"] = github.Member{Login: "guest", ID: 6}
			live.Teams["core"].Members["guest"] = github.TeamMember{Login: "guest"}
			live.Teams["core"].Repos["other"] = "push"
			live.Repos["other"] = &github.Repo{
				Name:   "other",
				Direct: map[string]github.DirectAccess{"zed": {Login: "zed", Permission: "pull", Overall: true}},
			}
			live.Repos["app"].Direct["ambig"] = github.DirectAccess{Login: "ambig", Permission: "pull", Overall: true}
			live.RepoInvitations["app"] = []github.RepoInvitation{{ID: 1, Login: "inv", Permission: "pull"}}
			live.RepoInvitations["other"] = []github.RepoInvitation{{ID: 2, Login: "inv", Permission: "pull"}}
		}, []string{
			"- make guest an outside collaborator instead of a member",
			"- give collaborator guest pull on app (was push)",
			"- take admin on app from team ops",
			"- cancel the invitation for inv to app",
			"x repository app: cannot verify direct access for ambig (classic tokens require admin:org)",
			"! team ops",
			"! other: team core has push",
			"! other: team ops has push",
			"! other: zed has at most pull",
			"! other: guest would retain push after conversion",
			"! other: inv is invited with pull",
		}},
		"local unmanaged and partial overrides under global authoritative": {func(head *config.Org, live *github.Live) {
			head.Repos["old-free"] = config.Repo{
				Name:          "old-free",
				Management:    config.Unmanaged,
				Teams:         map[string]string{"core": "admin"},
				Collaborators: map[string]config.Collaborator{"eve": {Login: "eve", Permission: "pull"}},
			}
			head.Repos["gradual"] = config.Repo{
				Name:                 "gradual",
				Management:           config.Partial,
				Teams:                map[string]string{"core": "push"},
				RevokedTeams:         map[string]bool{"ops": true},
				RevokedCollaborators: map[string]bool{"old": true},
			}
			head.Management.Teams = config.Partial
			live.Members["eve"] = github.Member{Login: "eve", ID: 8}
			live.Teams["ops"] = &github.Team{Slug: "ops", Repos: map[string]string{"gradual": "admin", "free": "admin"}}
			live.Teams["core"].Repos["free"] = "push"
			live.Teams["core"].Repos["gradual"] = "push"
			live.Teams["core"].Repos["omitted"] = "push"
			live.Repos["free"] = &github.Repo{
				Name:   "free",
				Direct: map[string]github.DirectAccess{"zed": {Login: "zed", Permission: "admin", Overall: true}},
			}
			live.RepoAliases["old-free"] = "free"
			live.Repos["gradual"] = &github.Repo{
				Name:   "gradual",
				Direct: map[string]github.DirectAccess{"keep": {Login: "keep", Permission: "pull", Overall: true}},
			}
			live.RepoInvitations["gradual"] = []github.RepoInvitation{
				{ID: 1, Login: "old", Permission: "pull"},
				{ID: 2, Login: "keep-inv", Permission: "pull"},
			}
			live.Repos["omitted"] = &github.Repo{Name: "omitted"}
		}, []string{
			"- remove eve from the organisation",
			"- take admin on gradual from team ops",
			"- cancel the invitation for old to gradual",
			"- take push on omitted from team core",
			"> repository old-free is now free",
			"! team ops",
			"! gradual: keep has at most pull",
			"! gradual: keep-inv is invited with pull",
		}},
		"global unmanaged repositories ignores per-repo authoritative override": {func(head *config.Org, live *github.Live) {
			head.Management.Repositories = config.Unmanaged
			app := head.Repos["app"]
			app.Management = config.Authoritative
			head.Repos["app"] = app
			live.Members["guest"] = github.Member{Login: "guest", ID: 6}
			live.Repos["app"].Direct["zed"] = github.DirectAccess{Login: "zed", Permission: "admin"}
		}, []string{"- remove guest from the organisation"}},
		"unlisted team member is removed": {func(_ *config.Org, live *github.Live) {
			live.Teams["core"].Members["boss"] = github.TeamMember{Login: "boss", Maintainer: true}
		}, []string{"- remove boss from team core"}},
		"deleted repository entry loses its team grants": {func(head *config.Org, _ *github.Live) {
			head.Repos = map[string]config.Repo{}
		}, []string{"- take push on app from team core", "! app: guest has pull"}},
		"renamed repository keeps its grants": {func(head *config.Org, live *github.Live) {
			live.Repos["app-two"] = &github.Repo{Name: "app-two", Direct: live.Repos["app"].Direct}
			delete(live.Repos, "app")
			live.Teams["core"].Repos = map[string]string{"app-two": "push"}
			live.RepoAliases["app"] = "app-two"
		}, []string{"> repository app is now app-two"}},
		"renamed user is matched by id": {func(head *config.Org, live *github.Live) {
			head.Members["ann"] = config.Member{Login: "ann", ID: 1}
			live.Members = map[string]github.Member{"ann-new": {Login: "ann-new", ID: 1}, "boss": live.Members["boss"]}
			live.Teams["core"].Members = map[string]github.TeamMember{"ann-new": {Login: "ann-new"}}
		}, []string{"> user ann is now ann-new"}},
		"inherited grant is not undeclared": {func(head *config.Org, live *github.Live) {
			head.Repos["app"] = config.Repo{Name: "app", Teams: map[string]string{"engineering": "push"}, Collaborators: head.Repos["app"].Collaborators}
			live.Teams["engineering"].Repos["app"] = "push"
		}, nil},
		"archived repository blocks changes": {func(head *config.Org, live *github.Live) {
			head.Repos["app"].Teams["core"] = "admin"
			live.Repos["app"].Archived = true
		}, []string{"x repository app is archived, so 1 access changes cannot be made"}},
		"missing repository": {func(head *config.Org, _ *github.Live) {
			head.Repos["gone"] = config.Repo{Name: "gone"}
		}, []string{"x repository gone does not exist"}},
	} {
		t.Run(name, func(t *testing.T) {
			head, live := declared(), matching()
			test.edit(head, live)
			got := lines(Build(head, live))
			slices.Sort(got)
			want := slices.Sorted(slices.Values(test.want))
			if !slices.Equal(got, want) {
				t.Errorf("got:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
			}
		})
	}
}

func TestPartialInheritedGrant(t *testing.T) {
	head, live := declared(), matching()
	head.Management.Teams, head.Management.Repositories = config.Partial, config.Partial
	head.Teams = nil
	live.Teams["engineering"].Repos["app"] = "push"
	if plan := Build(head, live); len(plan.Changes)+len(plan.Blocked) != 0 {
		t.Fatalf("preserved parent already covers core: %v", lines(plan))
	}
	app := head.Repos["app"]
	app.RevokedTeams = map[string]bool{"engineering": true}
	head.Repos["app"] = app
	plan := Build(head, live)
	if len(plan.Changes) != 2 || plan.Changes[0].Op != SetTeamRepo || plan.Changes[1].Op != RemoveTeamRepo ||
		!slices.Contains(plan.Changes[1].requires, changeKey(plan.Changes[0])) {
		t.Fatalf("parent revocation must depend on granting core access: %+v", plan.Changes)
	}

	head2, live2 := declared(), matching()
	head2.Management.Teams, head2.Management.Repositories = config.Partial, config.Partial
	head2.Teams = nil
	app2 := head2.Repos["app"]
	app2.Management = config.Authoritative
	head2.Repos["app"] = app2
	live2.Teams["engineering"].Repos["app"] = "push"
	plan2 := Build(head2, live2)
	if len(plan2.Changes) != 2 || plan2.Changes[0].Op != SetTeamRepo || plan2.Changes[1].Op != RemoveTeamRepo ||
		!slices.Contains(plan2.Changes[1].requires, changeKey(plan2.Changes[0])) {
		t.Fatalf("authoritative override must protect inherited child before removing parent: %+v", plan2.Changes)
	}

	head3, live3 := declared(), matching()
	app3 := head3.Repos["app"]
	app3.Management = config.Partial
	head3.Repos["app"] = app3
	live3.Teams["engineering"].Repos["app"] = "push"
	if plan3 := Build(head3, live3); len(plan3.Changes)+len(plan3.Blocked) != 0 {
		t.Fatalf("local partial override must preserve covering parent: %v", lines(plan3))
	}
}

func addUndeclared(live *github.Live) {
	live.Members["eve"] = github.Member{Login: "eve", ID: 9}
	live.Teams["old"] = &github.Team{Slug: "old", Repos: map[string]string{"app": "admin"}}
	live.UserRoles["zed"] = []string{"all_repo_write"}
	live.Repos["app"].Direct["zed"] = github.DirectAccess{Login: "zed", Permission: "admin"}
	live.Repos["side"] = &github.Repo{Name: "side", Direct: map[string]github.DirectAccess{"zed": {Login: "zed", Permission: "admin"}}}
	live.Teams["core"].Repos["side"] = "push"
}

func recorder(t *testing.T, calls *[]string) *github.Client {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/rate_limit" {
			io.WriteString(w, `{"resources":{"core":{"remaining":100}}}`)
			return
		}
		body, _ := io.ReadAll(r.Body)
		*calls = append(*calls, r.Method+" "+r.URL.Path+" "+string(body))
		if r.URL.Path == "/orgs/acme/teams" {
			json.NewEncoder(w).Encode(map[string]any{"id": 99, "slug": "platform"})
		}
	}))
	t.Cleanup(server.Close)
	client := github.NewClient("token", time.Minute, io.Discard)
	client.BaseURL = server.URL
	return client
}

func TestApplyOrdersAndUsesNewTeam(t *testing.T) {
	head, live := declared(), matching()
	head.Members["new"] = config.Member{Login: "new"}
	head.Teams["platform"] = config.Team{Name: "Platform", Parent: "engineering", Members: []string{"new"}}
	head.Repos["app"].Teams["platform"] = "push"
	var calls []string
	client := recorder(t, &calls)
	if err := Apply(context.Background(), client, Build(head, live), live, Limits{Changes: 10}, io.Discard); err != nil {
		t.Fatal(err)
	}
	want := []string{
		`POST /orgs/acme/teams {"name":"Platform","description":"","privacy":"closed","notification_setting":"notifications_enabled","parent_team_id":10}`,
		`POST /orgs/acme/invitations {"invitee_id":3,"role":"direct_member","team_ids":[99]}`,
		`PUT /orgs/acme/teams/platform/repos/acme/app {"permission":"push"}`,
	}
	if !slices.Equal(calls, want) {
		t.Errorf("got:\n%s", strings.Join(calls, "\n"))
	}
}

func TestApplyRefusesDependentWritesAfterFailedTeamCreation(t *testing.T) {
	cases := []struct {
		name            string
		respondCreate   func(w http.ResponseWriter)
		wantErr         string
		independentEdit func(head *config.Org)
		wantIndependent string
	}{
		{
			name:          "http error",
			respondCreate: func(w http.ResponseWriter) { w.WriteHeader(http.StatusBadGateway) },
			wantErr:       "502",
			independentEdit: func(head *config.Org) {
				core := head.Teams["core"]
				core.Members = append(core.Members, "boss")
				head.Teams["core"] = core
			},
			wantIndependent: `PUT /orgs/acme/teams/core/memberships/boss {"role":"member"}`,
		},
		{
			name: "slug mismatch",
			respondCreate: func(w http.ResponseWriter) {
				json.NewEncoder(w).Encode(map[string]any{"id": 99, "slug": "other"})
			},
			wantErr: "slug other",
			independentEdit: func(head *config.Org) {
				core := head.Teams["core"]
				core.OrgRole = "all_repo_read"
				head.Teams["core"] = core
			},
			wantIndependent: `PUT /orgs/acme/organization-roles/teams/core/7 `,
		},
		{
			name: "invalid id",
			respondCreate: func(w http.ResponseWriter) {
				json.NewEncoder(w).Encode(map[string]any{"id": 0, "slug": "platform"})
			},
			wantErr: "invalid team id 0",
			independentEdit: func(head *config.Org) {
				head.Repos["app"].Teams["core"] = "maintain"
			},
			wantIndependent: `PUT /orgs/acme/teams/core/repos/acme/app {"permission":"maintain"}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			head, live := declared(), matching()
			head.Members["new"] = config.Member{Login: "new"}
			head.Teams["platform"] = config.Team{
				Name:    "Platform",
				Parent:  "engineering",
				Depth:   1,
				Members: []string{"ann", "new"},
				OrgRole: "all_repo_read",
			}
			head.Teams["sub"] = config.Team{
				Name:   "Sub",
				Parent: "platform",
				Depth:  2,
			}
			// Reparent pre-existing team core onto the planned new team platform.
			core := head.Teams["core"]
			core.Parent = "platform"
			core.Depth = 2
			head.Teams["core"] = core
			head.Repos["app"].Teams["platform"] = "push"
			tc.independentEdit(head)

			var calls []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/rate_limit" {
					io.WriteString(w, `{"resources":{"core":{"remaining":100}}}`)
					return
				}
				body, _ := io.ReadAll(r.Body)
				calls = append(calls, r.Method+" "+r.URL.Path+" "+string(body))
				if r.Method == http.MethodPost && r.URL.Path == "/orgs/acme/teams" {
					tc.respondCreate(w)
				}
			}))
			t.Cleanup(server.Close)
			client := github.NewClient("token", time.Minute, io.Discard)
			client.BaseURL = server.URL

			err := Apply(context.Background(), client, Build(head, live), live, Limits{Changes: 20}, io.Discard)
			if err == nil {
				t.Fatal("expected apply error")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error %q missing %q", err, tc.wantErr)
			}
			// All 6 dependents (child create, core reparent, invite, member add, role add, repo grant)
			// must be refused locally without hitting GitHub.
			if got := strings.Count(err.Error(), "team platform was not created"); got != 6 {
				t.Errorf("got %d missing-team errors, want 6:\n%v", got, err)
			}

			want := []string{
				`POST /orgs/acme/teams {"name":"Platform","description":"","privacy":"closed","notification_setting":"notifications_enabled","parent_team_id":10}`,
				tc.wantIndependent,
			}
			if !slices.Equal(calls, want) {
				t.Errorf("calls =\n  %s\nwant:\n  %s", strings.Join(calls, "\n  "), strings.Join(want, "\n  "))
			}
		})
	}
}

func TestApplyRefusesTooManyRemovals(t *testing.T) {
	live := matching()
	live.Teams["core"].Members["boss"] = github.TeamMember{Login: "boss"}
	var calls []string
	client := recorder(t, &calls)
	if err := Apply(context.Background(), client, Build(declared(), live), live, Limits{Changes: 10}, io.Discard); err == nil || len(calls) > 0 {
		t.Errorf("err = %v, calls = %v", err, calls)
	}
}

func TestRenderWarnsAboutTooManyRemovals(t *testing.T) {
	live := matching()
	live.Teams["core"].Members["boss"] = github.TeamMember{Login: "boss"}
	warning := "planned removals (1) exceed --max-removals=0"
	for limit, want := range map[int]bool{0: true, 1: false} {
		var out strings.Builder
		Build(declared(), live).Render(&out, false, Limits{Changes: 10, Removals: limit})
		if got := strings.Contains(out.String(), warning); got != want {
			t.Errorf("limit %d: warning shown = %v in:\n%s", limit, got, out.String())
		}
	}
}

func TestOnlyInvitesKeepsInvitations(t *testing.T) {
	head, live := declared(), matching()
	head.Members["new"] = config.Member{Login: "new"}
	live.Teams["core"].Members["boss"] = github.TeamMember{Login: "boss"}
	full := Build(head, live)
	if len(full.Changes) < 2 {
		t.Fatalf("want an invitation and a removal, got %q", lines(full))
	}
	plan := BuildWithOptions(head, live, BuildOptions{OnlyInvites: true})
	want := []string{"+ invite new as a member"}
	if got := lines(plan); !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestTeamOnly(t *testing.T) {
	head, live := declared(), matching()
	head.Management = config.Management{Members: config.Unmanaged, Teams: config.Authoritative, Repositories: config.Unmanaged}
	head.Members = nil
	head.Repos = nil
	head.Teams["core"] = config.Team{Name: "Core", Parent: "engineering", Maintainers: []string{"ann"}}
	p := Build(head, live)
	if len(p.Changes) != 1 || p.Changes[0].Op != SetTeamMember || p.Changes[0].Permission != "maintainer" {
		t.Fatal(lines(p))
	}
	delete(live.Members, "ann")
	if p := Build(head, live); len(p.Blocked) != 1 {
		t.Fatal(lines(p))
	}
}

func TestParentCreatedFirst(t *testing.T) {
	head := &config.Org{Teams: map[string]config.Team{"z": {Name: "Z"}, "a": {Name: "A", Parent: "z", Depth: 1}}, Management: config.Management{Teams: config.Authoritative, Members: config.Unmanaged, Repositories: config.Unmanaged}}
	p := Build(head, &github.Live{})
	if len(p.Changes) != 2 || p.Changes[0].Team != "z" || p.Changes[1].Team != "a" {
		t.Fatal(lines(p))
	}
}

func TestImportRoundTrip(t *testing.T) {
	live := matching()
	live.TeamRoles["core"] = []string{"all_repo_read", "security"}
	live.UserRoles["ann"] = []string{"security"}
	live.RoleIDs["security"] = 9
	live.Teams["core"].Members["boss"] = github.TeamMember{Login: "boss", Maintainer: true}
	live.Teams["engineering"].Repos["app"] = "push"
	live.Repos["app"].Direct["ann"] = github.DirectAccess{Login: "ann", Permission: "admin"}
	live.Invitations = []github.Invitation{{Login: "future", Role: "direct_member"}}
	live.RepoInvitations["app"] = []github.RepoInvitation{{Login: "vendor", Permission: "pull"}}
	data, err := Import("acme", live)
	if err != nil {
		t.Fatal(err)
	}
	head, err := config.ParseStandalone(data)
	if err != nil {
		t.Fatal(err)
	}
	if head.Members["boss"].ID != 2 || !head.Members["boss"].Admin || head.Teams["core"].Parent != "engineering" || head.Repos["app"].Teams["core"] != "" || head.Repos["app"].Teams["engineering"] != "push" || head.Repos["app"].Collaborators["vendor"].Permission != "pull" {
		t.Fatalf("bad import: %s", data)
	}
	if p := Build(head, live); len(p.Blocked)+len(p.Changes) != 0 || len(p.Waiting) != 2 {
		t.Fatal(lines(p))
	}
	live.UserRoles = nil
	live.Teams["core"].Members["boss"] = github.TeamMember{Login: "boss"}
	live.Repos["app"].Direct["guest"] = github.DirectAccess{Login: "guest", Permission: "admin"}
	if p := Build(head, live); len(p.Changes) != 3 {
		t.Fatal(lines(p))
	}
}

func TestImportRefusesAmbiguousAccess(t *testing.T) {
	live := matching()
	live.Repos["app"].Direct["guest"] = github.DirectAccess{Login: "guest", Permission: "admin", Overall: true}
	if data, err := Import("acme", live); err == nil || len(data) > 0 {
		t.Fatal("expected import to fail without output")
	}
}

func TestTotalLimit(t *testing.T) {
	plan := &Plan{Changes: []Change{{Op: Invite}, {Op: SetMemberRole}, {Op: RemoveMember, Removal: true}}}
	if err := (Limits{Changes: 3, Removals: 1}).Check(plan); err != nil {
		t.Fatal(err)
	}
	err := Apply(context.Background(), nil, plan, nil, Limits{Changes: 2, Removals: 1}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "--max-changes=2") {
		t.Fatal(err)
	}
	head, live := declared(), matching()
	head.Members["new"] = config.Member{Login: "new"}
	live.Teams["core"].Members["boss"] = github.TeamMember{Login: "boss"}
	invitePlan := BuildWithOptions(head, live, BuildOptions{OnlyInvites: true})
	if err := (Limits{Changes: 1}).Check(invitePlan); err != nil {
		t.Fatal(err)
	}
}

func TestRepoOnlyCorrectsTeamDrift(t *testing.T) {
	head, live := declared(), matching()
	head.Management.Teams = config.Unmanaged
	head.Teams = nil
	live.Teams["extra"] = &github.Team{Slug: "extra", Repos: map[string]string{"app": "push", "other": "pull"}}
	p := Build(head, live)
	if len(p.Changes) != 1 || p.Changes[0].Op != RemoveTeamRepo || p.Changes[0].Team != "extra" {
		t.Fatal(lines(p))
	}
}

func TestRoleManagementPerEntry(t *testing.T) {
	head, live := declared(), matching()
	live.TeamRoles["core"] = []string{"security"}
	live.UserRoles["ann"] = []string{"security"}
	live.UserRoles["boss"] = []string{"security"}
	if head.ManagesRoles() || len(Build(head, live).Changes) > 0 {
		t.Fatal("omitted assignments must be preserved")
	}
	ann := head.Members["ann"]
	ann.OrgRoles = []string{}
	head.Members["ann"] = ann
	if !head.ManagesRoles() {
		t.Fatal("empty list should request role access")
	}
	p := Build(head, live)
	if len(p.Changes) != 1 || p.Changes[0].Op != RemoveUserRole || p.Changes[0].User != "ann" {
		t.Fatal(lines(p))
	}
	core := head.Teams["core"]
	core.OrgRoles = []string{}
	head.Teams["core"] = core
	if p := Build(head, live); len(p.Changes) != 2 {
		t.Fatal(lines(p))
	}
}
