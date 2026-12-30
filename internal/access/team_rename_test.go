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

func setRepoTeams(head *config.Org, repo string, teams map[string]string) {
	r := head.Repos[repo]
	r.Teams = teams
	head.Repos[repo] = r
}

func TestTeamRenamePreservesStateAndBindsReview(t *testing.T) {
	head, live := declared(), matching()
	live.TeamRoles["core"] = []string{"all_repo_read"}
	head.Teams = map[string]config.Team{
		"platform-eng": {ID: 10, Name: "Platform Eng"},
		"core-api": {
			ID:      11,
			Name:    "Core API",
			Parent:  "platform-eng",
			Depth:   1,
			Members: []string{"ann"},
			OrgRole: "all_repo_read",
		},
	}
	setRepoTeams(head, "app", map[string]string{"core-api": "push"})

	plan := Build(head, live)
	if len(plan.Blocked) != 0 {
		t.Fatalf("unexpected blockers: %v", plan.Blocked)
	}
	if len(plan.Changes) != 2 {
		t.Fatalf("expected only 2 in-place renames, got %v", lines(plan))
	}
	for _, c := range plan.Changes {
		if c.Op != UpdateTeam || c.FromTeam == "" || c.Removal {
			t.Fatalf("unexpected change: %+v", c)
		}
	}
	if plan.EffectiveAccess.Summary.Total != 0 {
		t.Fatalf("expected no effective access drift on pure rename: %+v", plan.EffectiveAccess)
	}
	if len(plan.Warnings) != 2 || !strings.Contains(plan.Warnings[0], "CODEOWNERS") || !strings.Contains(plan.Warnings[0], "@acme/core to @acme/core-api") || !strings.Contains(plan.Warnings[1], "@acme/engineering to @acme/platform-eng") {
		t.Fatalf("unexpected warnings: %v", plan.Warnings)
	}

	var rendered strings.Builder
	plan.Render(&rendered, false, Limits{Changes: 25, Removals: 10})
	if !strings.Contains(rendered.String(), "WARNING (2)") || !strings.Contains(rendered.String(), "CODEOWNERS") {
		t.Fatalf("missing CODEOWNERS warning in rendered plan:\n%s", rendered.String())
	}
	rep := BuildJSONReport(plan, JSONOptions{Limits: Limits{Changes: 25, Removals: 10}}, nil, nil)
	if len(rep.Warnings) != 2 || rep.Changes[0].FromTeam == "" {
		t.Fatalf("unexpected JSON report: %+v", rep)
	}

	reviewID := plan.ReviewID()
	plan.Changes[0].Text = "reworded"
	plan.Warnings[0] = "reworded"
	if plan.ReviewID() != reviewID {
		t.Fatal("presentation changes altered review_id")
	}

	liveRenamed := matching()
	liveRenamed.TeamRoles["old-core"] = []string{"all_repo_read"}
	liveRenamed.Teams["old-core"] = liveRenamed.Teams["core"]
	liveRenamed.Teams["old-core"].Slug = "old-core"
	delete(liveRenamed.Teams, "core")
	if Build(head, liveRenamed).ReviewID() == reviewID {
		t.Fatal("source slug change did not invalidate review_id")
	}

	liveNewID := matching()
	liveNewID.TeamRoles["core"] = []string{"all_repo_read"}
	liveNewID.Teams["core"].ID = 99
	headNewID := *head
	headNewID.Teams = map[string]config.Team{
		"platform-eng": head.Teams["platform-eng"],
		"core-api": {
			ID:      99,
			Name:    "Core API",
			Parent:  "platform-eng",
			Depth:   1,
			Members: []string{"ann"},
			OrgRole: "all_repo_read",
		},
	}
	if Build(&headNewID, liveNewID).ReviewID() == reviewID {
		t.Fatal("team id change did not invalidate review_id")
	}

	parentOnlyHead, parentOnlyLive := declared(), matching()
	parentOnlyHead.Teams = map[string]config.Team{
		"platform-eng": {ID: 10, Name: "Platform Eng"},
		"core":         {Name: "Core", Parent: "platform-eng", Depth: 1, Members: []string{"ann"}},
	}
	parentOnlyPlan := Build(parentOnlyHead, parentOnlyLive)
	if len(parentOnlyPlan.Changes) != 1 || parentOnlyPlan.Changes[0].Team != "platform-eng" || parentOnlyPlan.Changes[0].FromTeam != "engineering" {
		t.Fatalf("renaming parent should not touch unchanged child: %v", lines(parentOnlyPlan))
	}

	slugOnlyHead, slugOnlyLive := declared(), matching()
	slugOnlyHead.Teams = map[string]config.Team{
		"engineering": {Name: "Engineering"},
		"core-api":    {Name: "Core API", Parent: "engineering", Depth: 1, Members: []string{"ann"}},
	}
	setRepoTeams(slugOnlyHead, "app", map[string]string{"core-api": "push"})
	slugOnlyPlan := Build(slugOnlyHead, slugOnlyLive)
	if !slices.ContainsFunc(slugOnlyPlan.Changes, func(c Change) bool { return c.Op == CreateTeam && c.Team == "core-api" }) ||
		!slices.ContainsFunc(slugOnlyPlan.Changes, func(c Change) bool { return c.Op == DeleteTeam && c.Team == "core" }) ||
		len(slugOnlyPlan.Warnings) != 0 {
		t.Fatalf("slug-only config should keep create+delete behaviour: %v, warnings=%v", lines(slugOnlyPlan), slugOnlyPlan.Warnings)
	}
}

func TestTeamRenameBlockers(t *testing.T) {
	cases := []struct {
		name      string
		edit      func(head *config.Org, live *github.Live)
		wantBlock string
	}{
		{
			name: "missing live id",
			edit: func(head *config.Org, _ *github.Live) {
				head.Teams["ghost"] = config.Team{ID: 999, Name: "Ghost"}
			},
			wantBlock: "no live team has id 999",
		},
		{
			name: "conflicting id on same slug",
			edit: func(head *config.Org, _ *github.Live) {
				core := head.Teams["core"]
				core.ID = 999
				head.Teams["core"] = core
			},
			wantBlock: "declared id 999 does not match live team core (id 11)",
		},
		{
			name: "unverifiable zero live id",
			edit: func(head *config.Org, live *github.Live) {
				live.Teams["core"].ID = 0
				core := head.Teams["core"]
				core.ID = 11
				head.Teams["core"] = core
			},
			wantBlock: "cannot be verified against live team core without an id",
		},
		{
			name: "ambiguous live ids",
			edit: func(head *config.Org, live *github.Live) {
				live.Teams["dup"] = &github.Team{ID: 11, Slug: "dup", Name: "Dup", Closed: true, Notifications: "notifications_enabled"}
				delete(head.Teams, "core")
				head.Teams["core-api"] = config.Team{ID: 11, Name: "Core API", Parent: "engineering", Depth: 1}
				setRepoTeams(head, "app", map[string]string{"core-api": "push"})
			},
			wantBlock: "id 11 matches multiple live teams (core, dup)",
		},
		{
			name: "slug collision with existing live team",
			edit: func(head *config.Org, live *github.Live) {
				live.Teams["core-api"] = &github.Team{ID: 22, Slug: "core-api", Name: "Core API", Closed: true, Notifications: "notifications_enabled"}
				delete(head.Teams, "core")
				head.Teams["core-api"] = config.Team{ID: 11, Name: "Core API", Parent: "engineering", Depth: 1}
				setRepoTeams(head, "app", map[string]string{"core-api": "push"})
			},
			wantBlock: "cannot rename team core to core-api because live team core-api already exists (id 22)",
		},
		{
			name: "source slug also declared",
			edit: func(head *config.Org, _ *github.Live) {
				head.Teams["core-api"] = config.Team{ID: 11, Name: "Core API", Parent: "engineering", Depth: 1}
			},
			wantBlock: "cannot rename team core because core is also declared",
		},
		{
			name: "swap collision",
			edit: func(head *config.Org, _ *github.Live) {
				head.Teams = map[string]config.Team{
					"engineering": {ID: 11, Name: "Engineering"},
					"core":        {ID: 10, Name: "Core"},
				}
			},
			wantBlock: "already exists",
		},
		{
			name: "stale repo and parent reference in partial mode",
			edit: func(head *config.Org, _ *github.Live) {
				head.Management.Teams = config.Partial
				head.Teams = map[string]config.Team{
					"platform-eng": {ID: 10, Name: "Platform Eng"},
					"core":         {Name: "Core", Parent: "engineering", Depth: 1, Members: []string{"ann"}},
				}
				setRepoTeams(head, "app", map[string]string{"engineering": "read"})
			},
			wantBlock: "is being renamed to platform-eng",
		},
		{
			name: "secret renamed team with undeclared live child",
			edit: func(head *config.Org, _ *github.Live) {
				head.Management.Teams = config.Partial
				head.Teams = map[string]config.Team{
					"platform-eng": {ID: 10, Name: "Platform Eng", Privacy: "secret"},
				}
				setRepoTeams(head, "app", nil)
			},
			wantBlock: "cannot be secret while child team core has it as parent",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			head, live := declared(), matching()
			tc.edit(head, live)
			plan := Build(head, live)
			if !slices.ContainsFunc(plan.Blocked, func(s string) bool { return strings.Contains(s, tc.wantBlock) }) {
				t.Fatalf("expected blocker containing %q, got %v", tc.wantBlock, lines(plan))
			}
			for _, c := range plan.Changes {
				if c.Op == DeleteTeam {
					t.Fatalf("conflicted live team must not be deleted: %v", lines(plan))
				}
			}
		})
	}

	t.Run("only invites blocks team pending rename", func(t *testing.T) {
		head, live := declared(), matching()
		head.Members["new"] = config.Member{Login: "new"}
		delete(head.Teams, "core")
		head.Teams["core-api"] = config.Team{ID: 11, Name: "Core API", Parent: "engineering", Depth: 1, Members: []string{"ann", "new"}}
		plan := BuildWithOptions(head, live, BuildOptions{OnlyInvites: true})
		if len(plan.Blocked) != 1 || !strings.Contains(plan.Blocked[0], "is being renamed") {
			t.Fatalf("expected only-invites rename blocker, got %v", lines(plan))
		}
	})
}

func TestTeamRenameOrderingAndPreRenameWrites(t *testing.T) {
	t.Run("rename precedes dependent writes", func(t *testing.T) {
		head, live := declared(), matching()
		head.Members["new"] = config.Member{Login: "new"}
		delete(head.Teams, "core")
		head.Teams["core-api"] = config.Team{
			ID:      11,
			Name:    "Core API",
			Parent:  "engineering",
			Depth:   1,
			Members: []string{"ann", "boss", "new"},
			OrgRole: "all_repo_read",
		}
		head.Teams["sub"] = config.Team{Name: "Sub", Parent: "core-api", Depth: 2}
		setRepoTeams(head, "app", map[string]string{"core-api": "admin"})

		plan := Build(head, live)
		assertRequirementsOrdered(t, plan)
		if plan.EffectiveAccess.Summary.AdminExposures == 0 {
			t.Fatalf("expected effective access admin exposure for renamed team: %+v", plan.EffectiveAccess)
		}

		var calls []string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/rate_limit" {
				io.WriteString(w, `{"resources":{"core":{"remaining":100}}}`)
				return
			}
			body, _ := io.ReadAll(r.Body)
			calls = append(calls, r.Method+" "+r.URL.Path+" "+strings.TrimSpace(string(body)))
			switch {
			case r.Method == http.MethodPatch && r.URL.Path == "/orgs/acme/teams/core":
				json.NewEncoder(w).Encode(map[string]any{"id": 11, "slug": "core-api"})
			case r.Method == http.MethodPost && r.URL.Path == "/orgs/acme/teams":
				json.NewEncoder(w).Encode(map[string]any{"id": 99, "slug": "sub"})
			default:
				w.WriteHeader(http.StatusNoContent)
			}
		}))
		t.Cleanup(server.Close)
		client := github.NewClient("token", time.Minute, io.Discard)
		client.BaseURL = server.URL

		if err := Apply(context.Background(), client, plan, live, Limits{Changes: 20, Removals: 10}, io.Discard); err != nil {
			t.Fatal(err)
		}
		if len(calls) == 0 || !strings.HasPrefix(calls[0], "PATCH /orgs/acme/teams/core ") {
			t.Fatalf("expected rename PATCH first, got:\n%s", strings.Join(calls, "\n"))
		}
		for _, call := range calls[1:] {
			if strings.Contains(call, "/teams/core/") {
				t.Fatalf("post-rename write used stale slug: %s", call)
			}
		}
	})

	t.Run("pre-rename preservation and departure use live slug before rename", func(t *testing.T) {
		head, live := declared(), matching()
		live.Repos["secret"] = &github.Repo{Name: "secret", Direct: map[string]github.DirectAccess{}}
		live.Teams["ops"] = &github.Team{ID: 12, Slug: "ops", Name: "Ops", Closed: true, Notifications: "notifications_enabled", Repos: map[string]string{"secret": "admin"}}
		live.Teams["engineering"].Repos["app"] = "push"
		live.Teams["core"].Members["boss"] = github.TeamMember{Login: "boss"}

		delete(head.Teams, "core")
		head.Teams["ops"] = config.Team{Name: "Ops"}
		head.Teams["core-api"] = config.Team{
			ID:      11,
			Name:    "Core API",
			Parent:  "ops",
			Depth:   1,
			Members: []string{"boss"},
		}
		setRepoTeams(head, "app", map[string]string{"engineering": "push", "core-api": "push"})
		head.Repos["secret"] = config.Repo{Name: "secret", Teams: map[string]string{"ops": "admin"}}

		plan := Build(head, live)
		assertRequirementsOrdered(t, plan)

		var calls []string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/rate_limit" {
				io.WriteString(w, `{"resources":{"core":{"remaining":100}}}`)
				return
			}
			calls = append(calls, r.Method+" "+r.URL.Path)
			if r.Method == http.MethodPatch && r.URL.Path == "/orgs/acme/teams/core" {
				json.NewEncoder(w).Encode(map[string]any{"id": 11, "slug": "core-api"})
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		t.Cleanup(server.Close)
		client := github.NewClient("token", time.Minute, io.Discard)
		client.BaseURL = server.URL

		if err := Apply(context.Background(), client, plan, live, Limits{Changes: 20, Removals: 10}, io.Discard); err != nil {
			t.Fatal(err)
		}
		patchIdx := slices.Index(calls, "PATCH /orgs/acme/teams/core")
		preserveIdx := slices.Index(calls, "PUT /orgs/acme/teams/core/repos/acme/app")
		departIdx := slices.Index(calls, "DELETE /orgs/acme/teams/core/memberships/ann")
		if patchIdx < 0 || preserveIdx < 0 || departIdx < 0 || preserveIdx > patchIdx || departIdx > patchIdx {
			t.Fatalf("expected preserve and departure on live slug before rename PATCH, got: %v", calls)
		}
	})

	t.Run("owner promotion precedes departure pulled by child create and rename", func(t *testing.T) {
		head, live := declared(), matching()
		live.Teams["core"].Parent = ""
		live.Teams["core"].Members["boss"] = github.TeamMember{Login: "boss"}
		head.Members["ann"] = config.Member{Login: "ann", Admin: true}
		delete(head.Members, "boss")
		delete(head.Teams, "core")
		head.Teams["platform"] = config.Team{
			ID:      11,
			Name:    "Platform",
			Parent:  "engineering",
			Depth:   1,
			Members: []string{"ann"},
		}
		head.Teams["child"] = config.Team{Name: "Child", Parent: "platform", Depth: 2}
		head.Teams["leaf"] = config.Team{Name: "Leaf", Parent: "child", Depth: 3, Members: []string{"ann"}}
		setRepoTeams(head, "app", map[string]string{"platform": "push", "leaf": "pull"})

		plan := Build(head, live)
		if len(plan.Blocked) != 0 {
			t.Fatalf("unexpected blockers: %v", plan.Blocked)
		}
		assertRequirementsOrdered(t, plan)
		if err := checkOwnerSafety(plan, live); err != nil {
			t.Fatalf("checkOwnerSafety failed: %v (order: %v)", err, lines(plan))
		}
		wantOps := []Op{SetMemberRole, RemoveMember, UpdateTeam, CreateTeam, CreateTeam, SetTeamMember, SetTeamRepo}
		var gotOps []Op
		for _, c := range plan.Changes {
			gotOps = append(gotOps, c.Op)
		}
		if !slices.Equal(gotOps, wantOps) || plan.Changes[3].Team != "child" || plan.Changes[4].Team != "leaf" {
			t.Fatalf("ops = %v (%v), want %v (child before leaf)", gotOps, lines(plan), wantOps)
		}

		var calls []string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/rate_limit" {
				io.WriteString(w, `{"resources":{"core":{"remaining":100}}}`)
				return
			}
			calls = append(calls, r.Method+" "+r.URL.Path)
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

		err := Apply(context.Background(), client, plan, live, Limits{Changes: 10, Removals: 10}, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "would leave no active organisation owner") {
			t.Fatalf("expected runtime owner protection refusal, got: %v", err)
		}
		wantCalls := []string{"PUT /orgs/acme/memberships/ann"}
		if !slices.Equal(calls, wantCalls) {
			t.Fatalf("calls = %v, want only %v", calls, wantCalls)
		}
	})
}

func TestTeamRenameFailureRefusesDependents(t *testing.T) {
	cases := []struct {
		name    string
		respond func(w http.ResponseWriter)
		wantErr string
	}{
		{
			name:    "http error",
			respond: func(w http.ResponseWriter) { w.WriteHeader(http.StatusUnprocessableEntity) },
			wantErr: "422",
		},
		{
			name: "slug mismatch",
			respond: func(w http.ResponseWriter) {
				json.NewEncoder(w).Encode(map[string]any{"id": 11, "slug": "core-api-1"})
			},
			wantErr: `slug "core-api-1"`,
		},
		{
			name: "id mismatch",
			respond: func(w http.ResponseWriter) {
				json.NewEncoder(w).Encode(map[string]any{"id": 99, "slug": "core-api"})
			},
			wantErr: "team id 99",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			head, live := declared(), matching()
			head.Members["new"] = config.Member{Login: "new"}
			eng := head.Teams["engineering"]
			eng.Description = "Updated"
			head.Teams["engineering"] = eng
			delete(head.Teams, "core")
			head.Teams["core-api"] = config.Team{
				ID:      11,
				Name:    "Core API",
				Parent:  "engineering",
				Depth:   1,
				Members: []string{"ann", "boss", "new"},
				OrgRole: "all_repo_read",
			}
			head.Teams["sub"] = config.Team{Name: "Sub", Parent: "core-api", Depth: 2}
			setRepoTeams(head, "app", map[string]string{"core-api": "admin"})

			plan := Build(head, live)
			var calls []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/rate_limit" {
					io.WriteString(w, `{"resources":{"core":{"remaining":100}}}`)
					return
				}
				calls = append(calls, r.Method+" "+r.URL.Path)
				if r.Method == http.MethodPatch && r.URL.Path == "/orgs/acme/teams/core" {
					tc.respond(w)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			t.Cleanup(server.Close)
			client := github.NewClient("token", time.Minute, io.Discard)
			client.BaseURL = server.URL

			report, err := ApplyWithReport(context.Background(), client, plan, live, Limits{Changes: 20, Removals: 10})
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
			wantCalls := []string{
				"PATCH /orgs/acme/teams/core",
				"PATCH /orgs/acme/teams/engineering",
			}
			slices.Sort(calls)
			if !slices.Equal(calls, wantCalls) {
				t.Fatalf("calls = %v, want only rename attempt and independent update %v", calls, wantCalls)
			}
			if report.Applied != 1 || report.Failed != 1 || report.Skipped != 5 {
				t.Fatalf("unexpected apply report: %+v", report)
			}
		})
	}
}

func TestComparePlansTeamRenamesWarningsAndIdentity(t *testing.T) {
	live := matching()
	live.Teams["legacy"] = &github.Team{ID: 12, Slug: "legacy", Name: "Legacy", Closed: true, Notifications: "notifications_enabled", Repos: map[string]string{}}

	baseCfg := declared()
	baseCfg.Teams["engineering"] = config.Team{ID: 10, Name: "Engineering"}
	baseCfg.Teams["core"] = config.Team{ID: 11, Name: "Core", Parent: "engineering", Depth: 1, Description: "Base desc", Members: []string{"ann", "boss"}}
	baseCfg.Teams["legacy-renamed"] = config.Team{ID: 12, Name: "Legacy Renamed"}

	headCfg := declared()
	headCfg.Teams = map[string]config.Team{
		"platform-eng": {ID: 10, Name: "Platform Eng"},
		"core-api":     {ID: 11, Name: "Core API", Parent: "platform-eng", Depth: 1, Description: "Head desc", Members: []string{"ann", "boss"}},
		"legacy":       {ID: 12, Name: "Legacy"},
	}
	setRepoTeams(headCfg, "app", map[string]string{"core-api": "push"})

	basePlan := Build(baseCfg, live)
	headPlan := Build(headCfg, live)
	comp := ComparePlans("base.yaml", basePlan, headPlan)

	if comp.Summary.Introduced != 1 || comp.Summary.Changed != 2 || comp.Summary.Cancelled != 1 || comp.Summary.PreExisting != 0 {
		t.Fatalf("unexpected summary: %+v (intro=%v changed=%+v cancel=%v)", comp.Summary, comp.Introduced, comp.Changed, comp.Cancelled)
	}
	if comp.Introduced[0].Op != UpdateTeam || comp.Introduced[0].FromTeam != "engineering" || comp.Introduced[0].Team != "platform-eng" {
		t.Fatalf("unexpected introduced rename: %+v", comp.Introduced)
	}
	if comp.Cancelled[0].Op != UpdateTeam || comp.Cancelled[0].FromTeam != "legacy" || comp.Cancelled[0].Team != "legacy-renamed" {
		t.Fatalf("unexpected cancelled rename: %+v", comp.Cancelled)
	}
	foundRenameChange, foundMemberChange := false, false
	for _, ch := range comp.Changed {
		if ch.Before.Op == UpdateTeam && ch.After.Op == UpdateTeam && ch.Before.Team == "core" && ch.After.FromTeam == "core" && ch.After.Team == "core-api" {
			foundRenameChange = slices.Contains(ch.Details, "slug core -> core-api")
		}
		if ch.Before.Op == SetTeamMember && ch.After.Op == SetTeamMember && ch.Before.Team == "core" && ch.After.Team == "core-api" {
			foundMemberChange = true
		}
	}
	if !foundRenameChange || !foundMemberChange {
		t.Fatalf("expected core update and member add matched by live team identity, got %+v", comp.Changed)
	}
	if len(comp.Warnings.Introduced) != 2 || len(comp.Warnings.PreExisting) != 0 || len(comp.Warnings.Resolved) != 1 {
		t.Fatalf("unexpected warning comparison: %+v", comp.Warnings)
	}

	var out strings.Builder
	RenderComparisonWithOptions(&out, comp, RenderOptions{Limits: Limits{Changes: 25, Removals: 10}})
	text := out.String()
	for _, want := range []string{
		"rename team core to core-api",
		"replaces base plan: update team core: description",
		"replaces base plan: add boss to team core",
		"WARNING (PROPOSED CONFIG) (2)",
		"WARNINGS CLEARED FROM BASE PLAN (1)",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("comparison text missing %q:\n%s", want, text)
		}
	}

	rep := BuildJSONReport(headPlan, JSONOptions{Limits: Limits{Changes: 25, Removals: 10}, Comparison: comp}, nil, nil)
	bc := rep.BaseComparison
	if bc == nil || bc.Warnings == nil || len(bc.Warnings.Introduced) != 2 || len(bc.Warnings.Resolved) != 1 {
		t.Fatalf("unexpected JSON base_comparison warnings: %+v", bc)
	}
	if bc.Introduced[0].FromTeam != "engineering" || bc.Cancelled[0].FromTeam != "legacy" {
		t.Fatalf("missing from_team in JSON base_comparison: intro=%+v cancel=%+v", bc.Introduced, bc.Cancelled)
	}
}
