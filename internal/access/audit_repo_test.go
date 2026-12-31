package access

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jcradock/hayward/internal/config"
	"github.com/jcradock/hayward/internal/github"
)

func TestAuditRepoAccessSourcesAndConsistency(t *testing.T) {
	head := &config.Org{
		Name:       "acme",
		Management: config.Management{Members: config.Authoritative, Teams: config.Authoritative, Repositories: config.Authoritative},
		Members: map[string]config.Member{
			"alice": {Login: "alice", ID: 1, Admin: true},
			"bob":   {Login: "bob", ID: 2},
			"carol": {Login: "carol", ID: 3},
			"dave":  {Login: "dave", ID: 4},
			"erin":  {Login: "erin", ID: 5},
			"frank": {Login: "frank", ID: 6},
			"grace": {Login: "grace", ID: 7},
		},
		Teams: map[string]config.Team{
			"billing": {Name: "Billing", Members: []string{"carol"}},
		},
		Repos: map[string]config.Repo{
			"payments": {Name: "payments", Teams: map[string]string{"billing": "push"}},
		},
	}

	live := &github.Live{
		DefaultRepoPermission: "pull",
		Members: map[string]github.Member{
			"alice": {Login: "alice", ID: 1, Admin: true},
			"bob":   {Login: "bob", ID: 2},
			"carol": {Login: "carol", ID: 3},
			"dave":  {Login: "dave", ID: 4},
			"erin":  {Login: "erin", ID: 5},
			"frank": {Login: "frank", ID: 6},
			"grace": {Login: "grace", ID: 7},
		},
		Teams: map[string]*github.Team{
			"billing": {
				ID: 10, Slug: "billing", Name: "Billing", Closed: true, Notifications: "notifications_enabled",
				Members: map[string]github.TeamMember{"carol": {Login: "carol"}},
				Repos:   map[string]string{"payments": "push", "other": "admin"},
			},
			"billing-sub": {
				ID: 11, Slug: "billing-sub", Name: "Billing Sub", Parent: "billing", Closed: true, Notifications: "notifications_enabled",
				Members: map[string]github.TeamMember{"dave": {Login: "dave"}},
				Repos:   map[string]string{"payments": "push"},
			},
			"billing-leaf": {
				ID: 12, Slug: "billing-leaf", Name: "Billing Leaf", Parent: "billing-sub", Closed: true, Notifications: "notifications_enabled",
				Members: map[string]github.TeamMember{"erin": {Login: "erin"}},
				Repos:   map[string]string{"payments": "push"},
			},
			"dormant": {
				ID: 13, Slug: "dormant", Name: "Dormant", Closed: true, Notifications: "notifications_enabled",
				Members: map[string]github.TeamMember{},
				Repos:   map[string]string{"payments": "maintain"},
			},
			"unrelated": {
				ID: 14, Slug: "unrelated", Name: "Unrelated", Closed: true, Notifications: "notifications_enabled",
				Members: map[string]github.TeamMember{"frank": {Login: "frank"}},
				Repos:   map[string]string{"other": "admin"},
			},
		},
		Repos: map[string]*github.Repo{
			"payments": {
				ID:   100,
				Name: "payments",
				Direct: map[string]github.DirectAccess{
					"bob":   {Login: "bob", ID: 2, Permission: "maintain", Overall: true},
					"guest": {Login: "guest", ID: 99, Permission: "pull"},
				},
			},
			"other": {
				ID:   101,
				Name: "other",
				Direct: map[string]github.DirectAccess{
					"grace": {Login: "grace", ID: 7, Permission: "admin"},
				},
			},
		},
		Invitations: []github.Invitation{
			{ID: 201, Login: "ivan", Role: "admin", CreatedAt: time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)},
			{ID: 202, Login: "judy", Role: "direct_member", CreatedAt: time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC)},
			{ID: 203, Login: "billing-bot", Role: "billing_manager", CreatedAt: time.Date(2026, 1, 4, 0, 0, 0, 0, time.UTC)},
			{ID: 204, Role: "direct_member", CreatedAt: time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC)},
		},
		RepoInvitations: map[string][]github.RepoInvitation{
			"payments": {
				{ID: 301, Login: "heidi", Permission: "push", CreatedAt: time.Date(2026, 1, 6, 0, 0, 0, 0, time.UTC)},
				{ID: 302, Permission: "pull", CreatedAt: time.Date(2026, 1, 7, 0, 0, 0, 0, time.UTC)},
			},
			"other": {
				{ID: 303, Login: "someone", Permission: "admin"},
			},
		},
		TeamRoles: map[string][]string{},
		UserRoles: map[string][]string{},
	}

	report, err := AuditRepo(head, live, "payments")
	if err != nil {
		t.Fatalf("AuditRepo failed: %v", err)
	}
	if report.SchemaVersion != JSONSchemaVersion || report.Mode != "audit" || !report.OK ||
		report.Organization != "acme" || report.DefaultRepoPermission != "pull" ||
		report.Repo != "payments" || !report.Declared || report.Archived || !report.InvitationsChecked {
		t.Fatalf("unexpected report header: %+v", report)
	}

	if report.BaseAccess == nil || report.BaseAccess.Permission != "pull" ||
		report.BaseAccess.ActiveMembers != 7 || report.BaseAccess.AdditionalMembers != 2 {
		t.Fatalf("unexpected base access: %+v", report.BaseAccess)
	}

	gotTeamSlugs := make([]string, len(report.Teams))
	for i, team := range report.Teams {
		gotTeamSlugs[i] = team.Slug
	}
	if want := []string{"dormant", "billing", "billing-leaf", "billing-sub"}; !slices.Equal(gotTeamSlugs, want) {
		t.Fatalf("teams = %v, want %v", gotTeamSlugs, want)
	}
	if report.Teams[0].MemberCount != 0 || report.Teams[0].Permission != "maintain" {
		t.Fatalf("unexpected dormant team: %+v", report.Teams[0])
	}
	if !slices.Contains(report.Teams[2].Uncertainties, "masked_team_grant") ||
		len(report.Teams[2].Sources) != 1 || report.Teams[2].Sources[0].Kind != "inherited_team" ||
		!slices.Equal(report.Teams[2].Sources[0].Path, []string{"billing-leaf", "billing-sub", "billing"}) {
		t.Fatalf("unexpected multi-level inherited team: %+v", report.Teams[2])
	}

	gotUsers := make([]string, len(report.Users))
	for i, u := range report.Users {
		gotUsers[i] = u.User
	}
	if want := []string{"alice", "bob", "carol", "dave", "erin", "guest"}; !slices.Equal(gotUsers, want) {
		t.Fatalf("users = %v, want %v", gotUsers, want)
	}

	for _, u := range report.Users {
		userReport := AuditUser(head, live, u.User)
		idx := slices.IndexFunc(userReport.Repositories, func(r AuditRepoAccess) bool { return r.Repo == "payments" })
		if idx < 0 {
			t.Fatalf("AuditUser(%s) missing payments", u.User)
		}
		repoEntry := userReport.Repositories[idx]
		if u.Permission != repoEntry.Permission ||
			!slices.EqualFunc(u.Sources, repoEntry.Sources, func(a, b AccessSource) bool {
				return a.Kind == b.Kind && a.Team == b.Team && a.GrantTeam == b.GrantTeam && a.Label == b.Label && slices.Equal(a.Path, b.Path)
			}) ||
			!slices.Equal(u.Uncertainties, repoEntry.Uncertainties) ||
			u.ActiveMember != userReport.ActiveMember ||
			u.OrgRole != userReport.OrgRole ||
			u.DeclaredInConfig != userReport.DeclaredInConfig {
			t.Fatalf("AuditRepo user %s diverged from AuditUser:\nrepo=%+v\nuser=%+v", u.User, u, repoEntry)
		}
	}
	if guest := report.Users[5]; !guest.OutsideCollaborator || guest.ActiveMember || guest.OrgRole != "none" || guest.DeclaredInConfig {
		t.Fatalf("unexpected outside collaborator entry: %+v", guest)
	}

	if len(report.PendingRepoInvitations) != 2 || report.PendingRepoInvitations[0].User != "heidi" || !report.PendingRepoInvitations[1].EmailOnly {
		t.Fatalf("unexpected pending repo invitations: %+v", report.PendingRepoInvitations)
	}
	if len(report.PendingOrgInvitations) != 3 || report.PendingOrgInvitations[0].User != "ivan" || report.PendingOrgInvitations[0].Permission != "admin" ||
		report.PendingOrgInvitations[1].User != "judy" || report.PendingOrgInvitations[1].Permission != "pull" ||
		!report.PendingOrgInvitations[2].EmailOnly {
		t.Fatalf("unexpected pending org invitations: %+v", report.PendingOrgInvitations)
	}
	if report.EmailOnlyInvitations != 2 {
		t.Fatalf("email_only_invitations = %d, want 2", report.EmailOnlyInvitations)
	}
	for _, want := range []string{"ambiguous_direct_access", "email_only_invitations", "masked_team_grant", "org_roles_not_read", "pending_org_invitation_teams", "repo_visibility"} {
		if !slices.Contains(report.Unknowns, want) {
			t.Errorf("unknowns %v missing %q", report.Unknowns, want)
		}
	}

	var jsonBuf strings.Builder
	if err := WriteRepoAuditJSON(&jsonBuf, report); err != nil {
		t.Fatalf("WriteRepoAuditJSON failed: %v", err)
	}
	if strings.Contains(jsonBuf.String(), ": null") {
		t.Fatalf("JSON output contains null field:\n%s", jsonBuf.String())
	}
	var decoded JSONRepoAuditReport
	if err := json.Unmarshal([]byte(jsonBuf.String()), &decoded); err != nil || decoded.Repo != "payments" || len(decoded.Users) != 6 {
		t.Fatalf("JSON round-trip failed: err=%v decoded=%+v", err, decoded)
	}

	var textBuf strings.Builder
	RenderRepoAudit(&textBuf, report, RenderOptions{})
	text := textBuf.String()
	for _, want := range []string{
		"acme: audit payments",
		"Repository: payments (declared)",
		"Organisation base permission: pull (7 active members; 2 additional beyond listed users)",
		"TEAMS (4)",
		"dormant (undeclared, 0 members): maintain via team:dormant",
		"billing-leaf (parent: billing-sub, undeclared, 1 member): push via team:billing-leaf (inherited from billing via billing-sub) [masked_team_grant]",
		"USERS (6; +2 via org base permission)",
		"alice (org owner, declared): admin via org owner, org base permission",
		"bob (member, declared): maintain via org base permission, direct (at most maintain) [ambiguous_direct_access]",
		"guest (outside collaborator, undeclared): pull via direct",
		"+ 2 other active organisation members: pull via org base permission",
		"PENDING INVITATIONS (5)",
		"~ repository: heidi: push (sent 6 Jan)",
		"~ repository: email-only invitation: pull (sent 7 Jan)",
		"~ organisation: ivan (admin): admin (sent 2 Jan)",
		"~ organisation: judy (member): pull (sent 3 Jan)",
		"secret teams invisible to this token",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("text output missing %q:\n%s", want, text)
		}
	}
}

func TestAuditRepoEdgeCases(t *testing.T) {
	t.Run("missing repo returns error", func(t *testing.T) {
		head := &config.Org{Name: "acme"}
		live := &github.Live{Repos: map[string]*github.Repo{}}
		if _, err := AuditRepo(head, live, "missing"); err == nil || !strings.Contains(err.Error(), `repository "missing" was not found in acme`) {
			t.Fatalf("expected missing repo error, got %v", err)
		}
	})

	t.Run("renamed repo, custom role, org roles, unknown base, unchecked invitations", func(t *testing.T) {
		head := &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Authoritative, Repositories: config.Authoritative},
			Members:    map[string]config.Member{"alice": {Login: "alice", Admin: true, OrgRoles: []string{}}},
			Repos:      map[string]config.Repo{"old-payments": {Name: "old-payments"}},
		}
		live := &github.Live{
			Members: map[string]github.Member{
				"alice": {Login: "alice", ID: 1, Admin: true},
				"bob":   {Login: "bob", ID: 2},
			},
			Teams: map[string]*github.Team{
				"sec": {
					ID: 10, Slug: "sec", Name: "Sec",
					Members: map[string]github.TeamMember{"bob": {Login: "bob"}},
					Repos:   map[string]string{"payments": "security-reviewer"},
				},
			},
			Repos: map[string]*github.Repo{
				"payments": {ID: 100, Name: "payments", Direct: map[string]github.DirectAccess{}},
			},
			RepoAliases: map[string]string{"old-payments": "payments"},
			Invitations: []github.Invitation{
				{ID: 1, Login: "newmember", Role: "direct_member"},
			},
			TeamRoles: map[string][]string{"sec": {"all_repo_read"}},
			UserRoles: map[string][]string{},
		}

		rep, err := AuditRepo(head, live, "old-payments")
		if err != nil {
			t.Fatalf("AuditRepo failed: %v", err)
		}
		if rep.Repo != "payments" || !rep.Declared || rep.InvitationsChecked || rep.BaseAccess != nil {
			t.Fatalf("unexpected report: %+v", rep)
		}
		if !slices.Equal(rep.OrgRoles, []string{"all_repo_read"}) {
			t.Fatalf("org_roles = %v, want [all_repo_read]", rep.OrgRoles)
		}
		if len(rep.PendingOrgInvitations) != 1 || rep.PendingOrgInvitations[0].User != "newmember" || rep.PendingOrgInvitations[0].Permission != "" {
			t.Fatalf("unexpected pending org invitations for unknown base: %+v", rep.PendingOrgInvitations)
		}
		for _, want := range []string{"custom_role", "org_base_permission", "org_role_definitions", "pending_org_invitation_teams", "repo_visibility", "unchecked_repo_invitations"} {
			if !slices.Contains(rep.Unknowns, want) {
				t.Errorf("unknowns %v missing %q", rep.Unknowns, want)
			}
		}
		if slices.Contains(rep.Unknowns, "org_roles_not_read") {
			t.Errorf("org_roles_not_read should not be present when roles were checked: %v", rep.Unknowns)
		}
	})

	t.Run("archived repo skips invitation check warning and none base omits non-admin org invite rows", func(t *testing.T) {
		head := &config.Org{Name: "acme"}
		live := &github.Live{
			DefaultRepoPermission: "none",
			Members:               map[string]github.Member{"alice": {Login: "alice", ID: 1, Admin: true}},
			Repos:                 map[string]*github.Repo{"legacy": {ID: 1, Name: "legacy", Archived: true}},
			Invitations:           []github.Invitation{{ID: 1, Login: "pending", Role: "direct_member"}},
		}
		rep, err := AuditRepo(head, live, "legacy")
		if err != nil {
			t.Fatalf("AuditRepo failed: %v", err)
		}
		if !rep.Archived || !rep.InvitationsChecked || len(rep.PendingOrgInvitations) != 0 ||
			slices.Contains(rep.Unknowns, "unchecked_repo_invitations") ||
			slices.Contains(rep.Unknowns, "org_base_permission") ||
			!slices.Contains(rep.Unknowns, "pending_org_invitation_teams") {
			t.Fatalf("unexpected archived/none report: %+v", rep)
		}
	})

	t.Run("compact output truncates long team and user lists unless --all is set", func(t *testing.T) {
		head := &config.Org{Name: "acme"}
		live := &github.Live{
			DefaultRepoPermission: "none",
			Members:               map[string]github.Member{"owner": {Login: "owner", ID: 1, Admin: true}},
			Teams:                 map[string]*github.Team{},
			Repos:                 map[string]*github.Repo{"payments": {ID: 1, Name: "payments", Direct: map[string]github.DirectAccess{}}},
			RepoInvitations:       map[string][]github.RepoInvitation{"payments": nil},
		}
		for i := range 12 {
			slug := "team-" + string(rune('a'+i))
			login := "user-" + string(rune('a'+i))
			live.Members[login] = github.Member{Login: login, ID: int64(i + 2)}
			live.Teams[slug] = &github.Team{
				ID: int64(10 + i), Slug: slug, Name: slug,
				Members: map[string]github.TeamMember{login: {Login: login}},
				Repos:   map[string]string{"payments": "pull"},
			}
		}
		rep, err := AuditRepo(head, live, "payments")
		if err != nil {
			t.Fatalf("AuditRepo failed: %v", err)
		}
		var compact, full strings.Builder
		RenderRepoAudit(&compact, rep, RenderOptions{All: false})
		RenderRepoAudit(&full, rep, RenderOptions{All: true})
		if !strings.Contains(compact.String(), "... 2 more teams omitted.") || !strings.Contains(compact.String(), "... 3 more users omitted.") {
			t.Fatalf("expected truncation in compact output:\n%s", compact.String())
		}
		if strings.Contains(full.String(), "omitted") || !strings.Contains(full.String(), "user-l") {
			t.Fatalf("expected full listing with --all:\n%s", full.String())
		}
	})
}
