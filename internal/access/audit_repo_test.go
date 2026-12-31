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

func TestAuditRepoAccessAndParity(t *testing.T) {
	head := &config.Org{
		Name:       "acme",
		Management: config.Management{Members: config.Authoritative, Teams: config.Authoritative, Repositories: config.Authoritative},
		Members:    map[string]config.Member{},
		Teams:      map[string]config.Team{"billing": {Name: "Billing", Members: []string{"carol"}}},
		Repos:      map[string]config.Repo{"payments": {Name: "payments", Teams: map[string]string{"billing": "push"}}},
	}
	live := &github.Live{
		DefaultRepoPermission: "pull",
		Members:               map[string]github.Member{},
		Teams: map[string]*github.Team{
			"billing":      {ID: 10, Slug: "billing", Members: map[string]github.TeamMember{"carol": {Login: "carol"}}, Repos: map[string]string{"payments": "push", "other": "admin"}},
			"billing-sub":  {ID: 11, Slug: "billing-sub", Parent: "billing", Members: map[string]github.TeamMember{"dave": {Login: "dave"}}, Repos: map[string]string{"payments": "push"}},
			"billing-leaf": {ID: 12, Slug: "billing-leaf", Parent: "billing-sub", Members: map[string]github.TeamMember{"erin": {Login: "erin"}}, Repos: map[string]string{"payments": "push"}},
			"dormant":      {ID: 13, Slug: "dormant", Repos: map[string]string{"payments": "maintain"}},
			"unrelated":    {ID: 14, Slug: "unrelated", Members: map[string]github.TeamMember{"frank": {Login: "frank"}}, Repos: map[string]string{"other": "admin"}},
		},
		Repos: map[string]*github.Repo{
			"payments": {ID: 100, Name: "payments", Direct: map[string]github.DirectAccess{
				"bob":   {Login: "bob", ID: 2, Permission: "maintain", Overall: true},
				"guest": {Login: "guest", ID: 99, Permission: "pull"},
			}},
			"other": {ID: 101, Name: "other", Direct: map[string]github.DirectAccess{"grace": {Login: "grace", ID: 7, Permission: "admin"}}},
		},
		Invitations: []github.Invitation{
			{ID: 201, Login: "ivan", Role: "admin", CreatedAt: time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)},
			{ID: 202, Login: "judy", Role: "direct_member"},
			{ID: 203, Login: "billing-bot", Role: "billing_manager"},
			{ID: 204, Role: "direct_member"},
		},
		RepoInvitations: map[string][]github.RepoInvitation{
			"payments": {{ID: 301, Login: "heidi", Permission: "push"}, {ID: 302, Permission: "pull"}},
			"other":    {{ID: 303, Login: "someone", Permission: "admin"}},
		},
	}
	for i, login := range []string{"alice", "bob", "carol", "dave", "erin", "frank", "grace"} {
		head.Members[login] = config.Member{Login: login, ID: int64(i + 1), Admin: i == 0}
		live.Members[login] = github.Member{Login: login, ID: int64(i + 1), Admin: i == 0}
	}

	report, err := AuditRepo(head, live, "payments")
	if err != nil {
		t.Fatalf("AuditRepo: %v", err)
	}
	if !report.OK || report.Repo != "payments" || !report.Declared || !report.InvitationsChecked || report.EmailOnlyInvitations != 2 ||
		report.BaseAccess == nil || report.BaseAccess.ActiveMembers != 7 || report.BaseAccess.AdditionalMembers != 2 ||
		!slices.Equal(report.BaseAccess.AdditionalLogins, []string{"frank", "grace"}) {
		t.Fatalf("unexpected report: %+v", report)
	}
	gotTeams := make([]string, len(report.Teams))
	for i, team := range report.Teams {
		gotTeams[i] = team.Slug
	}
	if !slices.Equal(gotTeams, []string{"dormant", "billing", "billing-leaf", "billing-sub"}) ||
		!slices.Equal(report.Teams[2].Sources[0].Path, []string{"billing-leaf", "billing-sub", "billing"}) {
		t.Fatalf("unexpected teams: %+v", report.Teams)
	}
	gotUsers := make([]string, len(report.Users))
	for i, u := range report.Users {
		gotUsers[i] = u.User
		ur := AuditUser(head, live, u.User)
		idx := slices.IndexFunc(ur.Repositories, func(r AuditRepoAccess) bool { return r.Repo == "payments" })
		if idx < 0 {
			t.Fatalf("AuditUser(%s) missing payments", u.User)
		}
		re := ur.Repositories[idx]
		if u.Permission != re.Permission || !slices.Equal(u.Uncertainties, re.Uncertainties) ||
			u.ActiveMember != ur.ActiveMember || u.OrgRole != ur.OrgRole || u.DeclaredInConfig != ur.DeclaredInConfig ||
			!slices.EqualFunc(u.Sources, re.Sources, func(a, b AccessSource) bool {
				return a.Kind == b.Kind && a.Team == b.Team && a.GrantTeam == b.GrantTeam && a.Label == b.Label && slices.Equal(a.Path, b.Path)
			}) {
			t.Fatalf("parity mismatch for %s:\nrepo=%+v\nuser=%+v", u.User, u, re)
		}
	}
	if !slices.Equal(gotUsers, []string{"alice", "bob", "carol", "dave", "erin", "guest"}) || !report.Users[5].OutsideCollaborator ||
		len(report.PendingRepoInvitations) != 2 || !report.PendingRepoInvitations[1].EmailOnly ||
		len(report.PendingOrgInvitations) != 3 || report.PendingOrgInvitations[0].Permission != "admin" || !report.PendingOrgInvitations[2].EmailOnly {
		t.Fatalf("unexpected users/invitations: %+v %+v %+v", gotUsers, report.PendingRepoInvitations, report.PendingOrgInvitations)
	}
	for _, want := range []string{"ambiguous_direct_access", "email_only_invitations", "masked_team_grant", "org_roles_not_read", "pending_org_invitation_teams", "repo_visibility"} {
		if !slices.Contains(report.Unknowns, want) {
			t.Errorf("unknowns %v missing %q", report.Unknowns, want)
		}
	}

	var jsonBuf strings.Builder
	if err := WriteRepoAuditJSON(&jsonBuf, report); err != nil || strings.Contains(jsonBuf.String(), ": null") {
		t.Fatalf("WriteRepoAuditJSON err=%v:\n%s", err, jsonBuf.String())
	}
	var decoded JSONRepoAuditReport
	if err := json.Unmarshal([]byte(jsonBuf.String()), &decoded); err != nil || !slices.Equal(decoded.BaseAccess.AdditionalLogins, []string{"frank", "grace"}) {
		t.Fatalf("JSON decode err=%v base=%+v", err, decoded.BaseAccess)
	}

	compact, err := AuditRepoWithOptions(head, live, "payments", AuditRepoOptions{CompactBaseMembers: true})
	if err != nil || compact.BaseAccess.AdditionalLogins != nil {
		t.Fatalf("compact mode should omit additional logins: err=%v base=%+v", err, compact.BaseAccess)
	}
	var compactText, fullText strings.Builder
	RenderRepoAudit(&compactText, compact, RenderOptions{})
	RenderRepoAudit(&fullText, report, RenderOptions{All: true})
	if !strings.Contains(compactText.String(), "+ 2 other active organisation members: pull via org base permission. Run with --all to list them.") ||
		strings.Contains(compactText.String(), "\n    frank\n") ||
		!strings.Contains(fullText.String(), "+ 2 other active organisation members: pull via org base permission\n    frank\n    grace\n") ||
		!strings.Contains(fullText.String(), "guest (outside collaborator, undeclared): pull via direct") {
		t.Fatalf("unexpected text rendering:\ncompact:\n%s\nfull:\n%s", compactText.String(), fullText.String())
	}
}

func TestAuditRepoEdgeCases(t *testing.T) {
	if _, err := AuditRepo(&config.Org{Name: "acme"}, &github.Live{Repos: map[string]*github.Repo{}}, "missing"); err == nil {
		t.Fatal("expected missing repo error")
	}

	adminLive := &github.Live{
		DefaultRepoPermission: "admin",
		Members:               map[string]github.Member{"alice": {Login: "alice", ID: 1, Admin: true}, "zoe": {Login: "zoe", ID: 2}, "ben": {Login: "ben", ID: 3}},
		Repos:                 map[string]*github.Repo{"payments": {ID: 1, Name: "payments"}},
		RepoInvitations:       map[string][]github.RepoInvitation{"payments": nil},
	}
	adminRep, err := AuditRepo(&config.Org{Name: "acme"}, adminLive, "payments")
	if err != nil || adminRep.BaseAccess == nil || !slices.Equal(adminRep.BaseAccess.AdditionalLogins, []string{"ben", "zoe"}) {
		t.Fatalf("admin baseline: err=%v base=%+v", err, adminRep.BaseAccess)
	}
	var adminOut strings.Builder
	RenderRepoAudit(&adminOut, adminRep, RenderOptions{All: true})
	if !strings.Contains(adminOut.String(), "+ 2 other active organisation members: admin via org base permission\n    ben\n    zoe\n") {
		t.Fatalf("admin baseline --all output:\n%s", adminOut.String())
	}

	archivedLive := &github.Live{
		DefaultRepoPermission: "none",
		Members:               map[string]github.Member{"alice": {Login: "alice", ID: 1, Admin: true}},
		Repos:                 map[string]*github.Repo{"legacy": {ID: 1, Name: "legacy", Archived: true}},
		Invitations:           []github.Invitation{{ID: 1, Login: "pending", Role: "direct_member"}},
	}
	archRep, err := AuditRepo(&config.Org{Name: "acme"}, archivedLive, "legacy")
	if err != nil || !archRep.Archived || archRep.InvitationsChecked || archRep.InvitationsSkippedReason != "archived" ||
		len(archRep.PendingOrgInvitations) != 0 || !slices.Contains(archRep.Unknowns, "unchecked_repo_invitations") {
		t.Fatalf("archived report: err=%v rep=%+v", err, archRep)
	}
	var archOut strings.Builder
	RenderRepoAudit(&archOut, archRep, RenderOptions{})
	if !strings.Contains(archOut.String(), "Pending repository invitations: skipped (archived)") ||
		!strings.Contains(archOut.String(), "Pending repository invitations were skipped on legacy because the repository is archived.") {
		t.Fatalf("archived text:\n%s", archOut.String())
	}

	head := &config.Org{
		Name:       "acme",
		Management: config.Management{Members: config.Authoritative, Repositories: config.Authoritative},
		Members:    map[string]config.Member{"alice": {Login: "alice", Admin: true, OrgRoles: []string{}}},
		Repos:      map[string]config.Repo{"old-payments": {Name: "old-payments"}},
	}
	live := &github.Live{
		Members:     map[string]github.Member{"alice": {Login: "alice", ID: 1, Admin: true}},
		Teams:       map[string]*github.Team{},
		Repos:       map[string]*github.Repo{"payments": {ID: 1, Name: "payments"}},
		RepoAliases: map[string]string{"old-payments": "payments"},
		Invitations: []github.Invitation{{ID: 1, Login: "newmember", Role: "direct_member"}},
		TeamRoles:   map[string][]string{"team-a": {"all_repo_read"}},
	}
	for i := range 11 {
		slug, login, perm := "team-"+string(rune('a'+i)), "user-"+string(rune('a'+i)), "pull"
		if i == 0 {
			perm = "security-reviewer"
		}
		live.Members[login] = github.Member{Login: login, ID: int64(i + 2)}
		live.Teams[slug] = &github.Team{ID: int64(10 + i), Slug: slug, Members: map[string]github.TeamMember{login: {Login: login}}, Repos: map[string]string{"payments": perm}}
	}
	rep, err := AuditRepo(head, live, "old-payments")
	if err != nil || rep.Repo != "payments" || !rep.Declared || rep.InvitationsChecked || !slices.Equal(rep.OrgRoles, []string{"all_repo_read"}) ||
		len(rep.PendingOrgInvitations) != 1 || rep.PendingOrgInvitations[0].Permission != "" {
		t.Fatalf("edge report: err=%v rep=%+v", err, rep)
	}
	for _, want := range []string{"custom_role", "org_base_permission", "org_role_definitions", "unchecked_repo_invitations"} {
		if !slices.Contains(rep.Unknowns, want) {
			t.Errorf("unknowns %v missing %q", rep.Unknowns, want)
		}
	}
	var compact, full strings.Builder
	RenderRepoAudit(&compact, rep, RenderOptions{})
	RenderRepoAudit(&full, rep, RenderOptions{All: true})
	if !strings.Contains(compact.String(), "... 1 more team omitted.") || !strings.Contains(compact.String(), "... 2 more users omitted.") || strings.Contains(full.String(), "omitted") {
		t.Fatalf("truncation mismatch:\ncompact:\n%s\nfull:\n%s", compact.String(), full.String())
	}
}

func TestAuditRepoTemporaryGrant(t *testing.T) {
	expiry, err := config.ParseDate("2027-03-01")
	if err != nil {
		t.Fatal(err)
	}
	head := &config.Org{Repos: map[string]config.Repo{"api": {Collaborators: map[string]config.Collaborator{"guest": {Permission: "push", Expires: expiry}}}}}
	live := &github.Live{Repos: map[string]*github.Repo{"api": {Direct: map[string]github.DirectAccess{"guest": {Login: "guest", Permission: "push"}}}}}
	boundary := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	for _, now := range []time.Time{boundary.Add(-time.Second), boundary} {
		report, err := AuditRepoWithOptions(head, live, "api", AuditRepoOptions{Now: now})
		if err != nil || len(report.Users) != 1 || report.Users[0].DeclaredInConfig != now.Before(boundary) {
			t.Fatalf("observed grant at %v: %+v, %v", now, report.Users, err)
		}
	}
}
