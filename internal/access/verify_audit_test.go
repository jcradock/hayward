package access

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jcradock/hayward/internal/config"
	"github.com/jcradock/hayward/internal/github"
)

func TestAuditUserPathsInvitationsAndUnknowns(t *testing.T) {
	live := baseEffectiveLive()
	live.Teams["parent"] = &github.Team{
		ID: 10, Slug: "parent", Name: "Parent", Closed: true, Notifications: "notifications_enabled",
		Members: map[string]github.TeamMember{},
		Repos:   map[string]string{"app": "admin"},
	}
	live.Teams["child"] = &github.Team{
		ID: 11, Slug: "child", Name: "Child", Parent: "parent", Closed: true, Notifications: "notifications_enabled",
		Members: map[string]github.TeamMember{"lee": {Login: "lee", Maintainer: true}},
		Repos:   map[string]string{"app": "admin", "direct-team": "push"},
	}
	live.Repos["app"] = &github.Repo{
		Name: "app",
		Direct: map[string]github.DirectAccess{
			"lee": {Login: "lee", Permission: "push", Overall: true},
		},
	}
	live.Repos["direct-team"] = &github.Repo{Name: "direct-team", Direct: map[string]github.DirectAccess{}}
	live.Repos["secret"] = &github.Repo{Name: "secret", Direct: map[string]github.DirectAccess{}}
	live.Invitations = []github.Invitation{
		{ID: 1, Login: "", Role: "direct_member", CreatedAt: time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)},
		{ID: 2, Login: "guest", Role: "admin", CreatedAt: time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC)},
	}
	live.RepoInvitations["secret"] = []github.RepoInvitation{
		{ID: 3, Login: "lee", Permission: "maintain", CreatedAt: time.Date(2026, 1, 4, 0, 0, 0, 0, time.UTC)},
		{ID: 4, Login: "", Permission: "pull", CreatedAt: time.Date(2026, 1, 4, 0, 0, 0, 0, time.UTC)},
	}
	live.CheckedRepoInvitations = map[string]bool{"app": true, "secret": true}

	head := &config.Org{
		Name: "acme",
		Management: config.Management{
			Members:      config.Authoritative,
			Teams:        config.Partial,
			Repositories: config.Partial,
		},
		Members: map[string]config.Member{
			"alice": {Login: "alice", Role: "admin", Admin: true},
			"lee":   {Login: "lee"},
		},
		Teams: map[string]config.Team{
			"parent": {Name: "Parent"},
		},
		Repos: map[string]config.Repo{
			"app": {Name: "app"},
		},
	}

	lee := AuditUser(head, live, "LEE", AuditOptions{RolesChecked: false, AllInvitationsChecked: false})
	if lee.User != "lee" || !lee.ActiveMember || lee.OrgRole != "member" || !lee.DeclaredInConfig {
		t.Fatalf("unexpected lee header: %+v", lee)
	}
	if lee.Summary.Repositories != 2 || lee.Summary.DeclaredRepositories != 1 || lee.Summary.UndeclaredRepositories != 1 || lee.Summary.AdminRepositories != 1 {
		t.Fatalf("unexpected lee repo summary: %+v", lee.Summary)
	}
	if lee.Summary.PendingRepoInvitations != 1 || lee.Summary.UncheckedRepoCount != 1 || lee.Summary.EmailOnlyOrgInvites != 1 || lee.Summary.EmailOnlyRepoInvites != 1 {
		t.Fatalf("unexpected lee invite/unknown summary: %+v", lee.Summary)
	}
	if len(lee.Teams) != 1 || lee.Teams[0].Slug != "child" || lee.Teams[0].Role != "maintainer" || lee.Teams[0].Declared {
		t.Fatalf("unexpected lee teams: %+v", lee.Teams)
	}
	if len(lee.Repositories) != 2 || lee.Repositories[0].Repo != "app" || lee.Repositories[0].Permission != "admin" {
		t.Fatalf("unexpected lee repos: %+v", lee.Repositories)
	}
	if len(lee.Repositories[0].Sources) != 2 || lee.Repositories[0].Sources[0].Kind != "direct_overall" || lee.Repositories[0].Sources[1].Kind != "inherited_team" {
		t.Fatalf("unexpected lee app sources: %+v", lee.Repositories[0].Sources)
	}
	for _, wantUnknown := range []string{"ambiguous_direct_access", "email_only_invitations", "masked_team_grant", "org_base_permission", "org_roles_not_read", "repo_visibility", "unchecked_repo_invitations"} {
		if !slices.Contains(lee.Unknowns, wantUnknown) {
			t.Errorf("missing unknown %q in %v", wantUnknown, lee.Unknowns)
		}
	}

	var plain, colored strings.Builder
	RenderUserAudit(&plain, lee, RenderOptions{Color: false})
	RenderUserAudit(&colored, lee, RenderOptions{Color: true})
	if stripANSI(colored.String()) != plain.String() {
		t.Fatalf("stripped ANSI differs from plain:\n%s\n---\n%s", stripANSI(colored.String()), plain.String())
	}
	for _, want := range []string{
		"acme: audit lee",
		"app (declared): admin via direct (at most push), team:child (inherited from parent)",
		"direct-team (undeclared): push via team:child",
		"secret (undeclared): maintain (sent 4 Jan)",
		"hidden private repositories",
	} {
		if !strings.Contains(plain.String(), want) {
			t.Errorf("audit text missing %q:\n%s", want, plain.String())
		}
	}

	var j1, j2 bytes.Buffer
	if err := WriteUserAuditJSON(&j1, lee); err != nil {
		t.Fatal(err)
	}
	if err := WriteUserAuditJSON(&j2, lee); err != nil {
		t.Fatal(err)
	}
	if j1.String() != j2.String() {
		t.Fatal("audit JSON is not deterministic")
	}

	alice := AuditUser(head, live, "alice", AuditOptions{AllInvitationsChecked: true})
	if alice.OrgRole != "admin" || alice.Summary.AdminRepositories != 3 || alice.Repositories[0].Sources[0].Kind != "org_owner" {
		t.Fatalf("unexpected owner audit: %+v", alice)
	}

	guest := AuditUser(head, live, "guest", AuditOptions{AllInvitationsChecked: true})
	if guest.ActiveMember || guest.PendingOrgInvitation == nil || guest.PendingOrgInvitation.Role != "admin" {
		t.Fatalf("unexpected pending org invite audit: %+v", guest)
	}

	unknown := AuditUser(head, live, "nobody", AuditOptions{AllInvitationsChecked: true})
	if unknown.Summary.HasObservedAccess || unknown.Summary.HasPendingInvitations || !slices.Contains(unknown.Unknowns, "repo_visibility") {
		t.Fatalf("unexpected absent user audit: %+v", unknown)
	}
	var raw map[string]any
	var ub bytes.Buffer
	if err := WriteUserAuditJSON(&ub, unknown); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(ub.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"teams", "org_roles", "repositories", "pending_repo_invitations", "unknowns", "notes"} {
		if raw[field] == nil {
			t.Errorf("audit JSON field %s must be [] rather than null", field)
		}
	}
}

func TestVerifyPostApplySemantics(t *testing.T) {
	head := &config.Org{
		Name: "acme",
		Management: config.Management{
			Members:      config.Authoritative,
			Teams:        config.Partial,
			Repositories: config.Partial,
		},
		Members: map[string]config.Member{
			"alice":  {Login: "alice", Role: "admin", Admin: true},
			"invite": {Login: "invite"},
		},
		Teams: map[string]config.Team{
			"parent": {Name: "Parent"},
			"child":  {Name: "Child", Parent: "parent"},
		},
		Repos: map[string]config.Repo{
			"app": {
				Name:         "app",
				Teams:        map[string]string{},
				RevokedTeams: map[string]bool{"parent": true, "child": true},
			},
		},
	}

	postDrift := baseEffectiveLive()
	delete(postDrift.Members, "lee")
	delete(postDrift.Members, "sam")
	postDrift.Teams["parent"] = &github.Team{ID: 1, Slug: "parent", Name: "Parent", Closed: true, Notifications: "notifications_enabled", Members: map[string]github.TeamMember{}, Repos: map[string]string{}}
	postDrift.Teams["child"] = &github.Team{ID: 2, Slug: "child", Name: "Child", Parent: "parent", Closed: true, Notifications: "notifications_enabled", Members: map[string]github.TeamMember{}, Repos: map[string]string{"app": "push"}}
	postDrift.Repos["app"] = &github.Repo{Name: "app", Direct: map[string]github.DirectAccess{}}
	applied := &Plan{Org: "acme", Changes: []Change{{Op: RemoveTeamRepo, Team: "parent", Repo: "app", Removal: true, Text: "take admin on app from team parent"}}}

	vDrift, err := VerifyPostApply(head, applied, postDrift, BuildOptions{}, AuditOptions{AllInvitationsChecked: true})
	if err == nil || vDrift.OK || !vDrift.Attempted || len(vDrift.Plan.Changes) != 1 || vDrift.Plan.Changes[0].Team != "child" {
		t.Fatalf("expected verification to fail on revealed child grant: v=%+v err=%v", vDrift, err)
	}
	var plain, colored strings.Builder
	RenderVerification(&plain, vDrift, RenderOptions{Color: false})
	RenderVerification(&colored, vDrift, RenderOptions{Color: true})
	if stripANSI(colored.String()) != plain.String() {
		t.Fatalf("stripped ANSI verification differs:\n%s\n---\n%s", stripANSI(colored.String()), plain.String())
	}
	if !strings.Contains(plain.String(), "take push on app from team child") || !strings.Contains(plain.String(), "no further writes were made") {
		t.Fatalf("unexpected verification drift text:\n%s", plain.String())
	}

	postClean := baseEffectiveLive()
	delete(postClean.Members, "lee")
	delete(postClean.Members, "sam")
	postClean.Invitations = []github.Invitation{{ID: 9, Login: "invite", Role: "direct_member", CreatedAt: time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)}}
	postClean.Teams["parent"] = &github.Team{ID: 1, Slug: "parent", Name: "Parent", Closed: true, Notifications: "notifications_enabled", Members: map[string]github.TeamMember{}, Repos: map[string]string{}}
	postClean.Teams["child"] = &github.Team{ID: 2, Slug: "child", Name: "Child", Parent: "parent", Closed: true, Notifications: "notifications_enabled", Members: map[string]github.TeamMember{}, Repos: map[string]string{}}
	postClean.Repos["app"] = &github.Repo{Name: "app", Direct: map[string]github.DirectAccess{"guest": {Login: "guest", Permission: "pull"}}}
	postClean.Repos["other"] = &github.Repo{Name: "other", Direct: map[string]github.DirectAccess{"lee": {Login: "lee", Permission: "admin"}}}

	appliedOffboard := &Plan{
		Org: "acme",
		Changes: []Change{
			{Op: ConvertMember, User: "lee", Removal: true, Text: "make lee an outside collaborator instead of a member"},
			{Op: RemoveMember, User: "sam", Removal: true, Text: "remove sam from the organisation"},
		},
	}
	vClean, err := VerifyPostApply(head, appliedOffboard, postClean, BuildOptions{}, AuditOptions{AllInvitationsChecked: false})
	if err != nil || !vClean.OK || len(vClean.Plan.Waiting) != 1 || len(vClean.Plan.Undeclared) == 0 {
		t.Fatalf("waiting and preserved partial grants should pass verification: v=%+v err=%v", vClean, err)
	}
	if len(vClean.Offboarding) != 2 || vClean.Offboarding[0].User != "lee" || vClean.Offboarding[0].Action != "converted" || vClean.Offboarding[0].Summary.UndeclaredRepositories != 1 {
		t.Fatalf("unexpected offboarding report: %+v", vClean.Offboarding)
	}
	if vClean.Offboarding[1].User != "sam" || vClean.Offboarding[1].Action != "removed" || vClean.Offboarding[1].Summary.UncheckedRepoCount != 2 {
		t.Fatalf("unexpected removed user offboarding report: %+v", vClean.Offboarding[1])
	}

	vReadErr, err := FailedVerificationRead(errors.New("503 unavailable"))
	if err == nil || vReadErr.OK || !vReadErr.Attempted || vReadErr.Plan != nil {
		t.Fatalf("unexpected failed read verification: v=%+v err=%v", vReadErr, err)
	}
	jv := vReadErr.ToJSON()
	if jv.Changes == nil || jv.Offboarding == nil || jv.Notes == nil {
		t.Fatalf("verification JSON arrays must be non-nil: %+v", jv)
	}
}
