package access

import (
	"strings"
	"testing"
	"time"

	"github.com/jcradock/hayward/internal/config"
	"github.com/jcradock/hayward/internal/github"
)

func mustDate(t *testing.T, raw string) config.Date {
	t.Helper()
	d, err := config.ParseDate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestTemporaryCollaboratorBoundaryAndPartialScope(t *testing.T) {
	exp := mustDate(t, "2027-03-01")
	before := time.Date(2027, 2, 28, 23, 59, 59, 0, time.UTC)
	atBoundary := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)

	head := &config.Org{
		Name:       "acme",
		Management: config.Management{Members: config.Unmanaged, Teams: config.Unmanaged, Repositories: config.Partial},
		Repos: map[string]config.Repo{
			"app": {
				Name: "app",
				Collaborators: map[string]config.Collaborator{
					"bob":   {Login: "bob", Permission: "push", Expires: exp},
					"carol": {Login: "carol", Permission: "pull", Expires: exp},
				},
			},
			"ignored": {Name: "ignored", Management: config.Unmanaged},
		},
	}
	live := &github.Live{
		Repos: map[string]*github.Repo{
			"app": {
				ID:   10,
				Name: "app",
				Direct: map[string]github.DirectAccess{
					"bob":       {Login: "bob", ID: 2, Permission: "push"},
					"unrelated": {Login: "unrelated", ID: 3, Permission: "admin"},
				},
			},
			"ignored": {
				ID:   11,
				Name: "ignored",
				Direct: map[string]github.DirectAccess{
					"bob": {Login: "bob", ID: 2, Permission: "push"},
				},
			},
			"other": {
				ID:   12,
				Name: "other",
				Direct: map[string]github.DirectAccess{
					"bob": {Login: "bob", ID: 2, Permission: "pull"},
				},
			},
		},
		RepoInvitations: map[string][]github.RepoInvitation{
			"app": {
				{ID: 71, Login: "carol", Permission: "pull", CreatedAt: time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)},
				{ID: 72, Login: "extra-invite", Permission: "push", CreatedAt: time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)},
			},
		},
	}

	planBefore := BuildWithOptions(head, live, BuildOptions{Now: before})
	if len(planBefore.Changes) != 0 || len(planBefore.Blocked) != 0 || len(planBefore.Waiting) != 1 || !strings.Contains(planBefore.Waiting[0], "(expires 2027-03-01)") {
		t.Fatalf("before expiry: changes=%+v blocked=%v waiting=%v", planBefore.Changes, planBefore.Blocked, planBefore.Waiting)
	}

	planAt := BuildWithOptions(head, live, BuildOptions{Now: atBoundary})
	if len(planAt.Blocked) != 0 || len(planAt.Waiting) != 0 || len(planAt.Changes) != 2 {
		t.Fatalf("at expiry: changes=%+v blocked=%v waiting=%v", planAt.Changes, planAt.Blocked, planAt.Waiting)
	}
	if planAt.Changes[0].Op != RemoveCollaborator || planAt.Changes[0].User != "bob" || planAt.Changes[0].Repo != "app" || planAt.Changes[0].Expires != "2027-03-01" || !planAt.Changes[0].Removal {
		t.Fatalf("unexpected remove collaborator change: %+v", planAt.Changes[0])
	}
	if planAt.Changes[1].Op != CancelRepoInvitation || planAt.Changes[1].User != "carol" || planAt.Changes[1].Repo != "app" || planAt.Changes[1].InvitationID != 71 || planAt.Changes[1].Expires != "2027-03-01" || !planAt.Changes[1].Removal {
		t.Fatalf("unexpected cancel invitation change: %+v", planAt.Changes[1])
	}
	if planAt.Removals() != 2 {
		t.Fatalf("expected 2 removals, got %d", planAt.Removals())
	}
	for _, c := range planAt.Changes {
		if c.Repo == "ignored" || c.Repo == "other" || c.User == "unrelated" || c.User == "extra-invite" {
			t.Fatalf("touched unrelated or unmanaged grant: %+v", c)
		}
	}
	if len(planAt.Undeclared) != 3 {
		t.Fatalf("expected 3 preserved undeclared findings (unrelated direct, extra-invite, other/bob), got %+v", planAt.Undeclared)
	}

	delete(live.Repos["app"].Direct, "bob")
	live.RepoInvitations["app"] = live.RepoInvitations["app"][1:]
	planAfter := BuildWithOptions(head, live, BuildOptions{Now: atBoundary})
	if len(planAfter.Changes) != 0 || len(planAfter.Blocked) != 0 {
		t.Fatalf("already revoked expired grants should be a no-op: changes=%+v blocked=%v", planAfter.Changes, planAfter.Blocked)
	}
}

func TestExpiredCollaboratorSafetyBlockers(t *testing.T) {
	exp := mustDate(t, "2027-03-01")
	now := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)

	head := &config.Org{
		Name:       "acme",
		Management: config.Management{Members: config.Unmanaged, Teams: config.Unmanaged, Repositories: config.Partial},
		Repos: map[string]config.Repo{
			"overall": {
				Name:          "overall",
				Collaborators: map[string]config.Collaborator{"bob": {Login: "bob", Permission: "push", Expires: exp}},
			},
			"archived": {
				Name:          "archived",
				Collaborators: map[string]config.Collaborator{"bob": {Login: "bob", Permission: "push", Expires: exp}},
			},
		},
	}
	live := &github.Live{
		Repos: map[string]*github.Repo{
			"overall": {
				ID:   1,
				Name: "overall",
				Direct: map[string]github.DirectAccess{
					"bob":       {Login: "bob", ID: 2, Permission: "push", Overall: true},
					"unrelated": {Login: "unrelated", ID: 3, Permission: "pull", Overall: true},
				},
			},
			"archived": {
				ID:       2,
				Name:     "archived",
				Archived: true,
				Direct: map[string]github.DirectAccess{
					"bob": {Login: "bob", ID: 2, Permission: "push"},
				},
			},
		},
	}

	plan := BuildWithOptions(head, live, BuildOptions{Now: now})
	if len(plan.Changes) != 0 || len(plan.Blocked) != 2 {
		t.Fatalf("expected 2 blockers (overall + archived) and 0 changes, got changes=%+v blocked=%v", plan.Changes, plan.Blocked)
	}
	if len(plan.Undeclared) != 1 || !strings.Contains(plan.Undeclared[0].Text, "unrelated") {
		t.Fatalf("expected unrelated overall collaborator to remain undeclared, got %+v", plan.Undeclared)
	}
}

func TestExpiredCollaboratorConversionOffboardingRenameAndAudit(t *testing.T) {
	exp := mustDate(t, "2027-03-01")
	before := time.Date(2027, 2, 28, 12, 0, 0, 0, time.UTC)
	after := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)

	head := &config.Org{
		Name:       "acme",
		Management: config.Management{Members: config.Authoritative, Teams: config.Unmanaged, Repositories: config.Partial},
		Members: map[string]config.Member{
			"alice": {Login: "alice", ID: 1, Role: "admin", Admin: true},
			"old":   {Login: "old", ID: 9, Role: "member"},
		},
		Repos: map[string]config.Repo{
			"app": {
				Name: "app",
				Collaborators: map[string]config.Collaborator{
					"bob": {Login: "bob", Permission: "push", Expires: exp},
					"old": {Login: "old", Permission: "pull", Expires: exp},
				},
			},
		},
	}
	live := &github.Live{
		Members: map[string]github.Member{
			"alice": {Login: "alice", ID: 1, Admin: true},
			"bob":   {Login: "bob", ID: 2},
			"new":   {Login: "new", ID: 9},
		},
		Repos: map[string]*github.Repo{
			"app": {
				ID:   10,
				Name: "app",
				Direct: map[string]github.DirectAccess{
					"bob": {Login: "bob", ID: 2, Permission: "push"},
					"new": {Login: "new", ID: 9, Permission: "pull"},
				},
			},
		},
		RepoInvitations: map[string][]github.RepoInvitation{"app": {}},
	}

	planBefore := BuildWithOptions(head, live, BuildOptions{Now: before})
	if len(planBefore.Changes) != 1 || planBefore.Changes[0].Op != ConvertMember || planBefore.Changes[0].User != "bob" {
		t.Fatalf("before expiry expected ConvertMember for bob, got %+v", planBefore.Changes)
	}

	planAfter := BuildWithOptions(head, live, BuildOptions{Now: after})
	if len(planAfter.Blocked) != 0 || len(planAfter.Changes) != 2 {
		t.Fatalf("after expiry expected RemoveMember(bob) + RemoveCollaborator(new), got changes=%+v blocked=%v", planAfter.Changes, planAfter.Blocked)
	}
	if planAfter.Changes[0].Op != RemoveMember || planAfter.Changes[0].User != "bob" {
		t.Fatalf("expired collaborator must not convert member: %+v", planAfter.Changes[0])
	}
	if planAfter.Changes[1].Op != RemoveCollaborator || planAfter.Changes[1].User != "new" || planAfter.Changes[1].Expires != "2027-03-01" {
		t.Fatalf("renamed member expired grant should revoke new login: %+v", planAfter.Changes[1])
	}

	postLiveBefore := &github.Live{
		Members: map[string]github.Member{
			"alice": {Login: "alice", ID: 1, Admin: true},
			"new":   {Login: "new", ID: 9},
		},
		Repos: map[string]*github.Repo{
			"app": {
				ID:   10,
				Name: "app",
				Direct: map[string]github.DirectAccess{
					"bob": {Login: "bob", ID: 2, Permission: "push"},
					"new": {Login: "new", ID: 9, Permission: "pull"},
				},
			},
		},
		RepoInvitations: map[string][]github.RepoInvitation{"app": {}},
	}
	vBefore, err := VerifyPostApply(head, planBefore, postLiveBefore, BuildOptions{Now: before}, true)
	if err != nil || !vBefore.OK {
		t.Fatalf("active temporary grant should be allowed on offboarding: err=%v v=%+v", err, vBefore)
	}
	postLiveAfter := &github.Live{
		Members: map[string]github.Member{
			"alice": {Login: "alice", ID: 1, Admin: true},
			"new":   {Login: "new", ID: 9},
		},
		Repos: map[string]*github.Repo{
			"app": {
				ID:   10,
				Name: "app",
				Direct: map[string]github.DirectAccess{
					"bob": {Login: "bob", ID: 2, Permission: "push"},
				},
			},
		},
		RepoInvitations: map[string][]github.RepoInvitation{"app": {}},
	}
	vAfter, err := VerifyPostApply(head, planAfter, postLiveAfter, BuildOptions{Now: after}, true)
	if err == nil || vAfter.OK || len(vAfter.Offboarding) != 1 || len(vAfter.Offboarding[0].Violations) == 0 {
		t.Fatalf("expired temporary grant must violate offboarding enforcement: err=%v v=%+v", err, vAfter)
	}

	auditBefore := AuditUserAt(head, postLiveAfter, "bob", before)
	auditAfter := AuditUserAt(head, postLiveAfter, "bob", after)
	if !auditBefore.DeclaredInConfig || auditAfter.DeclaredInConfig {
		t.Fatalf("audit declared_in_config before=%v after=%v", auditBefore.DeclaredInConfig, auditAfter.DeclaredInConfig)
	}
}

func TestTemporaryCollaboratorReviewIDCompareAndLimits(t *testing.T) {
	exp1 := mustDate(t, "2027-03-01")
	exp2 := mustDate(t, "2027-04-01")
	before := time.Date(2027, 2, 28, 12, 0, 0, 0, time.UTC)
	after := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)

	makeHead := func(perm string, exp config.Date) *config.Org {
		return &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Unmanaged, Teams: config.Unmanaged, Repositories: config.Partial},
			Repos: map[string]config.Repo{
				"app": {
					Name:          "app",
					Collaborators: map[string]config.Collaborator{"bob": {Login: "bob", Permission: perm, Expires: exp}},
				},
			},
		}
	}
	liveEmpty := &github.Live{
		Repos:   map[string]*github.Repo{"app": {ID: 10, Name: "app", Direct: map[string]github.DirectAccess{}}},
		UserIDs: map[string]int64{"bob": 42},
	}

	planTemp := BuildWithOptions(makeHead("admin", exp1), liveEmpty, BuildOptions{Now: before})
	planLonger := BuildWithOptions(makeHead("admin", exp2), liveEmpty, BuildOptions{Now: before})
	planPerm := BuildWithOptions(makeHead("admin", config.Date{}), liveEmpty, BuildOptions{Now: before})
	planExpired := BuildWithOptions(makeHead("admin", exp1), liveEmpty, BuildOptions{Now: after})

	if planTemp.ReviewID() == planLonger.ReviewID() {
		t.Fatal("changing expiry date did not invalidate review_id")
	}
	if planTemp.ReviewID() == planPerm.ReviewID() {
		t.Fatal("removing expiry did not invalidate review_id")
	}
	if planTemp.ReviewID() == planExpired.ReviewID() {
		t.Fatal("crossing expiry boundary did not invalidate review_id")
	}
	if planTemp.Changes[0].Expires != "2027-03-01" {
		t.Fatalf("expected expires on SetCollaborator, got %+v", planTemp.Changes[0])
	}
	zero := 0
	if err := (Limits{Changes: 10, Removals: 10, MaxAdminExposures: &zero}).Check(planTemp); err == nil {
		t.Fatal("temporary admin grant bypassed --max-admin-exposures")
	}
	comp := ComparePlans("base.yaml", planTemp, planPerm)
	if len(comp.Changed) != 1 {
		t.Fatalf("expected ComparePlans to flag temporary->permanent change, got %+v", comp)
	}
}
