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

func TestTemporaryCollaboratorBoundaryScopeAndBlockers(t *testing.T) {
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
			"ignored":  {Name: "ignored", Management: config.Unmanaged},
			"overall":  {Name: "overall", Collaborators: map[string]config.Collaborator{"bob": {Login: "bob", Permission: "push", Expires: exp}}},
			"archived": {Name: "archived", Collaborators: map[string]config.Collaborator{"bob": {Login: "bob", Permission: "push", Expires: exp}}},
		},
	}
	live := &github.Live{
		Repos: map[string]*github.Repo{
			"app":      {ID: 10, Name: "app", Direct: map[string]github.DirectAccess{"bob": {Login: "bob", ID: 2, Permission: "push"}, "unrelated": {Login: "unrelated", ID: 3, Permission: "admin"}}},
			"ignored":  {ID: 11, Name: "ignored", Direct: map[string]github.DirectAccess{"bob": {Login: "bob", ID: 2, Permission: "push"}}},
			"other":    {ID: 12, Name: "other", Direct: map[string]github.DirectAccess{"bob": {Login: "bob", ID: 2, Permission: "pull"}}},
			"overall":  {ID: 13, Name: "overall", Direct: map[string]github.DirectAccess{"bob": {Login: "bob", ID: 2, Permission: "push", Overall: true}, "unrelated": {Login: "unrelated", ID: 3, Permission: "pull", Overall: true}}},
			"archived": {ID: 14, Name: "archived", Archived: true, Direct: map[string]github.DirectAccess{"bob": {Login: "bob", ID: 2, Permission: "push"}}},
		},
		RepoInvitations: map[string][]github.RepoInvitation{
			"app": {
				{ID: 71, Login: "carol", Permission: "pull", CreatedAt: time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)},
				{ID: 72, Login: "extra", Permission: "push", CreatedAt: time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)},
			},
		},
	}

	planBefore := BuildWithOptions(head, live, BuildOptions{Now: before})
	if len(planBefore.Changes) != 0 || len(planBefore.Blocked) != 1 || len(planBefore.Waiting) != 1 || !strings.Contains(planBefore.Waiting[0], "(expires 2027-03-01)") {
		t.Fatalf("before expiry: changes=%+v blocked=%v waiting=%v", planBefore.Changes, planBefore.Blocked, planBefore.Waiting)
	}

	planAt := BuildWithOptions(head, live, BuildOptions{Now: atBoundary})
	if len(planAt.Blocked) != 2 || len(planAt.Waiting) != 0 || len(planAt.Changes) != 2 || planAt.Removals() != 2 {
		t.Fatalf("at expiry: changes=%+v blocked=%v waiting=%v", planAt.Changes, planAt.Blocked, planAt.Waiting)
	}
	if planAt.Changes[0].Op != RemoveCollaborator || planAt.Changes[0].User != "bob" || planAt.Changes[0].Repo != "app" || planAt.Changes[0].Expires != "2027-03-01" {
		t.Fatalf("unexpected direct revocation: %+v", planAt.Changes[0])
	}
	if planAt.Changes[1].Op != CancelRepoInvitation || planAt.Changes[1].User != "carol" || planAt.Changes[1].InvitationID != 71 || planAt.Changes[1].Expires != "2027-03-01" {
		t.Fatalf("unexpected invite cancellation: %+v", planAt.Changes[1])
	}
	if len(planAt.Undeclared) != 4 {
		t.Fatalf("expected 4 preserved undeclared items, got %+v", planAt.Undeclared)
	}

	delete(live.Repos["app"].Direct, "bob")
	live.RepoInvitations["app"] = live.RepoInvitations["app"][1:]
	delete(head.Repos, "overall")
	delete(head.Repos, "archived")
	if planAfter := BuildWithOptions(head, live, BuildOptions{Now: atBoundary}); len(planAfter.Changes) != 0 || len(planAfter.Blocked) != 0 {
		t.Fatalf("already revoked expired grants should be a no-op: changes=%+v blocked=%v", planAfter.Changes, planAfter.Blocked)
	}
}

func TestExpiredCollaboratorMembershipOffboardingAndRename(t *testing.T) {
	exp := mustDate(t, "2027-03-01")
	before := time.Date(2027, 2, 28, 12, 0, 0, 0, time.UTC)
	after := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)

	head := &config.Org{
		Name:       "acme",
		Management: config.Management{Members: config.Authoritative, Teams: config.Unmanaged, Repositories: config.Partial},
		Members:    map[string]config.Member{"alice": {Login: "alice", ID: 1, Role: "admin", Admin: true}, "old": {Login: "old", ID: 9, Role: "member"}},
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
		Members:         map[string]github.Member{"alice": {Login: "alice", ID: 1, Admin: true}, "bob": {Login: "bob", ID: 2}, "new": {Login: "new", ID: 9}},
		Repos:           map[string]*github.Repo{"app": {ID: 10, Name: "app", Direct: map[string]github.DirectAccess{"bob": {Login: "bob", ID: 2, Permission: "push"}, "new": {Login: "new", ID: 9, Permission: "pull"}}}},
		RepoInvitations: map[string][]github.RepoInvitation{"app": {}},
	}

	planBefore := BuildWithOptions(head, live, BuildOptions{Now: before})
	if len(planBefore.Changes) != 1 || planBefore.Changes[0].Op != ConvertMember || planBefore.Changes[0].User != "bob" {
		t.Fatalf("before expiry expected ConvertMember(bob), got %+v", planBefore.Changes)
	}
	planAfter := BuildWithOptions(head, live, BuildOptions{Now: after})
	if len(planAfter.Blocked) != 0 || len(planAfter.Changes) != 2 || planAfter.Changes[0].Op != RemoveMember || planAfter.Changes[1].Op != RemoveCollaborator || planAfter.Changes[1].User != "new" {
		t.Fatalf("after expiry expected RemoveMember(bob) + RemoveCollaborator(new), got changes=%+v blocked=%v", planAfter.Changes, planAfter.Blocked)
	}

	postLive := &github.Live{
		Members:         map[string]github.Member{"alice": {Login: "alice", ID: 1, Admin: true}, "new": {Login: "new", ID: 9}},
		Repos:           map[string]*github.Repo{"app": {ID: 10, Name: "app", Direct: map[string]github.DirectAccess{"bob": {Login: "bob", ID: 2, Permission: "push"}, "new": {Login: "new", ID: 9, Permission: "pull"}}}},
		RepoInvitations: map[string][]github.RepoInvitation{"app": {}},
	}
	if v, err := VerifyPostApply(head, planBefore, postLive, BuildOptions{Now: before}, true); err != nil || !v.OK {
		t.Fatalf("active temporary grant should pass offboarding: err=%v v=%+v", err, v)
	}
	delete(postLive.Repos["app"].Direct, "new")
	if v, err := VerifyPostApply(head, planAfter, postLive, BuildOptions{Now: after}, true); err == nil || v.OK || len(v.Offboarding) != 1 || len(v.Offboarding[0].Violations) == 0 {
		t.Fatalf("expired temporary grant must fail offboarding enforcement: err=%v v=%+v", err, v)
	}
	if !AuditUserAt(head, postLive, "bob", before).DeclaredInConfig || AuditUserAt(head, postLive, "bob", after).DeclaredInConfig {
		t.Fatal("audit declared_in_config did not track expiry")
	}
}

func TestTemporaryCollaboratorReviewIDAndLimits(t *testing.T) {
	exp1, exp2 := mustDate(t, "2027-03-01"), mustDate(t, "2027-04-01")
	before := time.Date(2027, 2, 28, 12, 0, 0, 0, time.UTC)
	after := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)

	makeHead := func(perm string, exp config.Date) *config.Org {
		return &config.Org{
			Name:       "acme",
			Management: config.Management{Members: config.Unmanaged, Teams: config.Unmanaged, Repositories: config.Partial},
			Repos:      map[string]config.Repo{"app": {Name: "app", Collaborators: map[string]config.Collaborator{"bob": {Login: "bob", Permission: perm, Expires: exp}}}},
		}
	}

	liveMatched := &github.Live{
		Repos: map[string]*github.Repo{"app": {ID: 10, Name: "app", Direct: map[string]github.DirectAccess{"bob": {Login: "bob", ID: 42, Permission: "push"}}}},
	}
	matchedTemp := BuildWithOptions(makeHead("push", exp1), liveMatched, BuildOptions{Now: before})
	matchedExtended := BuildWithOptions(makeHead("push", exp2), liveMatched, BuildOptions{Now: before})
	matchedPerm := BuildWithOptions(makeHead("push", config.Date{}), liveMatched, BuildOptions{Now: before})
	if len(matchedTemp.Changes) != 0 || len(matchedExtended.Changes) != 0 || len(matchedPerm.Changes) != 0 {
		t.Fatalf("expected 0 ops for matching live grant")
	}
	if matchedTemp.ReviewID() == matchedExtended.ReviewID() || matchedTemp.ReviewID() == matchedPerm.ReviewID() {
		t.Fatal("matching live grant review_id did not change when extending or removing expiry")
	}
	if len(matchedPerm.Scope.TemporaryGrants) != 0 {
		t.Fatalf("scalar plan should omit TemporaryGrants: %+v", matchedPerm.Scope.TemporaryGrants)
	}
	matchedPerm2 := BuildWithOptions(makeHead("push", config.Date{}), liveMatched, BuildOptions{Now: before})
	if matchedPerm.ReviewID() != matchedPerm2.ReviewID() {
		t.Fatal("scalar plan review_id was not deterministic")
	}

	liveEmpty := &github.Live{
		Repos:   map[string]*github.Repo{"app": {ID: 10, Name: "app", Direct: map[string]github.DirectAccess{}}},
		UserIDs: map[string]int64{"bob": 42},
	}
	planTemp := BuildWithOptions(makeHead("admin", exp1), liveEmpty, BuildOptions{Now: before})
	planPerm := BuildWithOptions(makeHead("admin", config.Date{}), liveEmpty, BuildOptions{Now: before})
	planExpired := BuildWithOptions(makeHead("admin", exp1), liveEmpty, BuildOptions{Now: after})
	if planTemp.ReviewID() == planPerm.ReviewID() || planTemp.ReviewID() == planExpired.ReviewID() {
		t.Fatal("review_id did not reflect expiry removal or expiry crossing")
	}
	zero := 0
	if err := (Limits{Changes: 10, Removals: 10, MaxAdminExposures: &zero}).Check(planTemp); err == nil {
		t.Fatal("temporary admin grant bypassed --max-admin-exposures")
	}
	if comp := ComparePlans("base.yaml", planTemp, planPerm); len(comp.Changed) != 1 {
		t.Fatalf("expected ComparePlans to flag temporary->permanent change, got %+v", comp)
	}
}
