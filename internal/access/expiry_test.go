package access

import (
	"bytes"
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

func TestOrgInvitationCancelDoesNotSuppressDirectRevocation(t *testing.T) {
	exp := mustDate(t, "2027-03-01")
	now := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	head := &config.Org{
		Name:       "acme",
		Management: config.Management{Members: config.Authoritative, Teams: config.Unmanaged, Repositories: config.Partial},
		Members:    map[string]config.Member{"alice": {Login: "alice", ID: 1, Role: "admin", Admin: true}},
		Repos: map[string]config.Repo{
			"app": {
				Name:                 "app",
				Collaborators:        map[string]config.Collaborator{"bob": {Login: "bob", Permission: "push", Expires: exp}},
				RevokedCollaborators: map[string]bool{"carol": true},
			},
		},
	}
	live := &github.Live{
		Members: map[string]github.Member{
			"alice": {Login: "alice", ID: 1, Admin: true},
			"dave":  {Login: "dave", ID: 4},
		},
		Invitations: []github.Invitation{
			{ID: 101, Login: "bob", Role: "direct_member"},
			{ID: 102, Login: "carol", Role: "direct_member"},
		},
		Repos: map[string]*github.Repo{
			"app": {
				ID:   10,
				Name: "app",
				Direct: map[string]github.DirectAccess{
					"bob":   {Login: "bob", ID: 2, Permission: "push"},
					"carol": {Login: "carol", ID: 3, Permission: "pull"},
					"dave":  {Login: "dave", ID: 4, Permission: "pull"},
				},
			},
		},
	}
	head.Repos["app"].RevokedCollaborators["dave"] = true
	plan := BuildWithOptions(head, live, BuildOptions{Now: now})
	if len(plan.Blocked) != 0 {
		t.Fatalf("unexpected blockers: %v", plan.Blocked)
	}
	var got []string
	for _, c := range plan.Changes {
		got = append(got, c.Op.String()+":"+c.User)
	}
	for _, want := range []string{"remove_member:bob", "remove_member:carol", "remove_member:dave", "remove_collaborator:bob", "remove_collaborator:carol"} {
		if !strings.Contains(strings.Join(got, ","), want) {
			t.Fatalf("missing %s in %v", want, got)
		}
	}
	if strings.Contains(strings.Join(got, ","), "remove_collaborator:dave") {
		t.Fatalf("active member removal should not emit redundant remove_collaborator: %v", got)
	}
}

func TestTemporaryCollaboratorIDResolutionSafetyAndOffboarding(t *testing.T) {
	exp := mustDate(t, "2027-03-01")
	before := time.Date(2027, 2, 28, 12, 0, 0, 0, time.UTC)
	after := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)

	head := &config.Org{
		Name:       "acme",
		Management: config.Management{Members: config.Unmanaged, Teams: config.Unmanaged, Repositories: config.Partial},
		Repos: map[string]config.Repo{
			"app": {
				Name: "app",
				Collaborators: map[string]config.Collaborator{
					"bob":   {Login: "bob", ID: 42, Permission: "push", Expires: exp},
					"carol": {Login: "carol", ID: 43, Permission: "pull", Expires: exp},
				},
			},
		},
	}
	live := &github.Live{
		Repos: map[string]*github.Repo{
			"app": {
				ID:   10,
				Name: "app",
				Direct: map[string]github.DirectAccess{
					"robert":    {Login: "robert", ID: 42, Permission: "push"},
					"unrelated": {Login: "unrelated", ID: 99, Permission: "pull"},
				},
			},
		},
		RepoInvitations: map[string][]github.RepoInvitation{
			"app": {
				{ID: 71, Login: "caroline", UserID: 43, Permission: "pull", CreatedAt: time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)},
				{ID: 72, Login: "extra", UserID: 100, Permission: "push", CreatedAt: time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)},
			},
		},
	}

	planBefore := BuildWithOptions(head, live, BuildOptions{Now: before})
	if len(planBefore.Blocked) != 0 || len(planBefore.Changes) != 0 || len(planBefore.Renamed) != 2 || len(planBefore.Waiting) != 1 || !strings.Contains(planBefore.Waiting[0], "caroline") {
		t.Fatalf("before expiry renamed ID-bound grants: changes=%+v blocked=%v renamed=%v waiting=%v", planBefore.Changes, planBefore.Blocked, planBefore.Renamed, planBefore.Waiting)
	}
	planNoID := BuildWithOptions(&config.Org{
		Name:       "acme",
		Management: head.Management,
		Repos: map[string]config.Repo{
			"app": {Name: "app", Collaborators: map[string]config.Collaborator{"robert": {Login: "robert", Permission: "push", Expires: exp}, "caroline": {Login: "caroline", Permission: "pull", Expires: exp}}},
		},
	}, live, BuildOptions{Now: before})
	if planBefore.ReviewID() == planNoID.ReviewID() {
		t.Fatal("binding id did not change review_id")
	}

	planAfter := BuildWithOptions(head, live, BuildOptions{Now: after})
	if len(planAfter.Blocked) != 0 || len(planAfter.Changes) != 2 {
		t.Fatalf("after expiry expected renamed direct revocation + invite cancel: changes=%+v blocked=%v", planAfter.Changes, planAfter.Blocked)
	}
	if planAfter.Changes[0].Op != RemoveCollaborator || planAfter.Changes[0].User != "robert" || planAfter.Changes[0].UserID != 42 {
		t.Fatalf("unexpected direct revocation: %+v", planAfter.Changes[0])
	}
	if planAfter.Changes[1].Op != CancelRepoInvitation || planAfter.Changes[1].User != "caroline" || planAfter.Changes[1].UserID != 43 {
		t.Fatalf("unexpected invite cancel: %+v", planAfter.Changes[1])
	}

	auditActive := AuditUserAt(head, live, "bob", before)
	auditExpired := AuditUserAt(head, live, "bob", after)
	if auditActive.User != "robert" || !auditActive.DeclaredInConfig || auditExpired.DeclaredInConfig {
		t.Fatalf("audit ID-bound rename tracking failed: active=%+v expired=%+v", auditActive, auditExpired)
	}

	bobHead := &config.Org{
		Name:       "acme",
		Management: config.Management{Members: config.Unmanaged, Teams: config.Unmanaged, Repositories: config.Partial},
		Repos:      map[string]config.Repo{"app": {Name: "app", Collaborators: map[string]config.Collaborator{"bob": {Login: "bob", ID: 42, Permission: "push", Expires: exp}}}},
	}
	aliasHead := &config.Org{
		Name:       "acme",
		Management: config.Management{Members: config.Unmanaged, Teams: config.Unmanaged, Repositories: config.Partial},
		Repos:      map[string]config.Repo{"app": {Name: "app", Collaborators: map[string]config.Collaborator{"bob": {Login: "bob", ID: 42, Permission: "push", Expires: exp}, "robert": {Login: "robert", Permission: "pull"}}}},
	}
	for name, tc := range map[string]struct {
		head *config.Org
		live *github.Live
		now  time.Time
	}{
		"reclaimed active login": {
			bobHead, &github.Live{Repos: map[string]*github.Repo{"app": {ID: 10, Name: "app", Direct: map[string]github.DirectAccess{}}}, UserIDs: map[string]int64{"bob": 99}}, before,
		},
		"missing user id before write": {
			bobHead, &github.Live{Repos: map[string]*github.Repo{"app": {ID: 10, Name: "app", Direct: map[string]github.DirectAccess{}}}, UserIDs: map[string]int64{}}, before,
		},
		"reclaimed login on expired direct": {
			bobHead, &github.Live{Repos: map[string]*github.Repo{"app": {ID: 10, Name: "app", Direct: map[string]github.DirectAccess{"bob": {Login: "bob", ID: 99, Permission: "push"}}}}}, after,
		},
		"member id 42 but direct id 2 on same login": {
			bobHead, &github.Live{Members: map[string]github.Member{"bob": {Login: "bob", ID: 42}}, Repos: map[string]*github.Repo{"app": {ID: 10, Name: "app", Direct: map[string]github.DirectAccess{"bob": {Login: "bob", ID: 2, Permission: "push"}}}}}, after,
		},
		"member id 42 but direct id 2 on renamed target": {
			bobHead, &github.Live{Members: map[string]github.Member{"robert": {Login: "robert", ID: 42}}, Repos: map[string]*github.Repo{"app": {ID: 10, Name: "app", Direct: map[string]github.DirectAccess{"robert": {Login: "robert", ID: 2, Permission: "push"}}}}}, after,
		},
		"member id 42 but missing invitee id on renamed target": {
			bobHead, &github.Live{Members: map[string]github.Member{"robert": {Login: "robert", ID: 42}}, Repos: map[string]*github.Repo{"app": {ID: 10, Name: "app", Direct: map[string]github.DirectAccess{}}}, RepoInvitations: map[string][]github.RepoInvitation{"app": {{ID: 71, Login: "robert", Permission: "push"}}}}, after,
		},
		"missing live id on expired partial repo": {
			bobHead, &github.Live{Repos: map[string]*github.Repo{"app": {ID: 10, Name: "app", Direct: map[string]github.DirectAccess{"robert": {Login: "robert", Permission: "push"}}}}}, after,
		},
		"renamed alias collision": {
			aliasHead, &github.Live{Repos: map[string]*github.Repo{"app": {ID: 10, Name: "app", Direct: map[string]github.DirectAccess{"robert": {Login: "robert", ID: 42, Permission: "push"}}}}}, after,
		},
	} {
		p := BuildWithOptions(tc.head, tc.live, BuildOptions{Now: tc.now})
		if len(p.Blocked) == 0 || len(p.Changes) != 0 {
			t.Errorf("%s: expected blocker with 0 changes, got changes=%+v blocked=%v", name, p.Changes, p.Blocked)
		}
	}

	convHead := &config.Org{
		Name:       "acme",
		Management: config.Management{Members: config.Authoritative, Teams: config.Unmanaged, Repositories: config.Partial},
		Members:    map[string]config.Member{"alice": {Login: "alice", ID: 1, Role: "admin", Admin: true}},
		Repos:      map[string]config.Repo{"app": {Name: "app", Collaborators: map[string]config.Collaborator{"bob": {Login: "bob", ID: 42, Permission: "push", Expires: exp}}}},
	}
	convLive := &github.Live{
		Members: map[string]github.Member{"alice": {Login: "alice", ID: 1, Admin: true}, "robert": {Login: "robert", ID: 42}},
		Repos:   map[string]*github.Repo{"app": {ID: 10, Name: "app", Direct: map[string]github.DirectAccess{"robert": {Login: "robert", ID: 42, Permission: "push"}}}},
	}
	convPlan := BuildWithOptions(convHead, convLive, BuildOptions{Now: before})
	if len(convPlan.Changes) != 1 || convPlan.Changes[0].Op != ConvertMember || convPlan.Changes[0].User != "robert" {
		t.Fatalf("renamed active ID-bound member should convert robert: %+v", convPlan.Changes)
	}
	postConv := &github.Live{
		Members:         map[string]github.Member{"alice": {Login: "alice", ID: 1, Admin: true}},
		Repos:           map[string]*github.Repo{"app": {ID: 10, Name: "app", Direct: map[string]github.DirectAccess{"robert": {Login: "robert", ID: 42, Permission: "push"}}}},
		RepoInvitations: map[string][]github.RepoInvitation{"app": {}},
	}
	if v, err := VerifyPostApply(convHead, convPlan, postConv, BuildOptions{Now: before}, true); err != nil || !v.OK {
		t.Fatalf("renamed active ID-bound converted member should pass offboarding: err=%v v=%+v", err, v)
	}
	if v, err := VerifyPostApply(convHead, convPlan, postConv, BuildOptions{Now: after}, true); err == nil || v.OK || len(v.Offboarding[0].Violations) == 0 {
		t.Fatalf("expired ID-bound grant must fail offboarding: err=%v v=%+v", err, v)
	}
}

func TestBaseComparisonTemporaryGrantExpiryChanges(t *testing.T) {
	exp1, exp2 := mustDate(t, "2027-03-01"), mustDate(t, "2027-06-01")
	now := time.Date(2027, 2, 28, 12, 0, 0, 0, time.UTC)

	live := &github.Live{
		Repos: map[string]*github.Repo{
			"app": {
				ID:   10,
				Name: "app",
				Direct: map[string]github.DirectAccess{
					"bob":   {Login: "bob", ID: 42, Permission: "push"},
					"carol": {Login: "carol", ID: 43, Permission: "pull"},
					"dave":  {Login: "dave", ID: 44, Permission: "pull"},
					"eve":   {Login: "eve", ID: 45, Permission: "pull"},
				},
			},
		},
	}
	baseOrg := &config.Org{
		Name:       "acme",
		Management: config.Management{Repositories: config.Partial},
		Repos: map[string]config.Repo{
			"app": {
				Name: "app",
				Collaborators: map[string]config.Collaborator{
					"bob":   {Login: "bob", ID: 42, Permission: "push", Expires: exp1},
					"carol": {Login: "carol", Permission: "pull", Expires: exp1},
					"dave":  {Login: "dave", Permission: "pull", Expires: exp1},
					"eve":   {Login: "eve", Permission: "pull"},
				},
			},
		},
	}
	headOrg := &config.Org{
		Name:       "acme",
		Management: config.Management{Repositories: config.Partial},
		Repos: map[string]config.Repo{
			"app": {
				Name: "app",
				Collaborators: map[string]config.Collaborator{
					"bob":   {Login: "bob", Permission: "push"},
					"carol": {Login: "carol", Permission: "pull", Expires: exp2},
					"eve":   {Login: "eve", Permission: "pull", Expires: exp1},
				},
			},
		},
	}

	basePlan := BuildWithOptions(baseOrg, live, BuildOptions{Now: now})
	headPlan := BuildWithOptions(headOrg, live, BuildOptions{Now: now})
	comp := ComparePlans("base.yaml", basePlan, headPlan)
	if len(headPlan.Changes) != 0 || comp.Summary.Introduced != 0 || comp.Summary.TemporaryGrantChanges != 4 {
		t.Fatalf("expected 0 writes and 4 expiry changes, got changes=%d summary=%+v", len(headPlan.Changes), comp.Summary)
	}
	wantKinds := map[string]TemporaryGrantChangeKind{
		"bob":   TemporaryGrantMadePermanent,
		"carol": TemporaryGrantExtended,
		"dave":  TemporaryGrantDroppedManagement,
		"eve":   TemporaryGrantAdded,
	}
	for _, ch := range comp.TemporaryGrants {
		if wantKinds[ch.User] != ch.Kind {
			t.Errorf("%s: got kind %q, want %q (%+v)", ch.User, ch.Kind, wantKinds[ch.User], ch)
		}
	}
	var text bytes.Buffer
	RenderComparisonWithOptions(&text, comp, RenderOptions{})
	out := text.String()
	for _, want := range []string{
		"TEMPORARY GRANT EXPIRY CHANGES (4)",
		"app: bob expiry removed (was 2027-03-01; now permanent)",
		"app: carol expiry extended 2027-03-01 -> 2027-06-01",
		"app: dave expiry removed (was 2027-03-01; management dropped, existing access preserved)",
		"app: eve expires 2027-03-01 (was permanent)",
		"Temporary grant expiry: 4 changes",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("comparison text missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "GitHub matches both the base and proposed configurations.") {
		t.Fatalf("zero-op expiry change was hidden by both-in-sync message:\n%s", out)
	}
	if jsonComp := comp.ToJSON(); len(jsonComp.TemporaryGrants) != 4 || jsonComp.Summary.TemporaryGrantChanges != 4 {
		t.Fatalf("unexpected JSON base comparison: %+v", jsonComp)
	}

	mixedBase := &config.Org{
		Name:       "acme",
		Management: config.Management{Teams: config.Partial, Repositories: config.Partial},
		Teams:      map[string]config.Team{},
		Repos: map[string]config.Repo{
			"app": {
				Name: "app",
				Collaborators: map[string]config.Collaborator{
					"bob":   {Login: "bob", Permission: "push", Expires: exp2},
					"carol": {Login: "carol", Permission: "pull", Expires: exp2},
					"dave":  {Login: "dave", Permission: "pull", Expires: exp1},
				},
			},
		},
	}
	mixedHead := &config.Org{
		Name:       "acme",
		Management: config.Management{Teams: config.Partial, Repositories: config.Partial},
		Teams:      map[string]config.Team{"ops": {Name: "Ops"}},
		Repos: map[string]config.Repo{
			"app": {
				Name:                 "app",
				Collaborators:        map[string]config.Collaborator{"bob": {Login: "bob", Permission: "push"}, "carol": {Login: "carol", Permission: "pull", Expires: exp1}},
				RevokedCollaborators: map[string]bool{"dave": true},
			},
		},
	}
	mixedComp := ComparePlans("base.yaml", BuildWithOptions(mixedBase, live, BuildOptions{Now: now}), BuildWithOptions(mixedHead, live, BuildOptions{Now: now}))
	if mixedComp.Summary.Introduced != 2 || mixedComp.Summary.TemporaryGrantChanges != 3 {
		t.Fatalf("mixed plan summary mismatch: %+v", mixedComp.Summary)
	}
	text.Reset()
	RenderComparisonWithOptions(&text, mixedComp, RenderOptions{})
	mixedOut := text.String()
	for _, want := range []string{
		"PROPOSED CONFIG CHANGES",
		"create team ops",
		"TEMPORARY GRANT EXPIRY CHANGES (3)",
		"app: bob expiry removed (was 2027-06-01; now permanent)",
		"app: carol expiry shortened 2027-06-01 -> 2027-03-01",
		"app: dave temporary grant revoked (was 2027-03-01)",
	} {
		if !strings.Contains(mixedOut, want) {
			t.Errorf("mixed comparison missing %q:\n%s", want, mixedOut)
		}
	}
}
