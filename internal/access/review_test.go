package access

import "testing"

func TestReviewBindsLiveTargets(t *testing.T) {
	head, live := declared(), matching()
	delete(live.Teams["core"].Members, "ann")
	plan := Build(head, live)
	id := plan.ReviewID()
	plan.Changes[0].Text = "reworded"
	plan.EffectiveAccess.Changes[0].AfterSources[0].Label = "reworded"
	if plan.ReviewID() != id || Build(head, live).ReviewID() != id {
		t.Fatal("presentation or repeated planning changed the review ID")
	}
	for name, replace := range map[string]func(){
		"team":       func() { live.Teams["core"].ID++ },
		"repository": func() { live.Repos["app"].ID++ },
		"user":       func() { ann := live.Members["ann"]; ann.ID++; live.Members["ann"] = ann },
	} {
		replace()
		next := Build(head, live).ReviewID()
		if next == id {
			t.Errorf("replacement %s did not invalidate review", name)
		}
		id = next
	}
}

func TestAdminLimitIncludesPossiblePaths(t *testing.T) {
	plan := &Plan{EffectiveAccess: EffectiveAccess{Summary: EffectiveAccessSummary{AdminExposures: 1, PossibleAdminPaths: 1}}}
	cap := 1
	limits := Limits{MaxAdminExposures: &cap}
	if limits.Check(plan) == nil {
		t.Fatal("possible admin path bypassed the limit")
	}
	cap = 2
	if err := limits.Check(plan); err != nil {
		t.Fatal(err)
	}
}
