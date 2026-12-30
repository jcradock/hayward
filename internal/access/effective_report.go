package access

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/jcradock/hayward/internal/config"
)

func directionBetween(before, after evaluatedAccess) AccessDirection {
	switch {
	case before.perm == "":
		return AccessGain
	case after.perm == "":
		return AccessLoss
	case before.incomparable || after.incomparable || config.Rank(before.perm) < 0 || config.Rank(after.perm) < 0:
		return AccessChange
	case config.Rank(after.perm) > config.Rank(before.perm):
		return AccessUpgrade
	default:
		return AccessDowngrade
	}
}

func compareEffective(login, repo string, before, after evaluatedAccess, memberBefore, memberAfter, touched, basePermKnown bool) (EffectiveAccessChange, bool) {
	if after.uncertainAfter {
		if !touched && before.perm == after.uncertainBound {
			return EffectiveAccessChange{}, false
		}
		return EffectiveAccessChange{
			User: login, Repo: repo, Direction: AccessChange,
			Before: before.perm, After: after.perm,
			AdminExposure:         after.perm == "admin" && before.perm != "admin",
			PossibleAdminExposure: after.perm != "admin" && before.perm != "admin" && after.uncertainBound == "admin",
			Certainty:             CertaintyKnownPath,
			BeforeSources:         before.sources, AfterSources: after.sources,
			Uncertainties: collectUncertainties(AccessChange, before, after, memberBefore, memberAfter, basePermKnown),
		}, true
	}
	if before.perm == "" && after.perm == "" {
		return EffectiveAccessChange{}, false
	}
	if before.perm == after.perm {
		if !touched {
			return EffectiveAccessChange{}, false
		}
		unc := collectUncertainties(AccessRetained, before, after, memberBefore, memberAfter, basePermKnown)
		certainty := CertaintyDefinite
		if len(unc) > 0 {
			certainty = CertaintyKnownPath
		}
		return EffectiveAccessChange{
			User: login, Repo: repo, Direction: AccessRetained,
			Before: before.perm, After: after.perm, Certainty: certainty,
			BeforeSources: before.sources, AfterSources: after.sources, Uncertainties: unc,
		}, true
	}
	dir := directionBetween(before, after)
	unc := collectUncertainties(dir, before, after, memberBefore, memberAfter, basePermKnown)
	certainty := CertaintyDefinite
	if dir == AccessChange || len(unc) > 0 {
		certainty = CertaintyKnownPath
	}
	return EffectiveAccessChange{
		User: login, Repo: repo, Direction: dir,
		Before: before.perm, After: after.perm,
		AdminExposure: after.perm == "admin" && before.perm != "admin",
		Certainty:     certainty,
		BeforeSources: before.sources, AfterSources: after.sources, Uncertainties: unc,
	}, true
}

func comparePending(login, repo string, activeAfter, ifAccepted evaluatedAccess, memberBefore, basePermKnown, pendingOrgMember bool) (EffectiveAccessChange, bool) {
	if ifAccepted.uncertainAfter {
		if activeAfter.perm != "" && permCovers(activeAfter.perm, ifAccepted.uncertainBound) {
			return EffectiveAccessChange{}, false
		}
		if activeAfter.uncertainAfter && activeAfter.perm == ifAccepted.perm && activeAfter.uncertainBound == ifAccepted.uncertainBound && len(activeAfter.sources) == len(ifAccepted.sources) {
			return EffectiveAccessChange{}, false
		}
		unc := collectUncertainties(AccessChange, activeAfter, ifAccepted, memberBefore, false, basePermKnown)
		if pendingOrgMember && !basePermKnown && ifAccepted.perm != "admin" && !slices.Contains(unc, "org_base_permission") {
			unc = append(unc, "org_base_permission")
		}
		unc = append(unc, "pending_invitation")
		slices.Sort(unc)
		return EffectiveAccessChange{
			User: login, Repo: repo, Direction: AccessChange,
			Before: activeAfter.perm, After: ifAccepted.perm, Pending: true,
			AdminExposure:         ifAccepted.perm == "admin" && activeAfter.perm != "admin",
			PossibleAdminExposure: ifAccepted.perm != "admin" && activeAfter.perm != "admin" && activeAfter.uncertainBound != "admin" && ifAccepted.uncertainBound == "admin",
			Certainty:             CertaintyPending,
			BeforeSources:         activeAfter.sources, AfterSources: ifAccepted.sources, Uncertainties: unc,
		}, true
	}
	if ifAccepted.perm == "" || (activeAfter.perm != "" && permCovers(activeAfter.perm, ifAccepted.perm)) {
		return EffectiveAccessChange{}, false
	}
	dir := directionBetween(activeAfter, ifAccepted)
	if dir == AccessDowngrade || dir == AccessLoss {
		return EffectiveAccessChange{}, false
	}
	unc := collectUncertainties(dir, activeAfter, ifAccepted, memberBefore, false, basePermKnown)
	if pendingOrgMember && !basePermKnown && ifAccepted.perm != "admin" && !slices.Contains(unc, "org_base_permission") {
		unc = append(unc, "org_base_permission")
	}
	unc = append(unc, "pending_invitation")
	slices.Sort(unc)
	return EffectiveAccessChange{
		User: login, Repo: repo, Direction: dir,
		Before: activeAfter.perm, After: ifAccepted.perm, Pending: true,
		AdminExposure: ifAccepted.perm == "admin" && activeAfter.perm != "admin",
		Certainty:     CertaintyPending,
		BeforeSources: activeAfter.sources, AfterSources: ifAccepted.sources, Uncertainties: unc,
	}, true
}

func collectUncertainties(dir AccessDirection, before, after evaluatedAccess, memberBefore, memberAfter, basePermKnown bool) []string {
	unc := map[string]bool{}
	switch dir {
	case AccessGain, AccessUpgrade:
		if memberBefore {
			if !basePermKnown {
				unc["org_base_permission"] = true
			}
			unc["org_roles"] = true
		}
		if before.perm == "" && after.perm == "pull" {
			unc["repo_visibility"] = true
		}
	case AccessDowngrade, AccessLoss:
		if memberAfter {
			if !basePermKnown {
				unc["org_base_permission"] = true
			}
			unc["org_roles"] = true
		}
		if after.perm == "" {
			unc["repo_visibility"] = true
		}
	case AccessChange:
		if memberBefore || memberAfter {
			if !basePermKnown {
				unc["org_base_permission"] = true
			}
			unc["org_roles"] = true
		}
		if after.perm == "" && (before.perm != "" || after.uncertainBound == "pull") {
			unc["repo_visibility"] = true
		}
	}
	if before.hasOverall || after.hasOverall {
		unc["ambiguous_direct_access"] = true
	}
	if after.hasMasked {
		unc["masked_team_grant"] = true
	}
	if before.hasCustom || after.hasCustom || (before.perm != "" && config.Rank(before.perm) < 0) || (after.perm != "" && config.Rank(after.perm) < 0) {
		unc["custom_role"] = true
	}
	if len(unc) == 0 {
		return nil
	}
	return slices.Sorted(maps.Keys(unc))
}

func sortEffectiveChanges(changes []EffectiveAccessChange) {
	slices.SortFunc(changes, func(a, b EffectiveAccessChange) int {
		pA, pB := 0, 0
		if a.Pending {
			pA = 1
		}
		if b.Pending {
			pB = 1
		}
		cA, cB := 0, 0
		if a.Repo == "" && a.RepoCount > 0 {
			cA = 1
		}
		if b.Repo == "" && b.RepoCount > 0 {
			cB = 1
		}
		return cmp.Or(
			cmp.Compare(effectivePriority(a), effectivePriority(b)),
			cmp.Compare(config.Rank(b.After), config.Rank(a.After)),
			cmp.Compare(config.Rank(b.Before), config.Rank(a.Before)),
			strings.Compare(config.Key(a.User), config.Key(b.User)),
			strings.Compare(a.User, b.User),
			cmp.Compare(cA, cB),
			strings.Compare(config.Key(a.Repo), config.Key(b.Repo)),
			strings.Compare(a.Repo, b.Repo),
			cmp.Compare(b.RepoCount, a.RepoCount),
			cmp.Compare(pA, pB),
		)
	})
}

func effectivePriority(c EffectiveAccessChange) int {
	if c.AdminExposure {
		switch c.Certainty {
		case CertaintyDefinite:
			return 0
		case CertaintyKnownPath:
			return 1
		case CertaintyPending:
			return 2
		}
	}
	if c.PossibleAdminExposure {
		if c.Pending {
			return 4
		}
		return 3
	}
	switch c.Direction {
	case AccessGain, AccessUpgrade:
		if c.Pending {
			return 6
		}
		return 5
	case AccessChange:
		return 7
	case AccessDowngrade, AccessLoss:
		return 8
	case AccessRetained:
		return 9
	default:
		return 10
	}
}

func effectiveChangeWeight(c EffectiveAccessChange) int {
	return max(c.RepoCount, 1)
}

func summarizeEffectiveAccess(changes []EffectiveAccessChange) EffectiveAccessSummary {
	var s EffectiveAccessSummary
	people, repos := map[string]bool{}, map[string]bool{}
	var compactRows []EffectiveAccessChange
	for _, c := range changes {
		people[config.Key(c.User)] = true
		weight := effectiveChangeWeight(c)
		s.Total += weight
		if c.Repo != "" {
			repos[config.Key(c.Repo)] = true
		} else if c.RepoCount > 0 {
			compactRows = append(compactRows, c)
		}
		switch c.Direction {
		case AccessGain:
			s.Gains += weight
		case AccessUpgrade:
			s.Upgrades += weight
		case AccessDowngrade:
			s.Downgrades += weight
		case AccessLoss:
			s.Losses += weight
		case AccessRetained:
			s.Retained += weight
		case AccessChange:
			s.Changes += weight
		}
		if c.Pending {
			s.Pending += weight
		}
		if c.AdminExposure {
			s.AdminExposures += weight
			switch c.Certainty {
			case CertaintyDefinite:
				s.DefiniteAdminEscalations += weight
			case CertaintyKnownPath:
				s.KnownAdminPaths += weight
			case CertaintyPending:
				s.PendingAdminPaths += weight
			}
		}
		if c.PossibleAdminExposure {
			s.PossibleAdminPaths += weight
		}
	}
	s.People = len(people)
	s.Repositories = countAffectedRepos(repos, compactRows)
	return s
}

func countAffectedRepos(explicit map[string]bool, compact []EffectiveAccessChange) int {
	if len(compact) == 0 {
		return len(explicit)
	}
	totalBase := 0
	var smallestExcluded []string
	hasFullCoverage := false
	for _, c := range compact {
		baseCount := c.RepoCount + len(c.ExcludedRepos)
		if baseCount > totalBase {
			totalBase = baseCount
		}
		if len(c.ExcludedRepos) == 0 {
			hasFullCoverage = true
		} else if smallestExcluded == nil || len(c.ExcludedRepos) < len(smallestExcluded) {
			smallestExcluded = c.ExcludedRepos
		}
	}
	if hasFullCoverage {
		return max(totalBase, len(explicit))
	}
	excludedSets := make([]map[string]bool, len(compact))
	for i, c := range compact {
		m := make(map[string]bool, len(c.ExcludedRepos))
		for _, r := range c.ExcludedRepos {
			m[config.Key(r)] = true
		}
		excludedSets[i] = m
	}
	unaffected := 0
	for _, r := range smallestExcluded {
		rk := config.Key(r)
		if explicit[rk] {
			continue
		}
		excludedEverywhere := true
		for _, set := range excludedSets {
			if !set[rk] {
				excludedEverywhere = false
				break
			}
		}
		if excludedEverywhere {
			unaffected++
		}
	}
	return max(totalBase-unaffected, len(explicit))
}

func buildEffectiveNotes(changes []EffectiveAccessChange, orgRoles []string, basePermKnown, pendingMemberInvite, compactedBaseline bool) []string {
	seen := map[string]bool{}
	for _, c := range changes {
		for _, u := range c.Uncertainties {
			seen[u] = true
		}
	}
	var notes, unobserved []string
	if seen["org_base_permission"] {
		unobserved = append(unobserved, "organisation base permissions")
	}
	if seen["org_roles"] {
		unobserved = append(unobserved, "organisation roles")
	}
	if seen["repo_visibility"] {
		unobserved = append(unobserved, "repository visibility")
	}
	if len(unobserved) > 0 {
		observed := "direct, team, and owner grants"
		if basePermKnown {
			observed = "direct, team, owner, and organisation base grants"
		}
		notes = append(notes, fmt.Sprintf("Projected from observed %s; %s are not observed.", observed, joinList(unobserved)))
	} else if !basePermKnown && pendingMemberInvite {
		notes = append(notes, "Organisation base permissions are not observed, so invited members may receive baseline repository access upon acceptance.")
	}
	if compactedBaseline {
		notes = append(notes, "Baseline-only organisation repository access is summarised per person for large plans; explicit repository exceptions are listed individually.")
	}
	if seen["masked_team_grant"] {
		notes = append(notes, "Surviving child teams without an explicit repository update may retain direct grants that were previously masked by an ancestor's permission.")
	}
	if seen["ambiguous_direct_access"] {
		notes = append(notes, "Some repositories only report overall collaborator permissions (permissionSources unavailable), so exact direct access levels could not be verified.")
	}
	if seen["custom_role"] {
		notes = append(notes, "Custom repository roles cannot be ranked against standard roles, so net privilege direction is uncertain.")
	}
	if len(orgRoles) > 0 {
		notes = append(notes, fmt.Sprintf("Organisation role changes are planned (%s); Hayward does not read organisation role definitions, so their repository impact is not projected.", strings.Join(orgRoles, ", ")))
	}
	return notes
}

func joinList(items []string) string {
	switch len(items) {
	case 0:
		return ""
	case 1:
		return items[0]
	case 2:
		return items[0] + " and " + items[1]
	default:
		return strings.Join(items[:len(items)-1], ", ") + ", and " + items[len(items)-1]
	}
}
