package access

import (
	"cmp"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/jcradock/hayward/internal/config"
)

type ChangeOrigin string

const (
	OriginIntroduced  ChangeOrigin = "introduced"
	OriginChanged     ChangeOrigin = "changed"
	OriginPreExisting ChangeOrigin = "pre_existing"
)

type ChangedOperation struct {
	Before  Change
	After   Change
	Details []string
}

type ChangedEffectiveAccess struct {
	Before EffectiveAccessChange `json:"before"`
	After  EffectiveAccessChange `json:"after"`
}

type EffectiveAccessComparisonSummary struct {
	Introduced         int `json:"introduced"`
	Changed            int `json:"changed"`
	Cancelled          int `json:"cancelled"`
	PreExisting        int `json:"pre_existing"`
	AdminExposures     int `json:"admin_exposures"`
	PossibleAdminPaths int `json:"possible_admin_paths"`
}

type EffectiveAccessComparison struct {
	Summary     EffectiveAccessComparisonSummary `json:"summary"`
	Introduced  []EffectiveAccessChange          `json:"introduced"`
	Changed     []ChangedEffectiveAccess         `json:"changed"`
	Cancelled   []EffectiveAccessChange          `json:"cancelled"`
	PreExisting []EffectiveAccessChange          `json:"pre_existing"`
	Notes       []string                         `json:"notes"`
}

type BlockedComparison struct {
	Introduced  []string `json:"introduced"`
	PreExisting []string `json:"pre_existing"`
	Resolved    []string `json:"resolved"`
}

type WarningComparison struct {
	Introduced  []string `json:"introduced"`
	PreExisting []string `json:"pre_existing"`
	Resolved    []string `json:"resolved"`
}

type TemporaryGrantChangeKind string

const (
	TemporaryGrantAdded             TemporaryGrantChangeKind = "added"
	TemporaryGrantExtended          TemporaryGrantChangeKind = "extended"
	TemporaryGrantShortened         TemporaryGrantChangeKind = "shortened"
	TemporaryGrantMadePermanent     TemporaryGrantChangeKind = "made_permanent"
	TemporaryGrantDroppedManagement TemporaryGrantChangeKind = "dropped_management"
	TemporaryGrantRevoked           TemporaryGrantChangeKind = "revoked"
)

type TemporaryGrantChange struct {
	Kind          TemporaryGrantChangeKind `json:"kind"`
	Repo          string                   `json:"repo"`
	User          string                   `json:"user"`
	UserID        int64                    `json:"user_id,omitempty"`
	BeforeExpires string                   `json:"before_expires,omitempty"`
	AfterExpires  string                   `json:"after_expires,omitempty"`
	BeforeState   string                   `json:"before_state,omitempty"`
	AfterState    string                   `json:"after_state,omitempty"`
}

type ComparisonSummary struct {
	BaseInSync            bool `json:"base_in_sync"`
	Introduced            int  `json:"introduced"`
	Changed               int  `json:"changed"`
	Cancelled             int  `json:"cancelled"`
	PreExisting           int  `json:"pre_existing"`
	Risky                 int  `json:"risky"`
	TemporaryGrantChanges int  `json:"temporary_grant_changes,omitempty"`
	BlockedIntroduced     int  `json:"blocked_introduced"`
	BlockedPreExisting    int  `json:"blocked_pre_existing"`
	BlockedResolved       int  `json:"blocked_resolved"`
}

type PlanComparison struct {
	BaseConfig         string
	BasePlan           *Plan
	HeadPlan           *Plan
	Introduced         []Change
	Changed            []ChangedOperation
	Cancelled          []Change
	PreExisting        []Change
	TemporaryGrants    []TemporaryGrantChange
	EffectiveAccess    EffectiveAccessComparison
	Warnings           WarningComparison
	Blocked            BlockedComparison
	BaseOnlyRenamed    []string
	BaseOnlyWaiting    []string
	BaseOnlyUndeclared []Finding
	Summary            ComparisonSummary
	Origins            []ChangeOrigin
	changedByHead      map[int]ChangedOperation
}

type JSONChangedOperation struct {
	Before  JSONChange `json:"before"`
	After   JSONChange `json:"after"`
	Details []string   `json:"details,omitempty"`
}

type JSONBaseComparison struct {
	BaseConfig      string                    `json:"base_config"`
	BaseReviewID    string                    `json:"base_review_id"`
	Summary         ComparisonSummary         `json:"summary"`
	Introduced      []JSONChange              `json:"introduced"`
	Changed         []JSONChangedOperation    `json:"changed"`
	Cancelled       []JSONChange              `json:"cancelled"`
	PreExisting     []JSONChange              `json:"pre_existing"`
	TemporaryGrants []TemporaryGrantChange    `json:"temporary_grants,omitempty"`
	EffectiveAccess EffectiveAccessComparison `json:"effective_access"`
	Warnings        *WarningComparison        `json:"warnings,omitempty"`
	Blocked         BlockedComparison         `json:"blocked"`
}

func ComparePlans(baseConfig string, basePlan, headPlan *Plan) *PlanComparison {
	comp := &PlanComparison{
		BaseConfig: baseConfig,
		BasePlan:   basePlan,
		HeadPlan:   headPlan,
		Origins:    make([]ChangeOrigin, len(headPlan.Changes)),
	}

	if len(basePlan.Changes) > 0 || len(headPlan.Changes) > 0 {
		baseLiveSlugs := planTeamLiveSlugs(basePlan)
		headLiveSlugs := planTeamLiveSlugs(headPlan)
		baseByTarget := make(map[string]Change, len(basePlan.Changes))
		for _, c := range basePlan.Changes {
			baseByTarget[changeTargetKey(basePlan, c, baseLiveSlugs)] = c
		}
		matchedBase := make(map[string]bool, len(basePlan.Changes))

		for i, c := range headPlan.Changes {
			key := changeTargetKey(headPlan, c, headLiveSlugs)
			baseChange, existed := baseByTarget[key]
			if !existed {
				comp.Introduced = append(comp.Introduced, c)
				comp.Origins[i] = OriginIntroduced
				continue
			}
			matchedBase[key] = true
			if changesEqual(baseChange, c) {
				comp.PreExisting = append(comp.PreExisting, c)
				comp.Origins[i] = OriginPreExisting
				continue
			}
			var details []string
			if baseChange.Op == c.Op && (c.Op == CreateTeam || c.Op == UpdateTeam) {
				details = changedTeamDetails(baseChange, c)
			}
			changed := ChangedOperation{Before: baseChange, After: c, Details: details}
			comp.Changed = append(comp.Changed, changed)
			comp.Origins[i] = OriginChanged
			if comp.changedByHead == nil {
				comp.changedByHead = map[int]ChangedOperation{}
			}
			comp.changedByHead[i] = changed
		}

		for _, c := range basePlan.Changes {
			if !matchedBase[changeTargetKey(basePlan, c, baseLiveSlugs)] {
				comp.Cancelled = append(comp.Cancelled, c)
			}
		}
	}

	comp.TemporaryGrants = compareTemporaryGrants(basePlan, headPlan)
	comp.EffectiveAccess = compareEffectiveAccess(basePlan, headPlan)
	comp.Warnings = compareWarnings(basePlan.Warnings, headPlan.Warnings)
	comp.Blocked = compareBlocked(basePlan.Blocked, headPlan.Blocked)
	comp.BaseOnlyRenamed = diffStrings(basePlan.Renamed, headPlan.Renamed)
	comp.BaseOnlyWaiting = diffStrings(basePlan.Waiting, headPlan.Waiting)
	comp.BaseOnlyUndeclared = diffFindings(basePlan.Undeclared, headPlan.Undeclared)

	risky := 0
	for _, c := range comp.Introduced {
		if Classify(c).Risky {
			risky++
		}
	}
	for _, ch := range comp.Changed {
		if Classify(ch.After).Risky {
			risky++
		}
	}
	comp.Summary = ComparisonSummary{
		BaseInSync:            basePlan.Summarize().InSync,
		Introduced:            len(comp.Introduced),
		Changed:               len(comp.Changed),
		Cancelled:             len(comp.Cancelled),
		PreExisting:           len(comp.PreExisting),
		Risky:                 risky,
		TemporaryGrantChanges: len(comp.TemporaryGrants),
		BlockedIntroduced:     len(comp.Blocked.Introduced),
		BlockedPreExisting:    len(comp.Blocked.PreExisting),
		BlockedResolved:       len(comp.Blocked.Resolved),
	}
	return comp
}

type collabStateKey struct {
	repo string
	user string
}

func classifyCollabGrantState(plan *Plan, key collabStateKey) (state, expires, repoName, userLogin string, userID int64) {
	if plan == nil {
		return "unmanaged", "", key.repo, key.user, 0
	}
	ref, managed := plan.managedRepos[key.repo]
	if !managed {
		return "unmanaged", "", key.repo, key.user, 0
	}
	repoName = firstNonEmpty(ref.name, ref.repo.Name, key.repo)
	if c, ok := ref.repo.Collaborators[key.user]; ok {
		userLogin = firstNonEmpty(c.Login, key.user)
		if c.Expires.IsSet() {
			return "temporary", c.Expires.String(), repoName, userLogin, c.ID
		}
		return "permanent", "", repoName, userLogin, c.ID
	}
	if ref.repo.RevokedCollaborators[key.user] || ref.mode == config.Authoritative {
		return "revoked", "", repoName, key.user, 0
	}
	return "unmanaged", "", repoName, key.user, 0
}

func compareTemporaryGrants(basePlan, headPlan *Plan) []TemporaryGrantChange {
	if len(basePlan.Scope.TemporaryGrants) == 0 && len(headPlan.Scope.TemporaryGrants) == 0 {
		return nil
	}
	keys := map[collabStateKey]bool{}
	for _, tg := range basePlan.Scope.TemporaryGrants {
		keys[collabStateKey{repo: tg.Repo, user: tg.User}] = true
	}
	for _, tg := range headPlan.Scope.TemporaryGrants {
		keys[collabStateKey{repo: tg.Repo, user: tg.User}] = true
	}
	var out []TemporaryGrantChange
	for k := range keys {
		bState, bExp, bRepo, bUser, bID := classifyCollabGrantState(basePlan, k)
		hState, hExp, hRepo, hUser, hID := classifyCollabGrantState(headPlan, k)
		if bState == "temporary" && hState == "temporary" && bExp == hExp {
			continue
		}
		repoName := firstNonEmpty(hRepo, bRepo, k.repo)
		userLogin := firstNonEmpty(hUser, bUser, k.user)
		userID := hID
		if userID == 0 {
			userID = bID
		}
		ch := TemporaryGrantChange{
			Repo:          repoName,
			User:          userLogin,
			UserID:        userID,
			BeforeExpires: bExp,
			AfterExpires:  hExp,
			BeforeState:   bState,
			AfterState:    hState,
		}
		switch {
		case bState == "temporary" && hState == "temporary":
			if hExp > bExp {
				ch.Kind = TemporaryGrantExtended
			} else {
				ch.Kind = TemporaryGrantShortened
			}
		case hState == "temporary":
			ch.Kind = TemporaryGrantAdded
		case hState == "permanent":
			ch.Kind = TemporaryGrantMadePermanent
		case hState == "revoked":
			ch.Kind = TemporaryGrantRevoked
		default:
			ch.Kind = TemporaryGrantDroppedManagement
		}
		out = append(out, ch)
	}
	slices.SortFunc(out, func(a, b TemporaryGrantChange) int {
		return cmp.Or(
			strings.Compare(config.Key(a.Repo), config.Key(b.Repo)),
			strings.Compare(config.Key(a.User), config.Key(b.User)),
			strings.Compare(string(a.Kind), string(b.Kind)),
		)
	})
	return out
}

func diffStrings(base, head []string) []string {
	if len(base) == 0 {
		return nil
	}
	headSet := make(map[string]bool, len(head))
	for _, item := range head {
		headSet[item] = true
	}
	var only []string
	for _, item := range base {
		if !headSet[item] {
			only = append(only, item)
		}
	}
	return only
}

func diffFindings(base, head []Finding) []Finding {
	if len(base) == 0 {
		return nil
	}
	headSet := make(map[Finding]bool, len(head))
	for _, item := range head {
		headSet[item] = true
	}
	var only []Finding
	for _, item := range base {
		if !headSet[item] {
			only = append(only, item)
		}
	}
	return only
}

func planTeamLiveSlugs(plan *Plan) map[string]string {
	var liveSlugs map[string]string
	for _, c := range plan.Changes {
		if c.Op == UpdateTeam && c.FromTeam != "" {
			if liveSlugs == nil {
				liveSlugs = map[string]string{}
			}
			liveSlugs[c.Team] = c.FromTeam
		}
	}
	return liveSlugs
}

func teamIdentityKey(plan *Plan, teamSlug string, liveSlugs map[string]string) string {
	liveSlug := teamSlug
	if s, ok := liveSlugs[teamSlug]; ok {
		liveSlug = s
	}
	if plan != nil {
		if id := plan.identities["team:"+liveSlug]; id > 0 {
			return fmt.Sprintf("id:%d", id)
		}
		if id := plan.identities["team:"+teamSlug]; id > 0 {
			return fmt.Sprintf("id:%d", id)
		}
	}
	return "slug:" + liveSlug
}

func changeTargetKey(plan *Plan, c Change, liveSlugs map[string]string) string {
	switch c.Op {
	case CreateTeam:
		return "team:slug:" + c.Team
	case UpdateTeam, DeleteTeam:
		return "team:" + teamIdentityKey(plan, c.Team, liveSlugs)
	case RemoveMember:
		if c.InvitationID != 0 {
			return fmt.Sprintf("org_invitation:%s:%d", config.Key(c.User), c.InvitationID)
		}
		return "member:" + config.Key(c.User)
	case ConvertMember, SetMemberRole, Invite:
		return "member:" + config.Key(c.User)
	case SetTeamMember, RemoveTeamMember:
		return "team_member:" + teamIdentityKey(plan, c.Team, liveSlugs) + ":" + config.Key(c.User)
	case AddTeamRole, RemoveTeamRole:
		return "team_role:" + teamIdentityKey(plan, c.Team, liveSlugs) + ":" + c.Permission
	case AddUserRole, RemoveUserRole:
		return "user_role:" + config.Key(c.User) + ":" + c.Permission
	case SetTeamRepo, RemoveTeamRepo:
		return "team_repo:" + teamIdentityKey(plan, c.Team, liveSlugs) + ":" + config.Key(c.Repo)
	case SetCollaborator, RemoveCollaborator:
		return "collaborator:" + config.Key(c.Repo) + ":" + config.Key(c.User)
	case CancelRepoInvitation:
		return fmt.Sprintf("repo_invitation:%s:%s:%d", config.Key(c.Repo), config.Key(c.User), c.InvitationID)
	default:
		return fmt.Sprintf("other:%s:%s", c.Op.String(), c.Text)
	}
}

func changesEqual(a, b Change) bool {
	if a.Op != b.Op ||
		a.Removal != b.Removal ||
		a.Team != b.Team ||
		a.FromTeam != b.FromTeam ||
		config.Key(a.User) != config.Key(b.User) ||
		a.UserID != b.UserID ||
		config.Key(a.Repo) != config.Key(b.Repo) ||
		a.Permission != b.Permission ||
		a.Expires != b.Expires ||
		a.InvitationID != b.InvitationID ||
		!slices.Equal(a.Teams, b.Teams) {
		return false
	}
	if a.Op == CreateTeam || a.Op == UpdateTeam {
		return a.Settings.Name == b.Settings.Name &&
			a.Settings.Description == b.Settings.Description &&
			a.Settings.Privacy == b.Settings.Privacy &&
			a.Settings.Notifications == b.Settings.Notifications &&
			a.Settings.Parent == b.Settings.Parent
	}
	if a.Op == RemoveCollaborator {
		return strings.EqualFold(a.Text, b.Text)
	}
	return true
}

func changedTeamDetails(before, after Change) []string {
	var diffs []string
	if before.Team != after.Team {
		diffs = append(diffs, fmt.Sprintf("slug %s -> %s", before.Team, after.Team))
	} else if before.FromTeam != after.FromTeam {
		diffs = append(diffs, fmt.Sprintf("from_team %s -> %s", displayTeamParent(before.FromTeam), displayTeamParent(after.FromTeam)))
	}
	return append(diffs, changedTeamSettings(before.Settings, after.Settings)...)
}

func changedTeamSettings(before, after config.Team) []string {
	var diffs []string
	if before.Name != after.Name {
		diffs = append(diffs, fmt.Sprintf("name %q -> %q", before.Name, after.Name))
	}
	if before.Privacy != after.Privacy {
		diffs = append(diffs, fmt.Sprintf("privacy %s -> %s", before.Privacy, after.Privacy))
	}
	if before.Description != after.Description {
		diffs = append(diffs, "description")
	}
	if before.Notifications != after.Notifications {
		diffs = append(diffs, fmt.Sprintf("notifications %s -> %s", before.Notifications, after.Notifications))
	}
	if before.Parent != after.Parent {
		diffs = append(diffs, fmt.Sprintf("parent %s -> %s", displayTeamParent(before.Parent), displayTeamParent(after.Parent)))
	}
	return diffs
}

func displayTeamParent(parent string) string {
	if parent == "" {
		return "none"
	}
	return parent
}

type effectiveAccessKey struct {
	user    string
	repo    string
	pending bool
}

func compareEffectiveAccess(basePlan, headPlan *Plan) EffectiveAccessComparison {
	baseEA, headEA := basePlan.EffectiveAccess, headPlan.EffectiveAccess
	if len(baseEA.Changes) == 0 && len(headEA.Changes) == 0 {
		return EffectiveAccessComparison{Notes: slices.Clone(headEA.Notes)}
	}
	baseChanges, headChanges := alignCompactedBaseline(basePlan, headPlan)
	baseByKey := make(map[effectiveAccessKey]EffectiveAccessChange, len(baseChanges))
	for _, ch := range baseChanges {
		baseByKey[effectiveAccessKey{config.Key(ch.User), config.Key(ch.Repo), ch.Pending}] = ch
	}
	matched := make(map[effectiveAccessKey]bool, len(baseChanges))

	var introduced, cancelled, preExisting []EffectiveAccessChange
	var changed []ChangedEffectiveAccess

	for _, ch := range headChanges {
		k := effectiveAccessKey{config.Key(ch.User), config.Key(ch.Repo), ch.Pending}
		baseCh, existed := baseByKey[k]
		if !existed {
			introduced = append(introduced, ch)
			continue
		}
		matched[k] = true
		if effectiveAccessEqual(baseCh, ch) {
			preExisting = append(preExisting, ch)
			continue
		}
		changed = append(changed, ChangedEffectiveAccess{Before: baseCh, After: ch})
	}
	for _, ch := range baseChanges {
		k := effectiveAccessKey{config.Key(ch.User), config.Key(ch.Repo), ch.Pending}
		if !matched[k] {
			cancelled = append(cancelled, ch)
		}
	}

	var introducedCount, changedCount, cancelledCount, preExistingCount int
	adminExposures, possibleAdminPaths := 0, 0
	for _, ch := range introduced {
		w := effectiveChangeWeight(ch)
		introducedCount += w
		if ch.AdminExposure {
			adminExposures += w
		}
		if ch.PossibleAdminExposure {
			possibleAdminPaths += w
		}
	}
	for _, ch := range changed {
		w := effectiveChangeWeight(ch.After)
		changedCount += w
		if ch.After.AdminExposure {
			adminExposures += w
		}
		if ch.After.PossibleAdminExposure {
			possibleAdminPaths += w
		}
	}
	for _, ch := range cancelled {
		cancelledCount += effectiveChangeWeight(ch)
	}
	for _, ch := range preExisting {
		preExistingCount += effectiveChangeWeight(ch)
	}

	notes := slices.Clone(headEA.Notes)
	if len(cancelled) > 0 {
		for _, note := range baseEA.Notes {
			if !slices.Contains(notes, note) {
				notes = append(notes, note)
			}
		}
	}

	return EffectiveAccessComparison{
		Summary: EffectiveAccessComparisonSummary{
			Introduced:         introducedCount,
			Changed:            changedCount,
			Cancelled:          cancelledCount,
			PreExisting:        preExistingCount,
			AdminExposures:     adminExposures,
			PossibleAdminPaths: possibleAdminPaths,
		},
		Introduced:  introduced,
		Changed:     changed,
		Cancelled:   cancelled,
		PreExisting: preExisting,
		Notes:       notes,
	}
}

func alignCompactedBaseline(basePlan, headPlan *Plan) ([]EffectiveAccessChange, []EffectiveAccessChange) {
	baseChanges, headChanges := basePlan.EffectiveAccess.Changes, headPlan.EffectiveAccess.Changes
	baseCompact := compactBaselineUsers(baseChanges)
	headCompact := compactBaselineUsers(headChanges)
	if len(baseCompact) == 0 && len(headCompact) == 0 {
		return baseChanges, headChanges
	}
	repoKeys := planIdentityRepos(headPlan.identities, basePlan.identities)
	if len(repoKeys) == 0 {
		return baseChanges, headChanges
	}
	if len(headCompact) > 0 {
		baseChanges = compactMatchingUsers(baseChanges, headCompact, repoKeys)
	}
	if len(baseCompact) > 0 {
		headChanges = compactMatchingUsers(headChanges, baseCompact, repoKeys)
	}
	return baseChanges, headChanges
}

type userPendingKey struct {
	user    string
	pending bool
}

func compactBaselineUsers(changes []EffectiveAccessChange) map[userPendingKey]bool {
	var out map[userPendingKey]bool
	for _, ch := range changes {
		if ch.Repo == "" && ch.RepoCount > 0 {
			if out == nil {
				out = map[userPendingKey]bool{}
			}
			out[userPendingKey{config.Key(ch.User), ch.Pending}] = true
		}
	}
	return out
}

func planIdentityRepos(mapsList ...map[string]int64) []string {
	seen := map[string]bool{}
	for _, ids := range mapsList {
		for k := range ids {
			if rk, ok := strings.CutPrefix(k, "repo:"); ok && rk != "" {
				seen[rk] = true
			}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for rk := range seen {
		out = append(out, rk)
	}
	slices.Sort(out)
	return out
}

func isBaselineOnlyRow(ch EffectiveAccessChange) bool {
	if ch.Repo == "" {
		return false
	}
	if ch.Pending {
		return ch.Direction == AccessGain && len(ch.BeforeSources) == 0 && len(ch.AfterSources) == 1 && ch.AfterSources[0].Kind == "org_base"
	}
	return ch.Direction == AccessLoss && len(ch.AfterSources) == 0 && len(ch.BeforeSources) == 1 && ch.BeforeSources[0].Kind == "org_base"
}

func compactMatchingUsers(changes []EffectiveAccessChange, targets map[userPendingKey]bool, allRepoKeys []string) []EffectiveAccessChange {
	covered := map[userPendingKey]map[string]bool{}
	template := map[userPendingKey]EffectiveAccessChange{}
	for _, ch := range changes {
		k := userPendingKey{config.Key(ch.User), ch.Pending}
		if !targets[k] || !isBaselineOnlyRow(ch) {
			continue
		}
		if covered[k] == nil {
			covered[k] = map[string]bool{}
			template[k] = ch
		}
		covered[k][config.Key(ch.Repo)] = true
	}
	if len(covered) == 0 {
		return changes
	}
	out := make([]EffectiveAccessChange, 0, len(changes))
	for _, ch := range changes {
		k := userPendingKey{config.Key(ch.User), ch.Pending}
		if covered[k] != nil && isBaselineOnlyRow(ch) {
			continue
		}
		out = append(out, ch)
	}
	for k, repos := range covered {
		ch := template[k]
		ch.Repo = ""
		ch.RepoCount = len(repos)
		var excl []string
		for _, rk := range allRepoKeys {
			if !repos[rk] {
				excl = append(excl, rk)
			}
		}
		ch.ExcludedRepos = excl
		out = append(out, ch)
	}
	sortEffectiveChanges(out)
	return out
}

func effectiveAccessEqual(a, b EffectiveAccessChange) bool {
	return a.RepoCount == b.RepoCount &&
		slices.Equal(canonicalKeys(a.ExcludedRepos), canonicalKeys(b.ExcludedRepos)) &&
		a.Direction == b.Direction &&
		a.Before == b.Before &&
		a.After == b.After &&
		a.Pending == b.Pending &&
		a.AdminExposure == b.AdminExposure &&
		a.PossibleAdminExposure == b.PossibleAdminExposure &&
		a.Certainty == b.Certainty &&
		slices.Equal(a.Uncertainties, b.Uncertainties) &&
		accessSourcesEqual(a.BeforeSources, b.BeforeSources) &&
		accessSourcesEqual(a.AfterSources, b.AfterSources)
}

func accessSourcesEqual(a, b []AccessSource) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Kind != b[i].Kind || a[i].Team != b[i].Team || a[i].GrantTeam != b[i].GrantTeam || !slices.Equal(a[i].Path, b[i].Path) {
			return false
		}
	}
	return true
}

func compareStringSlices(base, head []string) (introduced, preExisting, resolved []string) {
	if len(base) == 0 && len(head) == 0 {
		return nil, nil, nil
	}
	baseSet := make(map[string]bool, len(base))
	for _, item := range base {
		baseSet[item] = true
	}
	headSet := make(map[string]bool, len(head))
	for _, item := range head {
		headSet[item] = true
		if baseSet[item] {
			preExisting = append(preExisting, item)
		} else {
			introduced = append(introduced, item)
		}
	}
	for _, item := range base {
		if !headSet[item] {
			resolved = append(resolved, item)
		}
	}
	return introduced, preExisting, resolved
}

func compareBlocked(baseBlocked, headBlocked []string) BlockedComparison {
	introduced, preExisting, resolved := compareStringSlices(baseBlocked, headBlocked)
	return BlockedComparison{
		Introduced:  introduced,
		PreExisting: preExisting,
		Resolved:    resolved,
	}
}

func compareWarnings(baseWarnings, headWarnings []string) WarningComparison {
	introduced, preExisting, resolved := compareStringSlices(baseWarnings, headWarnings)
	return WarningComparison{
		Introduced:  introduced,
		PreExisting: preExisting,
		Resolved:    resolved,
	}
}

func (c *PlanComparison) ToJSON() *JSONBaseComparison {
	if c == nil {
		return nil
	}
	introduced := make([]JSONChange, 0, len(c.Introduced))
	for _, ch := range c.Introduced {
		introduced = append(introduced, toJSONChange(ch, ""))
	}
	changed := make([]JSONChangedOperation, 0, len(c.Changed))
	for _, ch := range c.Changed {
		changed = append(changed, JSONChangedOperation{
			Before:  toJSONChange(ch.Before, ""),
			After:   toJSONChange(ch.After, ""),
			Details: slices.Clone(ch.Details),
		})
	}
	cancelled := make([]JSONChange, 0, len(c.Cancelled))
	for _, ch := range c.Cancelled {
		cancelled = append(cancelled, toJSONChange(ch, ""))
	}
	preExisting := make([]JSONChange, 0, len(c.PreExisting))
	for _, ch := range c.PreExisting {
		preExisting = append(preExisting, toJSONChange(ch, ""))
	}

	eaChanged := make([]ChangedEffectiveAccess, len(c.EffectiveAccess.Changed))
	for i, ch := range c.EffectiveAccess.Changed {
		eaChanged[i] = ChangedEffectiveAccess{
			Before: normalizeEffectiveChange(ch.Before),
			After:  normalizeEffectiveChange(ch.After),
		}
	}

	var warnings *WarningComparison
	if len(c.Warnings.Introduced) > 0 || len(c.Warnings.PreExisting) > 0 || len(c.Warnings.Resolved) > 0 {
		warnings = &WarningComparison{
			Introduced:  nonNilSlice(c.Warnings.Introduced),
			PreExisting: nonNilSlice(c.Warnings.PreExisting),
			Resolved:    nonNilSlice(c.Warnings.Resolved),
		}
	}

	var tempGrants []TemporaryGrantChange
	if len(c.TemporaryGrants) > 0 {
		tempGrants = slices.Clone(c.TemporaryGrants)
	}

	return &JSONBaseComparison{
		BaseConfig:      c.BaseConfig,
		BaseReviewID:    c.BasePlan.ReviewID(),
		Summary:         c.Summary,
		Introduced:      introduced,
		Changed:         changed,
		Cancelled:       cancelled,
		PreExisting:     preExisting,
		TemporaryGrants: tempGrants,
		EffectiveAccess: EffectiveAccessComparison{
			Summary:     c.EffectiveAccess.Summary,
			Introduced:  normalizeEffectiveChanges(c.EffectiveAccess.Introduced),
			Changed:     eaChanged,
			Cancelled:   normalizeEffectiveChanges(c.EffectiveAccess.Cancelled),
			PreExisting: normalizeEffectiveChanges(c.EffectiveAccess.PreExisting),
			Notes:       nonNilSlice(c.EffectiveAccess.Notes),
		},
		Warnings: warnings,
		Blocked: BlockedComparison{
			Introduced:  nonNilSlice(c.Blocked.Introduced),
			PreExisting: nonNilSlice(c.Blocked.PreExisting),
			Resolved:    nonNilSlice(c.Blocked.Resolved),
		},
	}
}

func normalizeEffectiveChange(ch EffectiveAccessChange) EffectiveAccessChange {
	if len(ch.ExcludedRepos) > 0 {
		ch.ExcludedRepos = nonNilSlice(ch.ExcludedRepos)
	}
	ch.BeforeSources = nonNilSlice(ch.BeforeSources)
	ch.AfterSources = nonNilSlice(ch.AfterSources)
	ch.Uncertainties = nonNilSlice(ch.Uncertainties)
	return ch
}

func normalizeEffectiveChanges(in []EffectiveAccessChange) []EffectiveAccessChange {
	out := make([]EffectiveAccessChange, len(in))
	for i, ch := range in {
		out[i] = normalizeEffectiveChange(ch)
	}
	return out
}

func RenderComparisonWithOptions(w io.Writer, comp *PlanComparison, opts RenderOptions) {
	c := opts.Color
	head := comp.HeadPlan
	headSummary := head.summarize(classifyPreview)
	baseSummary := comp.BasePlan.summarize(classifyPreview)

	fmt.Fprintf(w, "%s %s\n", paint(c, ansiBold, head.Org), paint(c, ansiDim, fmt.Sprintf("(comparing against %s)", comp.BaseConfig)))
	if head.DefaultRepoPermission != "" && head.DefaultRepoPermission != "none" {
		baseColor := ansiDim
		if head.DefaultRepoPermission == "admin" {
			baseColor = ansiBoldRed
		}
		fmt.Fprintf(w, "%s\n", paint(c, baseColor, fmt.Sprintf("Organisation base permission: %s (active members)", head.DefaultRepoPermission)))
	}

	if headSummary.InSync && baseSummary.InSync && len(comp.TemporaryGrants) == 0 {
		fmt.Fprintf(w, "\n%s\n", paint(c, ansiGreen, "GitHub matches both the base and proposed configurations."))
		return
	}

	var proposed []Change
	var proposedIndices []int
	for i, ch := range head.Changes {
		if comp.Origins[i] == OriginIntroduced || comp.Origins[i] == OriginChanged {
			proposed = append(proposed, ch)
			proposedIndices = append(proposedIndices, i)
		}
	}

	hasBaseOnlyFindings := len(comp.BaseOnlyRenamed) > 0 || len(comp.BaseOnlyWaiting) > 0 || len(comp.BaseOnlyUndeclared) > 0
	if len(proposed) > 0 {
		renderChangesWithDetail(w, "PROPOSED CONFIG CHANGES", proposed, summarizeChanges(proposed, classifyPreview), "", c, func(i int) string {
			changed, ok := comp.changedByHead[proposedIndices[i]]
			if !ok {
				return ""
			}
			if changed.Before.Text != changed.After.Text || len(changed.Details) == 0 {
				return fmt.Sprintf("replaces base plan: %s", changed.Before.Text)
			}
			return fmt.Sprintf("base plan differed: %s", strings.Join(changed.Details, ", "))
		})
	} else if len(comp.Cancelled) == 0 && len(comp.Blocked.Introduced) == 0 && len(comp.Blocked.Resolved) == 0 && !hasBaseOnlyFindings && len(comp.TemporaryGrants) == 0 {
		fmt.Fprintf(w, "\n%s\n", paint(c, ansiDim, "No changes introduced by the proposed configuration."))
	}

	renderTemporaryGrantChanges(w, comp.TemporaryGrants, c)

	if len(comp.Cancelled) > 0 {
		cancelled := make([]string, len(comp.Cancelled))
		for i, ch := range comp.Cancelled {
			cancelled[i] = ch.Text
		}
		renderFindingGroup(w, "CANCELLED FROM BASE PLAN", "~", ansiCyan, cancelled, "", c)
	}

	if len(comp.PreExisting) > 0 {
		renderChanges(w, "PRE-EXISTING DRIFT", comp.PreExisting, summarizeChanges(comp.PreExisting, classifyPreview), "", c)
	}

	if headSummary.TotalChanges > 0 {
		if err := opts.Limits.Check(head); err != nil {
			msg := fmt.Sprintf("Apply will stop before making any changes. %v", err)
			fmt.Fprintf(w, "  %s\n", paint(c, ansiBoldRed, msg))
		}
	}

	renderComparisonEffectiveAccess(w, comp, opts)
	renderFindingGroup(w, "BLOCKED BY PROPOSED CONFIG", "x", ansiBoldRed, comp.Blocked.Introduced, "", c)
	renderFindingGroup(w, "BLOCKED (PRE-EXISTING)", "x", ansiBoldRed, comp.Blocked.PreExisting, "", c)
	renderFindingGroup(w, "BLOCKERS RESOLVED FROM BASE PLAN", "+", ansiGreen, comp.Blocked.Resolved, "", c)
	renderFindingGroup(w, "WARNING (PROPOSED CONFIG)", "!", ansiYellow, comp.Warnings.Introduced, "", c)
	renderFindingGroup(w, "WARNING (PRE-EXISTING)", "!", ansiYellow, comp.Warnings.PreExisting, "", c)
	renderFindingGroup(w, "WARNINGS CLEARED FROM BASE PLAN", "+", ansiGreen, comp.Warnings.Resolved, "", c)
	renderFindingGroup(w, "RENAMED RESOLVED FROM BASE PLAN", ">", ansiCyan, comp.BaseOnlyRenamed, "", c)
	renderFindingGroup(w, "WAITING CLEARED FROM BASE PLAN", "~", ansiYellow, comp.BaseOnlyWaiting, "", c)
	renderUndeclaredFindings(w, "UNDECLARED CLEARED FROM BASE PLAN", comp.BaseOnlyUndeclared, opts, "")
	renderPlanFindings(w, &Plan{Renamed: head.Renamed, Waiting: head.Waiting, Undeclared: head.Undeclared}, opts, "")

	if headSummary.InSync {
		fmt.Fprintf(w, "\n%s\n", paint(c, ansiGreen, "GitHub matches the proposed configuration."))
	}

	renderComparisonSummary(w, comp, headSummary, c)
}

func renderTemporaryGrantChanges(w io.Writer, changes []TemporaryGrantChange, c bool) {
	if len(changes) == 0 {
		return
	}
	fmt.Fprintf(w, "\n%s\n", paint(c, ansiBold, fmt.Sprintf("TEMPORARY GRANT EXPIRY CHANGES (%d)", len(changes))))
	for _, ch := range changes {
		var sign, code, line string
		switch ch.Kind {
		case TemporaryGrantAdded:
			sign, code = "+", ansiGreen
			switch ch.BeforeState {
			case "permanent":
				line = fmt.Sprintf("%s: %s expires %s (was permanent)", ch.Repo, ch.User, ch.AfterExpires)
			case "revoked":
				line = fmt.Sprintf("%s: %s expires %s (was revoked)", ch.Repo, ch.User, ch.AfterExpires)
			default:
				line = fmt.Sprintf("%s: %s expires %s (newly managed)", ch.Repo, ch.User, ch.AfterExpires)
			}
		case TemporaryGrantExtended:
			sign, code = "!", ansiYellow
			line = fmt.Sprintf("%s: %s expiry extended %s -> %s", ch.Repo, ch.User, ch.BeforeExpires, ch.AfterExpires)
		case TemporaryGrantShortened:
			sign, code = "~", ansiCyan
			line = fmt.Sprintf("%s: %s expiry shortened %s -> %s", ch.Repo, ch.User, ch.BeforeExpires, ch.AfterExpires)
		case TemporaryGrantMadePermanent:
			sign, code = "!", ansiBoldRed
			line = fmt.Sprintf("%s: %s expiry removed (was %s; now permanent)", ch.Repo, ch.User, ch.BeforeExpires)
		case TemporaryGrantDroppedManagement:
			sign, code = "!", ansiYellow
			line = fmt.Sprintf("%s: %s expiry removed (was %s; management dropped, existing access preserved)", ch.Repo, ch.User, ch.BeforeExpires)
		case TemporaryGrantRevoked:
			sign, code = "-", ansiRed
			line = fmt.Sprintf("%s: %s temporary grant revoked (was %s)", ch.Repo, ch.User, ch.BeforeExpires)
		}
		fmt.Fprintf(w, "  %s %s\n", paint(c, code, sign), line)
	}
}

func summarizeChanges(changes []Change, classify func(Change) Classification) Summary {
	p := &Plan{Changes: changes}
	return p.summarize(classify)
}

func renderComparisonEffectiveAccess(w io.Writer, comp *PlanComparison, opts RenderOptions) {
	ea := comp.EffectiveAccess
	proposed := make([]EffectiveAccessChange, 0, len(ea.Introduced)+len(ea.Changed))
	proposed = append(proposed, ea.Introduced...)
	for _, ch := range ea.Changed {
		proposed = append(proposed, ch.After)
	}
	sortEffectiveChanges(proposed)

	renderedAny := false
	for _, block := range []struct {
		title   string
		changes []EffectiveAccessChange
	}{
		{"EFFECTIVE ACCESS (PROPOSED CONFIG)", proposed},
		{"EFFECTIVE ACCESS CANCELLED FROM BASE PLAN", ea.Cancelled},
		{"EFFECTIVE ACCESS (PRE-EXISTING DRIFT)", ea.PreExisting},
	} {
		if len(block.changes) > 0 {
			renderEffectiveAccessChanges(w, block.title, summarizeEffectiveAccess(block.changes), block.changes, opts)
			renderedAny = true
		}
	}
	if !renderedAny && len(ea.Notes) > 0 {
		fmt.Fprintf(w, "\n%s\n", paint(opts.Color, ansiBold, "EFFECTIVE ACCESS"))
		renderedAny = true
	}
	if renderedAny {
		for _, note := range ea.Notes {
			fmt.Fprintf(w, "  %s %s\n", paint(opts.Color, ansiDim, "Note:"), paint(opts.Color, ansiDim, note))
		}
	}
}

func renderComparisonSummary(w io.Writer, comp *PlanComparison, headSummary Summary, color bool) {
	cs := comp.Summary
	fmt.Fprintf(w, "\n%s\n", paint(color, ansiBold, "SUMMARY"))

	proposedLine := fmt.Sprintf("%d introduced, %d changed, %d cancelled", cs.Introduced, cs.Changed, cs.Cancelled)
	if cs.Risky > 0 {
		proposedLine += "; " + paint(color, ansiBoldRed, fmt.Sprintf("%d risky", cs.Risky))
	}
	fmt.Fprintf(w, "  Proposed config: %s\n", proposedLine)
	if cs.TemporaryGrantChanges > 0 {
		fmt.Fprintf(w, "  Temporary grant expiry: %s\n", plural(cs.TemporaryGrantChanges, "change", "changes"))
	}

	preRisky := 0
	for _, ch := range comp.PreExisting {
		if Classify(ch).Risky {
			preRisky++
		}
	}
	preLine := plural(cs.PreExisting, "change", "changes")
	if preRisky > 0 {
		preLine += " (" + paint(color, ansiBoldRed, fmt.Sprintf("%d risky", preRisky)) + ")"
	}
	fmt.Fprintf(w, "  Pre-existing drift: %s\n", preLine)
	fmt.Fprintf(w, "  Full plan: %d total (%s)\n", headSummary.TotalChanges, formatChangeBreakdown(headSummary, color))

	var baseOnly []string
	if len(comp.BaseOnlyRenamed) > 0 {
		baseOnly = append(baseOnly, paint(color, ansiCyan, fmt.Sprintf("%d renamed", len(comp.BaseOnlyRenamed))))
	}
	if len(comp.BaseOnlyWaiting) > 0 {
		baseOnly = append(baseOnly, paint(color, ansiYellow, fmt.Sprintf("%d waiting", len(comp.BaseOnlyWaiting))))
	}
	if len(comp.BaseOnlyUndeclared) > 0 {
		baseOnly = append(baseOnly, paint(color, ansiMagenta, fmt.Sprintf("%d undeclared", len(comp.BaseOnlyUndeclared))))
	}
	if len(baseOnly) > 0 {
		fmt.Fprintf(w, "  Base-only findings: %s\n", strings.Join(baseOnly, ", "))
	}

	var extraOther []string
	if cs.BlockedResolved > 0 {
		extraOther = append(extraOther, paint(color, ansiGreen, fmt.Sprintf("%d resolved", cs.BlockedResolved)))
	}
	renderSummaryTail(w, headSummary, comp.HeadPlan.EffectiveAccess.Summary, extraOther, color)
}
