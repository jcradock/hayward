package access

import (
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/jcradock/hayward/internal/config"
	"github.com/jcradock/hayward/internal/github"
)

type OffboardingEntry struct {
	Action string `json:"action"`
	UserAudit
	Enforced     bool     `json:"enforced,omitempty"`
	OK           *bool    `json:"ok,omitempty"`
	Violations   []string `json:"violations,omitempty"`
	Unverifiable []string `json:"unverifiable,omitempty"`
}

type Verification struct {
	Attempted           bool
	OnlyInvites         bool
	OffboardingEnforced bool
	OK                  bool
	Error               string
	Plan                *Plan
	Offboarding         []OffboardingEntry
	Notes               []string
}

type JSONVerification struct {
	Attempted             bool               `json:"attempted"`
	OffboardingEnforced   bool               `json:"offboarding_enforced,omitempty"`
	OK                    bool               `json:"ok"`
	Error                 string             `json:"error,omitempty"`
	DefaultRepoPermission string             `json:"default_repository_permission,omitempty"`
	Summary               JSONSummary        `json:"summary"`
	Changes               []JSONChange       `json:"changes"`
	Warnings              []string           `json:"warnings,omitempty"`
	Blocked               []string           `json:"blocked"`
	Renamed               []string           `json:"renamed"`
	Waiting               []string           `json:"waiting"`
	Undeclared            []JSONFinding      `json:"undeclared"`
	Offboarding           []OffboardingEntry `json:"offboarding"`
	Notes                 []string           `json:"notes"`
}

func HasOffboardingTargets(plan *Plan) bool {
	if plan == nil {
		return false
	}
	for _, c := range plan.Changes {
		if c.Op == ConvertMember || c.Op == RemoveMember {
			return true
		}
	}
	return false
}

func SkippedVerification(ok bool, err error) *Verification {
	v := &Verification{OK: ok, Offboarding: []OffboardingEntry{}, Notes: []string{}}
	if err != nil {
		v.Error = err.Error()
	}
	return v
}

func FailedVerificationRead(err error) (*Verification, error) {
	v := &Verification{
		Attempted:   true,
		OK:          false,
		Error:       err.Error(),
		Offboarding: []OffboardingEntry{},
		Notes:       []string{"Applied changes were not rolled back and no further writes were made."},
	}
	return v, fmt.Errorf("post-apply verification failed: %w", err)
}

func VerifyPostApply(head *config.Org, appliedPlan *Plan, postLive *github.Live, buildOpts BuildOptions, enforce bool) (*Verification, error) {
	now := buildOpts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	buildOpts.Now = now
	verifyPlan := BuildWithOptions(head, postLive, buildOpts)
	offboarding := buildOffboarding(head, appliedPlan, postLive, now)

	var violationsCount, unverifiableCount int
	if enforce && len(offboarding) > 0 {
		allowedByUser := allowedRetainedDirectGrants(head, appliedPlan, postLive, offboarding, now)
		for i := range offboarding {
			enforceOffboardingEntry(&offboarding[i], allowedByUser[config.Key(offboarding[i].User)])
			violationsCount += len(offboarding[i].Violations)
			unverifiableCount += len(offboarding[i].Unverifiable)
		}
	}

	v := &Verification{
		Attempted:           true,
		OnlyInvites:         buildOpts.OnlyInvites,
		OffboardingEnforced: enforce,
		Plan:                verifyPlan,
		Offboarding:         offboarding,
	}
	var problems []string
	if n := len(verifyPlan.Changes); n > 0 {
		problems = append(problems, plural(n, "remaining change", "remaining changes"))
	}
	if n := len(verifyPlan.Blocked); n > 0 {
		problems = append(problems, plural(n, "blocker", "blockers"))
	}
	if violationsCount > 0 {
		problems = append(problems, plural(violationsCount, "offboarding violation", "offboarding violations"))
	}
	if unverifiableCount > 0 {
		problems = append(problems, plural(unverifiableCount, "unverifiable offboarding outcome", "unverifiable offboarding outcomes"))
	}
	if len(problems) > 0 {
		err := fmt.Errorf("post-apply verification found %s", strings.Join(problems, " and "))
		v.Error = err.Error()
		v.Notes = []string{"No further writes were made."}
		return v, err
	}
	v.OK = true
	return v, nil
}

func allowedRetainedDirectGrants(head *config.Org, appliedPlan *Plan, postLive *github.Live, entries []OffboardingEntry, now time.Time) map[string]map[string]string {
	allowed := map[string]map[string]string{}
	if head == nil || head.Management.Repositories == config.Unmanaged {
		return allowed
	}
	userIDByKey := map[string]int64{}
	keyByID := map[int64]string{}
	for _, e := range entries {
		allowed[config.Key(e.User)] = map[string]string{}
	}
	recordID := func(uk string, id int64) {
		if id == 0 || allowed[uk] == nil {
			return
		}
		userIDByKey[uk] = id
		keyByID[id] = uk
	}
	if appliedPlan != nil {
		for _, c := range appliedPlan.Changes {
			if (c.Op == ConvertMember || c.Op == RemoveMember) && c.UserID != 0 {
				recordID(config.Key(c.User), c.UserID)
			}
		}
	}
	if postLive != nil {
		for _, m := range postLive.Members {
			recordID(config.Key(m.Login), m.ID)
		}
		for _, repo := range postLive.Repos {
			for _, d := range repo.Direct {
				recordID(config.Key(d.Login), d.ID)
			}
		}
		for _, invs := range postLive.RepoInvitations {
			for _, inv := range invs {
				if inv.Login != "" {
					recordID(config.Key(inv.Login), inv.UserID)
				}
			}
		}
	}
	for repoKey, repo := range head.Repos {
		if head.RepoManagement(repo) == config.Unmanaged {
			continue
		}
		rk := config.Key(repoKey)
		if postLive != nil && postLive.RepoAliases[rk] != "" {
			rk = postLive.RepoAliases[rk]
		}
		for userKey, collab := range repo.Collaborators {
			if collab.ExpiredAt(now) {
				continue
			}
			uk := config.Key(userKey)
			if collab.ID != 0 {
				if matched, ok := keyByID[collab.ID]; ok {
					uk = matched
				} else if id := userIDByKey[uk]; id == 0 || id != collab.ID {
					continue
				}
			}
			if grants := allowed[uk]; grants != nil {
				grants[rk] = collab.Permission
			}
		}
	}
	return allowed
}

func enforceOffboardingEntry(e *OffboardingEntry, allowed map[string]string) {
	e.Enforced = true
	var violations, unverifiable []string

	if e.ActiveMember {
		violations = append(violations, fmt.Sprintf("still an active organisation member (%s)", e.OrgRole))
		if e.BasePermission != "" {
			violations = append(violations, fmt.Sprintf("retains organisation base permission (%s)", e.BasePermission))
		}
	}
	if (e.ActiveMember || e.PendingOrgInvitation != nil) && slices.Contains(e.Unknowns, "org_base_permission") {
		unverifiable = append(unverifiable, "organisation base permission was not observed")
	}
	for _, team := range e.Teams {
		violations = append(violations, fmt.Sprintf("still a member of team %s (%s)", team.Slug, team.Role))
	}
	for _, role := range e.OrgRoles {
		violations = append(violations, fmt.Sprintf("still holds organisation role %s", role))
	}
	if e.PendingOrgInvitation != nil {
		violations = append(violations, fmt.Sprintf("has pending organisation invitation (%s)", formatOrgInviteRole(e.PendingOrgInvitation.Role)))
	}

	checkGrant := func(kind, repo, permission string) {
		want, ok := allowed[config.Key(repo)]
		switch {
		case !ok:
			violations = append(violations, fmt.Sprintf("unexpected %s on %s (%s)", kind, repo, permission))
		case permission == want:
		case config.Rank(permission) < 0 || config.Rank(want) < 0:
			unverifiable = append(unverifiable, fmt.Sprintf("cannot compare %s on %s (%s) with allowed %s", kind, repo, permission, want))
		case config.Rank(permission) > config.Rank(want):
			violations = append(violations, fmt.Sprintf("%s on %s (%s) exceeds allowed %s", kind, repo, permission, want))
		}
	}
	for _, repo := range e.Repositories {
		checkGrant("access", repo.Repo, repo.Permission)
		if slices.Contains(repo.Uncertainties, "ambiguous_direct_access") {
			unverifiable = append(unverifiable, fmt.Sprintf("cannot verify direct permission on %s", repo.Repo))
		}
	}
	for _, inv := range e.PendingRepoInvitations {
		checkGrant("pending repository invitation", inv.Repo, inv.Permission)
	}

	if e.UncheckedRepos > 0 {
		unverifiable = append(unverifiable, fmt.Sprintf("pending repository invitations were not checked on %s", plural(e.UncheckedRepos, "active repository", "active repositories")))
	}
	if e.EmailOnlyInvitations > 0 {
		unverifiable = append(unverifiable, fmt.Sprintf("cannot rule out %s without a GitHub login", plural(e.EmailOnlyInvitations, "email-only invitation", "email-only invitations")))
	}

	e.Violations = violations
	e.Unverifiable = unverifiable
	ok := len(violations) == 0 && len(unverifiable) == 0
	e.OK = &ok
}

func buildOffboarding(head *config.Org, appliedPlan *Plan, postLive *github.Live, now time.Time) []OffboardingEntry {
	type target struct{ login, action string }
	seen := map[string]target{}
	byID := map[int64]string{}
	for _, c := range appliedPlan.Changes {
		var action string
		switch c.Op {
		case ConvertMember:
			action = "converted"
		case RemoveMember:
			if c.InvitationID != 0 {
				action = "invitation_cancelled"
			} else {
				action = "removed"
			}
		default:
			continue
		}
		if key := config.Key(c.User); key != "" {
			seen[key] = target{c.User, action}
			if c.UserID != 0 {
				byID[c.UserID] = key
			}
		}
	}
	if len(seen) == 0 {
		return []OffboardingEntry{}
	}
	trackLogin := func(id int64, login string) {
		if key, ok := byID[id]; ok && config.Key(login) != key {
			seen[key] = target{login, seen[key].action}
		}
	}
	for _, m := range postLive.Members {
		trackLogin(m.ID, m.Login)
	}
	for _, repo := range postLive.Repos {
		for _, d := range repo.Direct {
			trackLogin(d.ID, d.Login)
		}
	}
	ctx := newAuditContext(head, postLive, now)
	out := make([]OffboardingEntry, 0, len(seen))
	for _, key := range slices.Sorted(maps.Keys(seen)) {
		t := seen[key]
		out = append(out, OffboardingEntry{Action: t.action, UserAudit: ctx.auditUser(t.login)})
	}
	return out
}

func (v *Verification) ToJSON() *JSONVerification {
	if v == nil {
		return nil
	}
	out := &JSONVerification{
		Attempted:           v.Attempted,
		OffboardingEnforced: v.OffboardingEnforced,
		OK:                  v.OK,
		Error:               v.Error,
		Changes:             []JSONChange{},
		Blocked:             []string{},
		Renamed:             []string{},
		Waiting:             []string{},
		Undeclared:          []JSONFinding{},
		Offboarding:         nonNilSlice(v.Offboarding),
		Notes:               nonNilSlice(v.Notes),
	}
	if v.Plan != nil {
		rep := BuildJSONReport(v.Plan, JSONOptions{}, nil, nil)
		out.DefaultRepoPermission = rep.DefaultRepoPermission
		out.Summary = rep.Summary
		out.Changes = rep.Changes
		out.Warnings = rep.Warnings
		out.Blocked = rep.Blocked
		out.Renamed = rep.Renamed
		out.Waiting = rep.Waiting
		out.Undeclared = rep.Undeclared
	}
	return out
}

func RenderVerification(w io.Writer, v *Verification, opts RenderOptions) {
	if v == nil || !v.Attempted {
		return
	}
	c := opts.Color
	fmt.Fprintf(w, "\n%s\n", paint(c, ansiBold, "VERIFY"))
	if v.Plan == nil {
		fmt.Fprintf(w, "  %s post-apply verification failed: %s\n", paint(c, ansiBoldRed, "x"), v.Error)
		for _, note := range v.Notes {
			fmt.Fprintf(w, "  %s %s\n", paint(c, ansiDim, "Note:"), paint(c, ansiDim, note))
		}
		return
	}

	if v.OK {
		status := "Verified: GitHub matches the managed configuration"
		if v.OnlyInvites {
			status = "Verified: no outstanding organisation invitations to send"
		}
		var details []string
		if len(v.Plan.Waiting) > 0 {
			details = append(details, fmt.Sprintf("%d waiting", len(v.Plan.Waiting)))
		}
		if len(v.Plan.Undeclared) > 0 {
			details = append(details, fmt.Sprintf("%d undeclared", len(v.Plan.Undeclared)))
		}
		if len(v.Plan.Renamed) > 0 {
			details = append(details, fmt.Sprintf("%d renamed", len(v.Plan.Renamed)))
		}
		if len(details) > 0 {
			status += " (" + strings.Join(details, ", ") + ")"
		}
		fmt.Fprintf(w, "  %s\n", paint(c, ansiGreen, status+"."))
	} else {
		fmt.Fprintf(w, "  %s %s (no further writes were made).\n", paint(c, ansiBoldRed, "x"), v.Error)
	}

	if summary := v.Plan.summarize(classifyPreview); summary.TotalChanges > 0 {
		renderChanges(w, "REMAINING CHANGE", v.Plan.Changes, summary, "  ", c)
	}
	renderPlanFindings(w, v.Plan, opts, "  ")
	if len(v.Offboarding) > 0 {
		renderOffboarding(w, v.Offboarding, opts)
	}
}

func renderOffboarding(w io.Writer, entries []OffboardingEntry, opts RenderOptions) {
	c := opts.Color
	fmt.Fprintf(w, "\n  %s\n", paint(c, ansiBold, fmt.Sprintf("OFFBOARDING (%d)", len(entries))))
	seenNotes := map[string]bool{}
	var sharedNotes []string
	for _, e := range entries {
		action := strings.ReplaceAll(e.Action, "_", " ")
		hasAccess := e.ActiveMember || len(e.Teams) > 0 || len(e.OrgRoles) > 0 || len(e.Repositories) > 0 || e.PendingOrgInvitation != nil || len(e.PendingRepoInvitations) > 0
		failed := e.Enforced && (len(e.Violations) > 0 || len(e.Unverifiable) > 0)
		if !hasAccess && !failed {
			if e.Enforced {
				fmt.Fprintf(w, "    %s (%s): verified, no observed repository access or pending invitations\n", e.User, action)
			} else {
				fmt.Fprintf(w, "    %s (%s): no observed repository access or pending invitations\n", e.User, action)
			}
		} else {
			sign, signColor := "!", ansiYellow
			if failed {
				sign, signColor = "x", ansiBoldRed
			} else if e.Enforced {
				sign, signColor = "+", ansiGreen
			} else if e.ActiveMember || slices.ContainsFunc(e.Repositories, func(r AuditRepoAccess) bool { return r.Permission == "admin" }) {
				signColor = ansiBoldRed
			}
			fmt.Fprintf(w, "    %s %s (%s)\n", paint(c, signColor, sign), e.User, action)
			if e.ActiveMember {
				fmt.Fprintf(w, "      active organisation member (%s)\n", e.OrgRole)
				if e.BasePermission != "" {
					fmt.Fprintf(w, "      organisation base permission: %s (all organisation repositories)\n", e.BasePermission)
				}
			}
			if len(e.OrgRoles) > 0 {
				fmt.Fprintf(w, "      organisation roles: %s\n", strings.Join(e.OrgRoles, ", "))
			}
			for _, team := range e.Teams {
				fmt.Fprintf(w, "      team %s (%s)\n", team.Slug, team.Role)
			}
			if len(e.Repositories) > 0 {
				renderAuditRepos(w, e.Repositories, "      ", opts)
			}
			if inv := e.PendingOrgInvitation; inv != nil {
				fmt.Fprintf(w, "      %s pending org invite: %s%s\n", paint(c, ansiYellow, "~"), formatOrgInviteRole(inv.Role), formatInviteDate(inv.CreatedAt))
			}
			for _, inv := range e.PendingRepoInvitations {
				scope := "undeclared"
				if inv.Declared {
					scope = "declared"
				}
				fmt.Fprintf(w, "      %s pending repo invite: %s (%s): %s%s\n", paint(c, ansiYellow, "~"), inv.Repo, scope, inv.Permission, formatInviteDate(inv.CreatedAt))
			}
			for _, msg := range e.Violations {
				fmt.Fprintf(w, "      %s violation: %s\n", paint(c, ansiBoldRed, "x"), msg)
			}
			for _, msg := range e.Unverifiable {
				fmt.Fprintf(w, "      %s unverifiable: %s\n", paint(c, ansiBoldRed, "?"), msg)
			}
		}
		for _, note := range e.Notes {
			if !seenNotes[note] {
				seenNotes[note] = true
				sharedNotes = append(sharedNotes, note)
			}
		}
	}
	for _, note := range sharedNotes {
		fmt.Fprintf(w, "    %s %s\n", paint(c, ansiDim, "Note:"), paint(c, ansiDim, note))
	}
}
