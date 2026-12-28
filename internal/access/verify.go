package access

import (
	"cmp"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/jcradock/hayward/internal/config"
	"github.com/jcradock/hayward/internal/github"
)

type OffboardingReport struct {
	User                   string                `json:"user"`
	Action                 string                `json:"action"`
	ActiveMember           bool                  `json:"active_member"`
	OrgRole                string                `json:"org_role"`
	Summary                AuditSummary          `json:"summary"`
	Teams                  []AuditTeam           `json:"teams"`
	OrgRoles               []string              `json:"org_roles"`
	PendingOrgInvitation   *AuditOrgInvitation   `json:"pending_org_invitation,omitempty"`
	Repositories           []AuditRepoAccess     `json:"repositories"`
	PendingRepoInvitations []AuditRepoInvitation `json:"pending_repo_invitations"`
	Unknowns               []string              `json:"unknowns"`
	Notes                  []string              `json:"notes"`
}

type Verification struct {
	Attempted   bool
	OK          bool
	Error       string
	Plan        *Plan
	Offboarding []OffboardingReport
	Notes       []string
}

type JSONVerification struct {
	Attempted   bool                `json:"attempted"`
	OK          bool                `json:"ok"`
	Error       string              `json:"error,omitempty"`
	Summary     JSONSummary         `json:"summary"`
	Changes     []JSONChange        `json:"changes"`
	Blocked     []string            `json:"blocked"`
	Renamed     []string            `json:"renamed"`
	Waiting     []string            `json:"waiting"`
	Undeclared  []JSONFinding       `json:"undeclared"`
	Offboarding []OffboardingReport `json:"offboarding"`
	Notes       []string            `json:"notes"`
}

func SkippedVerification(ok bool, err error) *Verification {
	v := &Verification{
		Attempted:   false,
		OK:          ok,
		Offboarding: []OffboardingReport{},
		Notes:       []string{},
	}
	if err != nil {
		v.Error = err.Error()
	}
	return v
}

func FailedVerificationRead(err error) (*Verification, error) {
	wrapped := fmt.Errorf("post-apply verification failed: %w", err)
	v := &Verification{
		Attempted:   true,
		OK:          false,
		Error:       err.Error(),
		Offboarding: []OffboardingReport{},
		Notes:       []string{"Applied changes were not rolled back and no further writes were made."},
	}
	return v, wrapped
}

func VerifyPostApply(head *config.Org, appliedPlan *Plan, postLive *github.Live, buildOpts BuildOptions, auditOpts AuditOptions) (*Verification, error) {
	verifyPlan := BuildWithOptions(head, postLive, buildOpts)
	offboarding := buildOffboardingReports(head, appliedPlan, postLive, auditOpts)

	var verifyErr error
	switch {
	case len(verifyPlan.Changes) > 0 && len(verifyPlan.Blocked) > 0:
		verifyErr = fmt.Errorf("post-apply verification found %s and %s",
			plural(len(verifyPlan.Changes), "remaining change", "remaining changes"),
			plural(len(verifyPlan.Blocked), "blocker", "blockers"))
	case len(verifyPlan.Changes) > 0:
		verifyErr = fmt.Errorf("post-apply verification found %s",
			plural(len(verifyPlan.Changes), "remaining change", "remaining changes"))
	case len(verifyPlan.Blocked) > 0:
		verifyErr = fmt.Errorf("post-apply verification found %s",
			plural(len(verifyPlan.Blocked), "blocker", "blockers"))
	}

	notes := []string{}
	if verifyErr != nil {
		notes = append(notes, "No further writes were made.")
	}
	v := &Verification{
		Attempted:   true,
		OK:          verifyErr == nil,
		Plan:        verifyPlan,
		Offboarding: offboarding,
		Notes:       notes,
	}
	if verifyErr != nil {
		v.Error = verifyErr.Error()
	}
	return v, verifyErr
}

type offboardTarget struct {
	key    string
	login  string
	action string
}

func buildOffboardingReports(head *config.Org, appliedPlan *Plan, postLive *github.Live, opts AuditOptions) []OffboardingReport {
	if appliedPlan == nil {
		return []OffboardingReport{}
	}
	seen := map[string]offboardTarget{}
	for _, c := range appliedPlan.Changes {
		var action string
		switch c.Op {
		case ConvertMember:
			action = "converted"
		case RemoveMember:
			if strings.HasPrefix(c.Text, "cancel ") {
				action = "invitation_cancelled"
			} else {
				action = "removed"
			}
		default:
			continue
		}
		key := config.Key(c.User)
		if key == "" {
			continue
		}
		seen[key] = offboardTarget{key: key, login: c.User, action: action}
	}
	if len(seen) == 0 {
		return []OffboardingReport{}
	}
	targets := make([]offboardTarget, 0, len(seen))
	for _, t := range seen {
		targets = append(targets, t)
	}
	slices.SortFunc(targets, func(a, b offboardTarget) int {
		return cmp.Or(strings.Compare(a.key, b.key), strings.Compare(a.login, b.login))
	})

	reports := make([]OffboardingReport, 0, len(targets))
	for _, t := range targets {
		audit := AuditUser(head, postLive, t.login, opts)
		reports = append(reports, OffboardingReport{
			User:                   audit.User,
			Action:                 t.action,
			ActiveMember:           audit.ActiveMember,
			OrgRole:                audit.OrgRole,
			Summary:                audit.Summary,
			Teams:                  nonNilSlice(audit.Teams),
			OrgRoles:               nonNilSlice(audit.OrgRoles),
			PendingOrgInvitation:   audit.PendingOrgInvitation,
			Repositories:           nonNilSlice(audit.Repositories),
			PendingRepoInvitations: nonNilSlice(audit.PendingRepoInvitations),
			Unknowns:               nonNilSlice(audit.Unknowns),
			Notes:                  nonNilSlice(audit.Notes),
		})
	}
	return reports
}

func (v *Verification) ToJSON() *JSONVerification {
	if v == nil {
		return nil
	}
	out := &JSONVerification{
		Attempted:   v.Attempted,
		OK:          v.OK,
		Error:       v.Error,
		Changes:     []JSONChange{},
		Blocked:     []string{},
		Renamed:     []string{},
		Waiting:     []string{},
		Undeclared:  []JSONFinding{},
		Offboarding: nonNilSlice(v.Offboarding),
		Notes:       nonNilSlice(v.Notes),
	}
	if v.Plan != nil {
		summary := v.Plan.Summarize()
		out.Summary = JSONSummary{
			TotalChanges:  summary.TotalChanges,
			Additions:     summary.Additions,
			Modifications: summary.Modifications,
			Removals:      summary.Removals,
			Risky:         summary.Risky,
			Blocked:       summary.Blocked,
			Renamed:       summary.Renamed,
			Waiting:       summary.Waiting,
			Undeclared:    summary.Undeclared,
			InSync:        summary.InSync,
		}
		out.Changes = buildJSONChanges(v.Plan.Changes)
		out.Blocked = nonNilSlice(v.Plan.Blocked)
		out.Renamed = nonNilSlice(v.Plan.Renamed)
		out.Waiting = nonNilSlice(v.Plan.Waiting)
		out.Undeclared = buildJSONFindings(v.Plan.Undeclared)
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
		status := "Verified: GitHub matches the managed configuration."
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
			status = fmt.Sprintf("Verified: GitHub matches the managed configuration (%s).", strings.Join(details, ", "))
		}
		fmt.Fprintf(w, "  %s\n", paint(c, ansiGreen, status))
	} else {
		fmt.Fprintf(w, "  %s %s (no further writes were made).\n", paint(c, ansiBoldRed, "x"), v.Error)
	}

	summary := v.Plan.summarize(classifyPreview)
	if summary.TotalChanges > 0 {
		header := fmt.Sprintf("REMAINING CHANGE (%d: +%d add, ~%d modify, -%d remove", summary.TotalChanges, summary.Additions, summary.Modifications, summary.Removals)
		if summary.Risky > 0 {
			header += fmt.Sprintf("; %d risky", summary.Risky)
		}
		header += ")"
		fmt.Fprintf(w, "\n  %s\n", paint(c, ansiBold, header))
		for _, change := range v.Plan.Changes {
			cl := classifyPreview(change)
			sign, code := "+", ansiGreen
			switch cl.Kind {
			case KindModification:
				sign, code = "~", ansiYellow
			case KindRemoval:
				sign, code = "-", ansiRed
			}
			line := fmt.Sprintf("    %s %s", paint(c, code, sign), change.Text)
			if cl.Risky {
				tag := fmt.Sprintf("[risky: %s]", cl.RiskReason)
				line += " " + paint(c, ansiBoldRed, tag)
			}
			fmt.Fprintln(w, line)
		}
	}

	for _, group := range []struct {
		title, sign, code string
		lines             []string
	}{
		{"BLOCKED", "x", ansiBoldRed, v.Plan.Blocked},
		{"RENAMED", ">", ansiCyan, v.Plan.Renamed},
		{"WAITING", "~", ansiYellow, v.Plan.Waiting},
	} {
		if len(group.lines) > 0 {
			fmt.Fprintf(w, "\n  %s\n", paint(c, ansiBold, fmt.Sprintf("%s (%d)", group.title, len(group.lines))))
			for _, line := range group.lines {
				fmt.Fprintf(w, "    %s %s\n", paint(c, group.code, group.sign), line)
			}
		}
	}

	if len(v.Plan.Undeclared) > 0 {
		fmt.Fprintf(w, "\n  %s\n", paint(c, ansiBold, fmt.Sprintf("UNDECLARED (%d)", len(v.Plan.Undeclared))))
		for start := 0; start < len(v.Plan.Undeclared); {
			end := start
			for end < len(v.Plan.Undeclared) && v.Plan.Undeclared[end].Kind == v.Plan.Undeclared[start].Kind {
				end++
			}
			fmt.Fprintf(w, "    %s %d %s\n", paint(c, ansiMagenta, "!"), end-start, v.Plan.Undeclared[start].Kind)
			if opts.All {
				for _, finding := range v.Plan.Undeclared[start:end] {
					fmt.Fprintf(w, "        %s\n", finding.Text)
				}
			}
			start = end
		}
		if !opts.All {
			fmt.Fprintf(w, "    %s\n", paint(c, ansiDim, "Run with --all to list them."))
		}
	}

	if len(v.Offboarding) > 0 {
		renderOffboarding(w, v.Offboarding, opts)
	}
}

func renderOffboarding(w io.Writer, reports []OffboardingReport, opts RenderOptions) {
	c := opts.Color
	fmt.Fprintf(w, "\n  %s\n", paint(c, ansiBold, fmt.Sprintf("OFFBOARDING (%d)", len(reports))))
	seenNotes := map[string]bool{}
	var sharedNotes []string

	for _, rep := range reports {
		action := strings.ReplaceAll(rep.Action, "_", " ")
		hasAccess := rep.Summary.HasObservedAccess || rep.Summary.HasPendingInvitations
		if !hasAccess {
			fmt.Fprintf(w, "    %s (%s): no observed repository access or pending invitations\n", rep.User, action)
		} else {
			signColor := ansiYellow
			if rep.Summary.AdminRepositories > 0 || rep.ActiveMember {
				signColor = ansiBoldRed
			}
			fmt.Fprintf(w, "    %s %s (%s): %s\n", paint(c, signColor, "!"), rep.User, action, offboardingHeadline(rep))
			if rep.ActiveMember {
				fmt.Fprintf(w, "      active organisation member (%s)\n", rep.OrgRole)
			}
			if len(rep.Teams) > 0 {
				names := make([]string, len(rep.Teams))
				for i, team := range rep.Teams {
					names[i] = fmt.Sprintf("%s (%s)", team.Slug, team.Role)
				}
				fmt.Fprintf(w, "      teams: %s\n", strings.Join(names, ", "))
			}
			if len(rep.OrgRoles) > 0 {
				fmt.Fprintf(w, "      organisation roles: %s\n", strings.Join(rep.OrgRoles, ", "))
			}
			limit := len(rep.Repositories)
			truncated := false
			if !opts.All && limit > maxCompactAuditRepos {
				limit = maxCompactAuditRepos
				truncated = true
			}
			for _, repo := range rep.Repositories[:limit] {
				fmt.Fprintf(w, "      %s\n", formatAuditRepoLine(repo, c))
			}
			if truncated {
				fmt.Fprintf(w, "      %s\n", paint(c, ansiDim, fmt.Sprintf("... %s omitted. Run with --all to list all repositories.", plural(len(rep.Repositories)-limit, "more repository", "more repositories"))))
			}
			if inv := rep.PendingOrgInvitation; inv != nil {
				fmt.Fprintf(w, "      %s pending org invite: %s%s\n", paint(c, ansiYellow, "~"), formatOrgInviteRole(inv.Role), formatInviteDate(inv.CreatedAt))
			}
			for _, inv := range rep.PendingRepoInvitations {
				scope := "undeclared"
				if inv.Declared {
					scope = "declared"
				}
				fmt.Fprintf(w, "      %s pending repo invite: %s (%s): %s%s\n", paint(c, ansiYellow, "~"), inv.Repo, scope, inv.Permission, formatInviteDate(inv.CreatedAt))
			}
		}
		for _, note := range rep.Notes {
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

func offboardingHeadline(rep OffboardingReport) string {
	var parts []string
	if rep.ActiveMember {
		parts = append(parts, "still an active organisation member")
	}
	if rep.Summary.Repositories > 0 {
		detail := plural(rep.Summary.Repositories, "repository", "repositories")
		var sub []string
		if rep.Summary.UndeclaredRepositories > 0 {
			sub = append(sub, fmt.Sprintf("%d undeclared", rep.Summary.UndeclaredRepositories))
		}
		if rep.Summary.AdminRepositories > 0 {
			sub = append(sub, fmt.Sprintf("%d admin", rep.Summary.AdminRepositories))
		}
		if len(sub) > 0 {
			detail += fmt.Sprintf(" (%s)", strings.Join(sub, ", "))
		}
		parts = append(parts, "retains access on "+detail)
	}
	if rep.Summary.PendingOrgInvitation {
		parts = append(parts, "pending organisation invitation")
	}
	if rep.Summary.PendingRepoInvitations > 0 {
		parts = append(parts, plural(rep.Summary.PendingRepoInvitations, "pending repo invitation", "pending repo invitations"))
	}
	if len(parts) == 0 {
		return "observed access remains"
	}
	return strings.Join(parts, ", ")
}
