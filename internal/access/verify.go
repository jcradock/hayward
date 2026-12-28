package access

import (
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"

	"github.com/jcradock/hayward/internal/config"
	"github.com/jcradock/hayward/internal/github"
)

type OffboardingEntry struct {
	Action string `json:"action"`
	UserAudit
}

type Verification struct {
	Attempted   bool
	OnlyInvites bool
	OK          bool
	Error       string
	Plan        *Plan
	Offboarding []OffboardingEntry
	Notes       []string
}

type JSONVerification struct {
	Attempted   bool               `json:"attempted"`
	OK          bool               `json:"ok"`
	Error       string             `json:"error,omitempty"`
	Summary     JSONSummary        `json:"summary"`
	Changes     []JSONChange       `json:"changes"`
	Blocked     []string           `json:"blocked"`
	Renamed     []string           `json:"renamed"`
	Waiting     []string           `json:"waiting"`
	Undeclared  []JSONFinding      `json:"undeclared"`
	Offboarding []OffboardingEntry `json:"offboarding"`
	Notes       []string           `json:"notes"`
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

func VerifyPostApply(head *config.Org, appliedPlan *Plan, postLive *github.Live, buildOpts BuildOptions) (*Verification, error) {
	verifyPlan := BuildWithOptions(head, postLive, buildOpts)
	offboarding := buildOffboarding(head, appliedPlan, postLive)

	v := &Verification{
		Attempted:   true,
		OnlyInvites: buildOpts.OnlyInvites,
		Plan:        verifyPlan,
		Offboarding: offboarding,
	}
	var problems []string
	if n := len(verifyPlan.Changes); n > 0 {
		problems = append(problems, plural(n, "remaining change", "remaining changes"))
	}
	if n := len(verifyPlan.Blocked); n > 0 {
		problems = append(problems, plural(n, "blocker", "blockers"))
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

func buildOffboarding(head *config.Org, appliedPlan *Plan, postLive *github.Live) []OffboardingEntry {
	type target struct{ login, action string }
	seen := map[string]target{}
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
		if key := config.Key(c.User); key != "" {
			seen[key] = target{c.User, action}
		}
	}
	if len(seen) == 0 {
		return []OffboardingEntry{}
	}
	ctx := newAuditContext(head, postLive)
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
		rep := BuildJSONReport(v.Plan, JSONOptions{}, nil, nil)
		out.Summary = rep.Summary
		out.Changes = rep.Changes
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
		if !hasAccess {
			fmt.Fprintf(w, "    %s (%s): no observed repository access or pending invitations\n", e.User, action)
		} else {
			signColor := ansiYellow
			if e.ActiveMember || slices.ContainsFunc(e.Repositories, func(r AuditRepoAccess) bool { return r.Permission == "admin" }) {
				signColor = ansiBoldRed
			}
			fmt.Fprintf(w, "    %s %s (%s)\n", paint(c, signColor, "!"), e.User, action)
			if e.ActiveMember {
				fmt.Fprintf(w, "      active organisation member (%s)\n", e.OrgRole)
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
