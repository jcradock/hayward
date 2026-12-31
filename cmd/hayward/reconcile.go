package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/jcradock/hayward/internal/access"
	"github.com/jcradock/hayward/internal/config"
	"github.com/jcradock/hayward/internal/github"
)

type reconcileOptions struct {
	configPath         string
	baseConfigPath     string
	apply              bool
	strict             bool
	onlyInvites        bool
	checkInvitations   bool
	verify             bool
	enforceOffboarding bool
	limits             access.Limits
	maxAdminExposures  int
	expectedReviewID   string
	maxWait            time.Duration
	all                bool
	jsonOut            bool
	noColor            bool
}

func (opts *reconcileOptions) registerFlags(flags *flag.FlagSet, jsonHelp string) {
	flags.StringVar(&opts.configPath, "config", "hayward.yaml", "configuration file")
	flags.BoolVar(&opts.onlyInvites, "only-invites", false, "limit changes to organisation invitations")
	flags.BoolVar(&opts.checkInvitations, "check-invitations", false, "check every active repository for pending invitations")
	flags.IntVar(&opts.limits.Changes, "max-changes", 25, "maximum total changes per run")
	flags.IntVar(&opts.limits.Removals, "max-removals", 10, "maximum removals per run")
	flags.IntVar(&opts.maxAdminExposures, "max-admin-exposures", -1, "maximum planned new admin paths including pending and possible (unset by default)")
	flags.DurationVar(&opts.maxWait, "max-wait", 10*time.Minute, "total rate limit wait")
	flags.BoolVar(&opts.all, "all", false, "show full details for effective access and undeclared items")
	flags.BoolVar(&opts.jsonOut, "json", false, jsonHelp)
	flags.BoolVar(&opts.noColor, "no-color", false, "disable ANSI colour output")
}

func (opts *reconcileOptions) validateLimits(flags *flag.FlagSet) error {
	flags.Visit(func(fl *flag.Flag) {
		if fl.Name == "max-admin-exposures" {
			opts.limits.MaxAdminExposures = &opts.maxAdminExposures
		}
	})
	if opts.limits.Changes < 0 || opts.limits.Removals < 0 || opts.maxWait < 0 || (opts.limits.MaxAdminExposures != nil && opts.maxAdminExposures < 0) {
		return errors.New("limits cannot be negative")
	}
	return nil
}

func runReconcile(ctx context.Context, opts reconcileOptions, out io.Writer) error {
	head, err := loadConfig(opts.configPath)
	if err != nil {
		return err
	}
	var base *config.Org
	if opts.baseConfigPath != "" {
		base, err = loadConfig(opts.baseConfigPath)
		if err != nil {
			return fmt.Errorf("base config: %w", err)
		}
		if config.Key(base.Name) != config.Key(head.Name) {
			return fmt.Errorf("base config organisation %q does not match configuration organisation %q", base.Name, head.Name)
		}
	}
	token := os.Getenv("GITHUB_TOKEN")
	if token == "" {
		return errors.New("GITHUB_TOKEN is required")
	}
	client := github.NewClient(token, opts.maxWait, os.Stderr)
	started := time.Now()
	now := nowUTC().UTC()
	includeRoles := head.ManagesRoles() || (base != nil && base.ManagesRoles())
	live, err := client.Fetch(ctx, head.Name, includeRoles)
	if err != nil {
		return err
	}
	if err := client.ResolveWithOptions(ctx, live, head, github.ResolveOptions{AllInvitations: opts.checkInvitations, Now: now}); err != nil {
		return err
	}
	buildOpts := access.BuildOptions{OnlyInvites: opts.onlyInvites, Now: now}
	plan := access.BuildWithOptions(head, live, buildOpts)
	var comparison *access.PlanComparison
	if base != nil {
		baseLive := live.CloneForResolve()
		if err := client.ResolveWithOptions(ctx, baseLive, base, github.ResolveOptions{AllInvitations: opts.checkInvitations, Now: now, Reuse: live}); err != nil {
			return err
		}
		basePlan := access.BuildWithOptions(base, baseLive, buildOpts)
		comparison = access.ComparePlans(opts.baseConfigPath, basePlan, plan)
	}
	defer printRequestStats(client, started)

	color := !opts.jsonOut && access.ColorEnabled(out, opts.noColor, os.Getenv)
	if !opts.jsonOut {
		renderOpts := access.RenderOptions{All: opts.all, Limits: opts.limits, Color: color}
		if comparison != nil {
			access.RenderComparisonWithOptions(out, comparison, renderOpts)
		} else {
			plan.RenderWithOptions(out, renderOpts)
		}
	}

	applyReport, verification, runErr := executePlan(ctx, client, head, plan, live, opts, now, out, color)
	if opts.jsonOut {
		jsonOpts := access.JSONOptions{
			Apply:              opts.apply,
			Strict:             opts.strict,
			OnlyInvites:        opts.onlyInvites,
			Verify:             opts.verify,
			EnforceOffboarding: opts.enforceOffboarding,
			Limits:             opts.limits,
			ExpectedReviewID:   opts.expectedReviewID,
			Comparison:         comparison,
		}
		report := access.BuildJSONReport(plan, jsonOpts, applyReport, runErr)
		report.Verification = verification.ToJSON()
		if err := access.WriteJSONReport(out, report); err != nil {
			return err
		}
	}
	return runErr
}

func executePlan(ctx context.Context, client *github.Client, head *config.Org, plan *access.Plan, live *github.Live, opts reconcileOptions, now time.Time, out io.Writer, color bool) (*access.JSONApply, *access.Verification, error) {
	skip := func(ok bool, err error) (*access.JSONApply, *access.Verification, error) {
		var applyRep *access.JSONApply
		var v *access.Verification
		if opts.apply {
			applyRep = access.SkippedApplyReport(plan, err)
		}
		if opts.verify {
			v = access.SkippedVerification(ok, err)
			v.OffboardingEnforced = opts.enforceOffboarding
		}
		return applyRep, v, err
	}

	if err := opts.limits.Check(plan); err != nil {
		return skip(false, err)
	}
	if err := access.CheckReviewID(plan, opts.expectedReviewID); err != nil {
		return skip(false, err)
	}
	if len(plan.Blocked) > 0 {
		return skip(false, fmt.Errorf("%d blocked", len(plan.Blocked)))
	}
	if !opts.apply {
		if !opts.jsonOut {
			fmt.Fprintf(out, "\n%s\n", access.FormatHint("Dry run. Run hayward apply to make changes.", color))
		}
		if opts.strict && len(plan.Changes)+len(plan.Renamed) > 0 {
			return nil, nil, errors.New("GitHub does not match the configuration")
		}
		return nil, nil, nil
	}
	if len(plan.Changes) == 0 {
		return skip(true, nil)
	}

	var applyRep *access.JSONApply
	var err error
	if opts.jsonOut {
		applyRep, err = access.ApplyWithReport(ctx, client, plan, live, opts.limits)
	} else {
		fmt.Fprintf(out, "\n%s\n", access.FormatHeader("APPLY", color))
		err = access.Apply(ctx, client, plan, live, opts.limits, access.StyleApplyWriter(out, color))
	}
	if !opts.verify {
		return applyRep, nil, err
	}
	if err != nil {
		v := access.SkippedVerification(false, err)
		v.OffboardingEnforced = opts.enforceOffboarding
		return applyRep, v, err
	}
	v, verifyErr := verifyAfterApply(ctx, client, head, plan, opts.onlyInvites, opts.checkInvitations, opts.enforceOffboarding, now)
	if !opts.jsonOut {
		access.RenderVerification(out, v, access.RenderOptions{All: opts.all, Limits: opts.limits, Color: color})
	}
	return applyRep, v, verifyErr
}

func verifyAfterApply(ctx context.Context, client *github.Client, head *config.Org, appliedPlan *access.Plan, onlyInvites, invitations, enforceOffboarding bool, now time.Time) (*access.Verification, error) {
	postLive, err := client.Fetch(ctx, head.Name, head.ManagesRoles())
	if err == nil && removedMemberStillPresent(appliedPlan, postLive) {
		select {
		case <-ctx.Done():
			err = ctx.Err()
		case <-time.After(2 * time.Second):
			postLive, err = client.Fetch(ctx, head.Name, head.ManagesRoles())
		}
	}
	if err != nil {
		v, readErr := access.FailedVerificationRead(err)
		v.OffboardingEnforced = enforceOffboarding
		return v, readErr
	}
	var recheck []string
	for _, change := range appliedPlan.Changes {
		if change.Op == access.CancelRepoInvitation {
			recheck = append(recheck, config.Key(change.Repo))
		}
	}
	checkAllInvitations := invitations || (enforceOffboarding && access.HasOffboardingTargets(appliedPlan))
	if err := client.ResolveWithOptions(ctx, postLive, head, github.ResolveOptions{AllInvitations: checkAllInvitations, Now: now, Recheck: recheck}); err != nil {
		v, readErr := access.FailedVerificationRead(err)
		v.OffboardingEnforced = enforceOffboarding
		return v, readErr
	}
	return access.VerifyPostApply(head, appliedPlan, postLive, access.BuildOptions{OnlyInvites: onlyInvites, Now: now}, enforceOffboarding)
}

func removedMemberStillPresent(plan *access.Plan, live *github.Live) bool {
	for _, change := range plan.Changes {
		if (change.Op != access.RemoveMember && change.Op != access.ConvertMember) || change.InvitationID != 0 {
			continue
		}
		if member, ok := live.Members[config.Key(change.User)]; ok && member.ID == change.UserID {
			return true
		}
	}
	return false
}
