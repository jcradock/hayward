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
	apply              bool
	strict             bool
	onlyInvites        bool
	checkInvitations   bool
	verify             bool
	enforceOffboarding bool
	limits             access.Limits
	expectedReviewID   string
	maxWait            time.Duration
	all                bool
	jsonOut            bool
	noColor            bool
}

type reconcileFlags struct {
	configPath        *string
	onlyInvites       *bool
	checkInvitations  *bool
	maxChanges        *int
	maxRemovals       *int
	maxAdminExposures *int
	maxWait           *time.Duration
	all               *bool
	jsonOut           *bool
	noColor           *bool
}

func registerReconcileFlags(flags *flag.FlagSet, jsonHelp string) reconcileFlags {
	return reconcileFlags{
		configPath:        flags.String("config", "hayward.yaml", "configuration file"),
		onlyInvites:       flags.Bool("only-invites", false, "limit changes to organisation invitations"),
		checkInvitations:  flags.Bool("check-invitations", false, "check every active repository for pending invitations"),
		maxChanges:        flags.Int("max-changes", 25, "maximum total changes per run"),
		maxRemovals:       flags.Int("max-removals", 10, "maximum removals per run"),
		maxAdminExposures: flags.Int("max-admin-exposures", -1, "maximum planned new admin paths including pending and possible (unset by default)"),
		maxWait:           flags.Duration("max-wait", 10*time.Minute, "total rate limit wait"),
		all:               flags.Bool("all", false, "show full details for effective access and undeclared items"),
		jsonOut:           flags.Bool("json", false, jsonHelp),
		noColor:           flags.Bool("no-color", false, "disable ANSI colour output"),
	}
}

func (f reconcileFlags) toOptions(flags *flag.FlagSet) (reconcileOptions, error) {
	maxAdminSet := false
	flags.Visit(func(fl *flag.Flag) {
		if fl.Name == "max-admin-exposures" {
			maxAdminSet = true
		}
	})
	if *f.maxChanges < 0 || *f.maxRemovals < 0 || *f.maxWait < 0 || (maxAdminSet && *f.maxAdminExposures < 0) {
		return reconcileOptions{}, errors.New("limits cannot be negative")
	}
	limits := access.Limits{Changes: *f.maxChanges, Removals: *f.maxRemovals}
	if maxAdminSet {
		val := *f.maxAdminExposures
		limits.MaxAdminExposures = &val
	}
	return reconcileOptions{
		configPath:       *f.configPath,
		onlyInvites:      *f.onlyInvites,
		checkInvitations: *f.checkInvitations,
		limits:           limits,
		maxWait:          *f.maxWait,
		all:              *f.all,
		jsonOut:          *f.jsonOut,
		noColor:          *f.noColor,
	}, nil
}

func runReconcile(ctx context.Context, opts reconcileOptions, out io.Writer) error {
	head, err := loadConfig(opts.configPath)
	if err != nil {
		return err
	}
	token := os.Getenv("GITHUB_TOKEN")
	if token == "" {
		return errors.New("GITHUB_TOKEN is required")
	}
	client := github.NewClient(token, opts.maxWait, os.Stderr)
	started := time.Now()
	live, err := client.Fetch(ctx, head.Name, head.ManagesRoles())
	if err != nil {
		return err
	}
	if err := client.Resolve(ctx, live, head, opts.checkInvitations); err != nil {
		return err
	}
	plan := access.BuildWithOptions(head, live, access.BuildOptions{OnlyInvites: opts.onlyInvites})
	defer printRequestStats(client, started)

	color := !opts.jsonOut && access.ColorEnabled(out, opts.noColor, os.Getenv)
	if !opts.jsonOut {
		plan.RenderWithOptions(out, access.RenderOptions{All: opts.all, Limits: opts.limits, Color: color})
	}

	applyReport, verification, runErr := executePlan(ctx, client, head, plan, live, opts, out, color)
	if opts.jsonOut {
		jsonOpts := access.JSONOptions{
			Apply:              opts.apply,
			Strict:             opts.strict,
			OnlyInvites:        opts.onlyInvites,
			Verify:             opts.verify,
			EnforceOffboarding: opts.enforceOffboarding,
			Limits:             opts.limits,
			ExpectedReviewID:   opts.expectedReviewID,
		}
		report := access.BuildJSONReport(plan, jsonOpts, applyReport, runErr)
		report.Verification = verification.ToJSON()
		if err := access.WriteJSONReport(out, report); err != nil {
			return err
		}
	}
	return runErr
}

func executePlan(ctx context.Context, client *github.Client, head *config.Org, plan *access.Plan, live *github.Live, opts reconcileOptions, out io.Writer, color bool) (*access.JSONApply, *access.Verification, error) {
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
	v, verifyErr := verifyAfterApply(ctx, client, head, plan, opts.onlyInvites, opts.checkInvitations, opts.enforceOffboarding)
	if !opts.jsonOut {
		access.RenderVerification(out, v, access.RenderOptions{All: opts.all, Limits: opts.limits, Color: color})
	}
	return applyRep, v, verifyErr
}

func verifyAfterApply(ctx context.Context, client *github.Client, head *config.Org, appliedPlan *access.Plan, onlyInvites, invitations, enforceOffboarding bool) (*access.Verification, error) {
	postLive, err := client.Fetch(ctx, head.Name, head.ManagesRoles())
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
	if err := client.Resolve(ctx, postLive, head, checkAllInvitations, recheck...); err != nil {
		v, readErr := access.FailedVerificationRead(err)
		v.OffboardingEnforced = enforceOffboarding
		return v, readErr
	}
	return access.VerifyPostApply(head, appliedPlan, postLive, access.BuildOptions{OnlyInvites: onlyInvites}, enforceOffboarding)
}
