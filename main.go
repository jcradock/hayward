package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/jcradock/hayward/internal/access"
	"github.com/jcradock/hayward/internal/config"
	"github.com/jcradock/hayward/internal/github"
)

var (
	version = "dev"
	commit  = "unknown"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func versionString() string {
	info, _ := debug.ReadBuildInfo()
	return formatVersion(version, commit, info)
}

func formatVersion(ver, rev string, info *debug.BuildInfo) string {
	v := strings.TrimSpace(ver)
	c := strings.TrimSpace(rev)
	goVersion := runtime.Version()
	goos, goarch := runtime.GOOS, runtime.GOARCH
	var vcsRev, vcsTime string
	var vcsModified bool

	if info != nil {
		if info.GoVersion != "" {
			goVersion = info.GoVersion
		}
		for _, setting := range info.Settings {
			switch setting.Key {
			case "GOOS":
				if setting.Value != "" {
					goos = setting.Value
				}
			case "GOARCH":
				if setting.Value != "" {
					goarch = setting.Value
				}
			case "vcs.revision":
				vcsRev = setting.Value
			case "vcs.time":
				vcsTime = setting.Value
			case "vcs.modified":
				vcsModified = setting.Value == "true"
			}
		}
		if (v == "" || v == "dev") && info.Main.Version != "" && info.Main.Version != "(devel)" {
			v = info.Main.Version
		}
		if (c == "" || c == "unknown") && vcsRev != "" {
			c = vcsRev
			if vcsModified {
				c += "-dirty"
			}
		}
	}
	if v == "" {
		v = "dev"
	}
	if c == "" {
		c = "unknown"
	}

	details := []string{"commit " + c}
	if vcsTime != "" {
		details = append(details, "committed "+vcsTime)
	}
	details = append(details, goVersion, goos+"/"+goarch)
	return fmt.Sprintf("hayward %s (%s)", v, strings.Join(details, ", "))
}

func run(ctx context.Context, args []string, out io.Writer) error {
	if len(args) > 0 && args[0] == "audit" {
		return runAudit(ctx, args[1:], out)
	}
	flags := flag.NewFlagSet("hayward", flag.ContinueOnError)
	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), "Usage: hayward [flags]\n       hayward audit --user <login> [flags]\nPreview GitHub access changes using GITHUB_TOKEN. No writes unless --apply is set.")
		flags.PrintDefaults()
	}
	file := flags.String("config", "hayward.yaml", "configuration file")
	apply := flags.Bool("apply", false, "apply changes to GitHub")
	verify := flags.Bool("verify", false, "re-read GitHub after --apply to verify managed state")
	enforceOffboarding := flags.Bool("enforce-offboarding", false, "fail --apply --verify if a removed or converted user retains unexpected access or unverifiable visibility")
	validate := flags.Bool("validate", false, "check configuration offline")
	importing := flags.Bool("import", false, "export existing GitHub access as YAML (writes hayward.yaml by default)")
	output := flags.String("output", "hayward.yaml", "output file for --import, or - for stdout")
	includeRoles := flags.Bool("include-roles", false, "import direct organisation role assignments (requires role access)")
	org := flags.String("org", "", "organisation to import")
	maxChanges := flags.Int("max-changes", 25, "maximum total changes per run")
	maxWait := flags.Duration("max-wait", 10*time.Minute, "total rate limit wait")
	all := flags.Bool("all", false, "show full details for effective access and undeclared items")
	strict := flags.Bool("strict", false, "fail a preview on changes or renames")
	onlyInvites := flags.Bool("only-invites", false, "limit changes to organisation invitations")
	invitations := flags.Bool("check-invitations", false, "check every repository for pending invitations")
	maxRemovals := flags.Int("max-removals", 10, "maximum removals per run")
	maxAdminExposures := flags.Int("max-admin-exposures", -1, "maximum planned new admin paths including pending and possible (unset by default)")
	expectReviewID := flags.String("expect-review-id", "", "require the fresh plan review_id to match before --apply")
	jsonOut := flags.Bool("json", false, "write preview or apply output as JSON")
	noColor := flags.Bool("no-color", false, "disable ANSI colour output")
	showVersion := flags.Bool("version", false, "print version and build information")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q, use hayward --help", flags.Arg(0))
	}
	if *showVersion {
		var bad string
		flags.Visit(func(f *flag.Flag) {
			if f.Name != "version" && bad == "" {
				bad = f.Name
			}
		})
		if bad != "" {
			return fmt.Errorf("--version cannot be combined with --%s", bad)
		}
		_, err := fmt.Fprintln(out, versionString())
		return err
	}
	maxAdminSet := false
	expectReviewSet := false
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "max-admin-exposures":
			maxAdminSet = true
		case "expect-review-id":
			expectReviewSet = true
		}
	})
	if *maxChanges < 0 || *maxRemovals < 0 || *maxWait < 0 || (maxAdminSet && *maxAdminExposures < 0) {
		return errors.New("limits cannot be negative")
	}
	limits := access.Limits{Changes: *maxChanges, Removals: *maxRemovals}
	if maxAdminSet {
		v := *maxAdminExposures
		limits.MaxAdminExposures = &v
	}
	token := os.Getenv("GITHUB_TOKEN")
	if *importing {
		var bad string
		flags.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "import", "org", "output", "max-wait", "include-roles", "no-color":
			default:
				if bad == "" {
					bad = f.Name
				}
			}
		})
		if bad != "" {
			return fmt.Errorf("--import cannot be combined with --%s", bad)
		}
		if !config.ValidOrganization(*org) {
			return errors.New("--import requires a valid --org")
		}
		if *output == "" {
			return errors.New("--output cannot be empty")
		}
		if token == "" {
			return errors.New("GITHUB_TOKEN is required")
		}
		if *output != "-" {
			if err := checkImportOutput(*output); err != nil {
				return err
			}
		}
		client := github.NewClient(token, *maxWait, os.Stderr)
		live, err := client.Fetch(ctx, *org, *includeRoles)
		if err != nil {
			return err
		}
		if err := client.Resolve(ctx, live, &config.Org{Name: *org}, true); err != nil {
			return err
		}
		if !*includeRoles {
			fmt.Fprintln(os.Stderr, "Organisation role assignments are unmanaged. Use --include-roles to import them.")
		}
		data, err := access.Import(*org, live)
		if err != nil {
			return err
		}
		if *output == "-" {
			_, err = out.Write(data)
			return err
		}
		if err := writeNewFile(*output, data); err != nil {
			return err
		}
		color := access.ColorEnabled(out, *noColor, os.Getenv)
		_, err = fmt.Fprintln(out, access.FormatSuccess("Wrote "+*output, color))
		return err
	}
	outputSet := false
	flags.Visit(func(f *flag.Flag) {
		if f.Name == "output" {
			outputSet = true
		}
	})
	if outputSet {
		return errors.New("--output is only used with --import")
	}
	if *includeRoles {
		return errors.New("--include-roles requires --import")
	}
	if *org != "" {
		return errors.New("--org is only used with --import")
	}
	if *verify && !*apply {
		return errors.New("--verify requires --apply")
	}
	if *enforceOffboarding && (!*apply || !*verify) {
		return errors.New("--enforce-offboarding requires --apply and --verify")
	}
	if expectReviewSet {
		if !*apply {
			return errors.New("--expect-review-id requires --apply")
		}
		if strings.TrimSpace(*expectReviewID) == "" {
			return errors.New("--expect-review-id cannot be empty")
		}
	}
	if *jsonOut && *validate {
		return errors.New("--json cannot be combined with --validate")
	}
	if (*apply && (*strict || *validate)) || (*validate && (*onlyInvites || *strict)) {
		return errors.New("incompatible flags, use --help")
	}

	color := !*jsonOut && access.ColorEnabled(out, *noColor, os.Getenv)

	root, err := os.OpenRoot(filepath.Dir(*file))
	if err != nil {
		return err
	}
	defer root.Close()
	head, err := config.Load(root.FS(), filepath.Base(*file))
	if err != nil {
		return err
	}
	if *validate {
		fmt.Fprintln(out, access.FormatSuccess("Valid configuration for "+head.Name, color))
		return nil
	}

	if token == "" {
		return errors.New("GITHUB_TOKEN is required")
	}
	client := github.NewClient(token, *maxWait, os.Stderr)
	started := time.Now()
	live, err := client.Fetch(ctx, head.Name, head.ManagesRoles())
	if err != nil {
		return err
	}
	if err := client.Resolve(ctx, live, head, *invitations); err != nil {
		return err
	}
	plan := access.BuildWithOptions(head, live, access.BuildOptions{OnlyInvites: *onlyInvites})
	defer func() {
		fmt.Fprintf(os.Stderr, "\n%d requests in %s, %d REST and %d GraphQL left this hour\n", client.Requests, time.Since(started).Round(time.Second), client.Remaining["core"], client.Remaining["graphql"])
	}()

	if *jsonOut {
		opts := access.JSONOptions{
			Apply:              *apply,
			Strict:             *strict,
			OnlyInvites:        *onlyInvites,
			Verify:             *verify,
			EnforceOffboarding: *enforceOffboarding,
			Limits:             limits,
			ExpectedReviewID:   strings.TrimSpace(*expectReviewID),
		}
		applyReport, verification, runErr := executeJSON(ctx, client, head, plan, live, opts, *invitations)
		report := access.BuildJSONReport(plan, opts, applyReport, runErr)
		report.Verification = verification.ToJSON()
		if err := access.WriteJSONReport(out, report); err != nil {
			return err
		}
		return runErr
	}

	plan.RenderWithOptions(out, access.RenderOptions{All: *all, Limits: limits, Color: color})
	if err := limits.Check(plan); err != nil {
		return err
	}
	if err := access.CheckReviewID(plan, *expectReviewID); err != nil {
		return err
	}
	if !*apply {
		fmt.Fprintf(out, "\n%s\n", access.FormatHint("Dry run. Use --apply to make changes.", color))
	}
	if len(plan.Blocked) > 0 {
		return fmt.Errorf("%d blocked", len(plan.Blocked))
	}
	if *apply && len(plan.Changes) > 0 {
		fmt.Fprintf(out, "\n%s\n", access.FormatHeader("APPLY", color))
		if err := access.Apply(ctx, client, plan, live, limits, access.StyleApplyWriter(out, color)); err != nil {
			return err
		}
		if *verify {
			verification, verifyErr := verifyAfterApply(ctx, client, head, plan, *onlyInvites, *invitations, *enforceOffboarding)
			access.RenderVerification(out, verification, access.RenderOptions{All: *all, Limits: limits, Color: color})
			if verifyErr != nil {
				return verifyErr
			}
		}
	}
	if *strict && len(plan.Changes)+len(plan.Renamed) > 0 {
		return errors.New("GitHub does not match the configuration")
	}
	return nil
}

func executeJSON(ctx context.Context, client *github.Client, head *config.Org, plan *access.Plan, live *github.Live, opts access.JSONOptions, invitations bool) (*access.JSONApply, *access.Verification, error) {
	skip := func(ok bool, err error) (*access.JSONApply, *access.Verification, error) {
		var applyRep *access.JSONApply
		var v *access.Verification
		if opts.Apply {
			applyRep = access.SkippedApplyReport(plan, err)
		}
		if opts.Verify {
			v = access.SkippedVerification(ok, err)
			v.OffboardingEnforced = opts.EnforceOffboarding
		}
		return applyRep, v, err
	}
	if err := opts.Limits.Check(plan); err != nil {
		return skip(false, err)
	}
	if err := access.CheckReviewID(plan, opts.ExpectedReviewID); err != nil {
		return skip(false, err)
	}
	if len(plan.Blocked) > 0 {
		return skip(false, fmt.Errorf("%d blocked", len(plan.Blocked)))
	}
	if !opts.Apply {
		if opts.Strict && len(plan.Changes)+len(plan.Renamed) > 0 {
			return nil, nil, errors.New("GitHub does not match the configuration")
		}
		return nil, nil, nil
	}
	if len(plan.Changes) == 0 {
		return skip(true, nil)
	}
	applyRep, err := access.ApplyWithReport(ctx, client, plan, live, opts.Limits)
	if !opts.Verify {
		return applyRep, nil, err
	}
	if err != nil {
		v := access.SkippedVerification(false, err)
		v.OffboardingEnforced = opts.EnforceOffboarding
		return applyRep, v, err
	}
	v, verifyErr := verifyAfterApply(ctx, client, head, plan, opts.OnlyInvites, invitations, opts.EnforceOffboarding)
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
	return access.VerifyPostApplyWithOptions(head, appliedPlan, postLive, access.BuildOptions{OnlyInvites: onlyInvites}, access.VerifyOptions{EnforceOffboarding: enforceOffboarding})
}

func runAudit(ctx context.Context, args []string, out io.Writer) error {
	flags := flag.NewFlagSet("hayward audit", flag.ContinueOnError)
	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), "Usage: hayward audit --user <login> [flags]\nInspect observed GitHub access and pending invitations for one user (read-only).")
		flags.PrintDefaults()
	}
	user := flags.String("user", "", "GitHub login to audit")
	file := flags.String("config", "hayward.yaml", "configuration file")
	maxWait := flags.Duration("max-wait", 10*time.Minute, "total rate limit wait")
	all := flags.Bool("all", false, "show all repositories in text output")
	jsonOut := flags.Bool("json", false, "write audit output as JSON")
	noColor := flags.Bool("no-color", false, "disable ANSI colour output")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q, use hayward audit --help", flags.Arg(0))
	}
	if !config.ValidLogin(*user) {
		return errors.New("audit requires a valid --user")
	}
	if *maxWait < 0 {
		return errors.New("limits cannot be negative")
	}
	root, err := os.OpenRoot(filepath.Dir(*file))
	if err != nil {
		return err
	}
	defer root.Close()
	head, err := config.Load(root.FS(), filepath.Base(*file))
	if err != nil {
		return err
	}
	token := os.Getenv("GITHUB_TOKEN")
	if token == "" {
		return errors.New("GITHUB_TOKEN is required")
	}
	client := github.NewClient(token, *maxWait, os.Stderr)
	started := time.Now()
	live, err := client.Fetch(ctx, head.Name, head.ManagesRoles())
	if err != nil {
		return err
	}
	resolveOrg := &config.Org{Name: head.Name}
	if len(head.Repos) > 0 {
		resolveOrg.Repos = make(map[string]config.Repo, len(head.Repos))
		for key, repo := range head.Repos {
			resolveOrg.Repos[key] = config.Repo{Name: repo.Name}
		}
	}
	if err := client.Resolve(ctx, live, resolveOrg, true); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "\n%d requests in %s, %d REST and %d GraphQL left this hour\n", client.Requests, time.Since(started).Round(time.Second), client.Remaining["core"], client.Remaining["graphql"])

	report := access.AuditUser(head, live, *user)
	if *jsonOut {
		return access.WriteAuditJSON(out, report)
	}
	access.RenderUserAudit(out, report, access.RenderOptions{All: *all, Color: access.ColorEnabled(out, *noColor, os.Getenv)})
	return nil
}

func checkImportOutput(path string) error {
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("%s already exists", path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	dir := filepath.Dir(path)
	if dir != "." {
		info, err := os.Stat(dir)
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return fmt.Errorf("%s is not a directory", dir)
		}
	}
	return nil
}

func writeNewFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s already exists", path)
		}
		return err
	}
	_, writeErr := f.Write(data)
	closeErr := f.Close()
	if writeErr != nil {
		_ = os.Remove(path)
		return writeErr
	}
	if closeErr != nil {
		_ = os.Remove(path)
		return closeErr
	}
	return nil
}
