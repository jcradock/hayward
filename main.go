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
	"time"

	"github.com/jcradock/hayward/internal/access"
	"github.com/jcradock/hayward/internal/config"
	"github.com/jcradock/hayward/internal/github"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, out io.Writer) error {
	flags := flag.NewFlagSet("hayward", flag.ContinueOnError)
	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), "Usage: hayward [flags]\nPreview GitHub access changes using GITHUB_TOKEN. No writes unless --apply is set.")
		flags.PrintDefaults()
	}
	file := flags.String("config", "hayward.yaml", "configuration file")
	apply := flags.Bool("apply", false, "apply changes to GitHub")
	validate := flags.Bool("validate", false, "check configuration offline")
	importing := flags.Bool("import", false, "write existing GitHub access to stdout as YAML")
	includeRoles := flags.Bool("include-roles", false, "import direct organisation role assignments (requires role access)")
	org := flags.String("org", "", "organisation to import")
	maxChanges := flags.Int("max-changes", 25, "maximum total changes per run")
	maxWait := flags.Duration("max-wait", 10*time.Minute, "total rate limit wait")
	all := flags.Bool("all", false, "show all undeclared access")
	strict := flags.Bool("strict", false, "fail a preview on changes or renames")
	onlyInvites := flags.Bool("only-invites", false, "limit changes to organisation invitations")
	invitations := flags.Bool("check-invitations", false, "check every repository for pending invitations")
	maxRemovals := flags.Int("max-removals", 10, "maximum removals per run")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q, use hayward --help", flags.Arg(0))
	}
	if *maxChanges < 0 || *maxRemovals < 0 || *maxWait < 0 {
		return errors.New("limits cannot be negative")
	}
	limits := access.Limits{Changes: *maxChanges, Removals: *maxRemovals}
	token := os.Getenv("GITHUB_TOKEN")
	if *importing {
		if !config.ValidOrganization(*org) {
			return errors.New("--import requires a valid --org")
		}
		var bad string
		flags.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "import", "org", "max-wait", "include-roles":
			default:
				bad = f.Name
			}
		})
		if bad != "" {
			return fmt.Errorf("--import cannot be combined with --%s", bad)
		}
		if token == "" {
			return errors.New("GITHUB_TOKEN is required")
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
		_, err = out.Write(data)
		return err
	}
	if *includeRoles {
		return errors.New("--include-roles requires --import")
	}
	if *org != "" {
		return errors.New("--org is only used with --import")
	}
	if (*apply && (*strict || *validate)) || (*validate && (*onlyInvites || *strict)) {
		return errors.New("incompatible flags, use --help")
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
	if *validate {
		fmt.Fprintln(out, "Valid configuration for", head.Name)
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
	plan := access.Build(head, live)
	if *onlyInvites {
		plan.OnlyInvites()
	}
	plan.Render(out, *all, limits)
	fmt.Fprintf(os.Stderr, "\n%d requests in %s, %d REST and %d GraphQL left this hour\n", client.Requests, time.Since(started).Round(time.Second), client.Remaining["core"], client.Remaining["graphql"])

	if err := limits.Check(plan); err != nil {
		return err
	}
	if !*apply {
		fmt.Fprintln(out, "\nDry run. Use --apply to make changes.")
	}
	if len(plan.Blocked) > 0 {
		return fmt.Errorf("%d blocked", len(plan.Blocked))
	}
	if *apply && len(plan.Changes) > 0 {
		fmt.Fprintln(out, "\nAPPLY")
		if err := access.Apply(ctx, client, plan, live, limits, out); err != nil {
			return err
		}
	}
	if *strict && len(plan.Changes)+len(plan.Renamed) > 0 {
		return errors.New("GitHub does not match the configuration")
	}
	return nil
}
