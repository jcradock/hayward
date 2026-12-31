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

func runAudit(ctx context.Context, args []string, out io.Writer) error {
	flags := flag.NewFlagSet("hayward audit", flag.ContinueOnError)
	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), "Usage: hayward audit (--user <login> | --repo <repo>) [flags]\n\nInspect observed GitHub access and pending invitations for one user or repository (read-only).\n\nFlags:")
		flags.PrintDefaults()
	}
	user := flags.String("user", "", "GitHub login to audit")
	repo := flags.String("repo", "", "repository name to audit")
	file := flags.String("config", "hayward.yaml", "configuration file")
	maxWait := flags.Duration("max-wait", 10*time.Minute, "total rate limit wait")
	all := flags.Bool("all", false, "show all entries in text output")
	jsonOut := flags.Bool("json", false, "write audit output as JSON")
	noColor := flags.Bool("no-color", false, "disable ANSI colour output")
	help, err := parseFlags(flags, args, out)
	if err != nil || help {
		return err
	}
	userSet, repoSet := false, false
	flags.Visit(func(fl *flag.Flag) {
		switch fl.Name {
		case "user":
			userSet = true
		case "repo":
			repoSet = true
		}
	})
	if userSet && repoSet {
		return errors.New("audit accepts either --user or --repo, not both")
	}
	if !userSet && !repoSet {
		return errors.New("audit requires --user or --repo")
	}
	if userSet && !config.ValidLogin(*user) {
		return errors.New("audit requires a valid --user")
	}
	if repoSet && !config.ValidRepository(*repo) {
		return errors.New("audit requires a valid --repo")
	}
	if *maxWait < 0 {
		return errors.New("limits cannot be negative")
	}
	head, err := loadConfig(*file)
	if err != nil {
		return err
	}
	token := os.Getenv("GITHUB_TOKEN")
	if token == "" {
		return errors.New("GITHUB_TOKEN is required")
	}
	client := github.NewClient(token, *maxWait, os.Stderr)
	started := time.Now()
	now := nowUTC().UTC()
	live, err := client.Fetch(ctx, head.Name, head.ManagesRoles())
	if err != nil {
		return err
	}
	resolveOrg := &config.Org{Name: head.Name}
	if len(head.Repos) > 0 || repoSet {
		resolveOrg.Repos = make(map[string]config.Repo, len(head.Repos)+1)
		for key, declared := range head.Repos {
			resolveOrg.Repos[key] = config.Repo{Name: declared.Name}
		}
		if repoSet {
			repoKey := config.Key(*repo)
			if _, exists := resolveOrg.Repos[repoKey]; !exists {
				resolveOrg.Repos[repoKey] = config.Repo{Name: *repo}
			}
		}
	}
	if repoSet {
		if err := client.Resolve(ctx, live, resolveOrg, false, config.Key(*repo)); err != nil {
			return err
		}
		printRequestStats(client, started)
		report, err := access.AuditRepoWithOptions(head, live, *repo, access.AuditRepoOptions{
			Now:                now,
			CompactBaseMembers: !*all && !*jsonOut,
		})
		if err != nil {
			return err
		}
		if *jsonOut {
			return access.WriteRepoAuditJSON(out, report)
		}
		access.RenderRepoAudit(out, report, access.RenderOptions{All: *all, Color: access.ColorEnabled(out, *noColor, os.Getenv)})
		return nil
	}
	if err := client.Resolve(ctx, live, resolveOrg, true); err != nil {
		return err
	}
	printRequestStats(client, started)

	report := access.AuditUserAt(head, live, *user, now)
	if *jsonOut {
		return access.WriteAuditJSON(out, report)
	}
	access.RenderUserAudit(out, report, access.RenderOptions{All: *all, Color: access.ColorEnabled(out, *noColor, os.Getenv)})
	return nil
}
