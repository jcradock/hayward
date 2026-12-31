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
		fmt.Fprintln(flags.Output(), "Usage: hayward audit --user <login> [flags]\n\nInspect observed GitHub access and pending invitations for one user (read-only).\n\nFlags:")
		flags.PrintDefaults()
	}
	user := flags.String("user", "", "GitHub login to audit")
	file := flags.String("config", "hayward.yaml", "configuration file")
	maxWait := flags.Duration("max-wait", 10*time.Minute, "total rate limit wait")
	all := flags.Bool("all", false, "show all repositories in text output")
	jsonOut := flags.Bool("json", false, "write audit output as JSON")
	noColor := flags.Bool("no-color", false, "disable ANSI colour output")
	help, err := parseFlags(flags, args, out)
	if err != nil || help {
		return err
	}
	if !config.ValidLogin(*user) {
		return errors.New("audit requires a valid --user")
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
	if len(head.Repos) > 0 {
		resolveOrg.Repos = make(map[string]config.Repo, len(head.Repos))
		for key, repo := range head.Repos {
			resolveOrg.Repos[key] = config.Repo{Name: repo.Name}
		}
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
