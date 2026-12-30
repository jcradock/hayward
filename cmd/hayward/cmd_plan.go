package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
)

func runPlan(ctx context.Context, args []string, out io.Writer) error {
	flags := flag.NewFlagSet("hayward plan", flag.ContinueOnError)
	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), "Usage: hayward plan [flags]\n\nPreview GitHub access changes using GITHUB_TOKEN (read-only).\n\nFlags:")
		flags.PrintDefaults()
	}
	var opts reconcileOptions
	opts.registerFlags(flags, "write plan output as JSON")
	baseConfig := flags.String("base-config", "", "base configuration file to distinguish proposed changes from pre-existing drift")
	strict := flags.Bool("strict", false, "fail on changes or renames")
	help, err := parseFlags(flags, args, out)
	if err != nil || help {
		return err
	}
	if err := opts.validateLimits(flags); err != nil {
		return err
	}
	baseConfigSet := false
	flags.Visit(func(fl *flag.Flag) {
		if fl.Name == "base-config" {
			baseConfigSet = true
		}
	})
	if baseConfigSet && strings.TrimSpace(*baseConfig) == "" {
		return errors.New("--base-config cannot be empty")
	}
	opts.baseConfigPath = strings.TrimSpace(*baseConfig)
	opts.strict = *strict
	return runReconcile(ctx, opts, out)
}
