package main

import (
	"context"
	"flag"
	"fmt"
	"io"
)

func runPlan(ctx context.Context, args []string, out io.Writer) error {
	flags := flag.NewFlagSet("hayward plan", flag.ContinueOnError)
	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), "Usage: hayward plan [flags]\n\nPreview GitHub access changes using GITHUB_TOKEN (read-only).\n\nFlags:")
		flags.PrintDefaults()
	}
	var opts reconcileOptions
	opts.registerFlags(flags, "write plan output as JSON")
	strict := flags.Bool("strict", false, "fail on changes or renames")
	help, err := parseFlags(flags, args, out)
	if err != nil || help {
		return err
	}
	if err := opts.validateLimits(flags); err != nil {
		return err
	}
	opts.strict = *strict
	return runReconcile(ctx, opts, out)
}
