package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
)

func runApply(ctx context.Context, args []string, out io.Writer) error {
	flags := flag.NewFlagSet("hayward apply", flag.ContinueOnError)
	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), "Usage: hayward apply [flags]\n\nApply planned GitHub access changes using GITHUB_TOKEN.\n\nFlags:")
		flags.PrintDefaults()
	}
	var opts reconcileOptions
	opts.registerFlags(flags, "write apply output as JSON")
	verify := flags.Bool("verify", false, "re-read GitHub after applying to verify managed state")
	enforceOffboarding := flags.Bool("enforce-offboarding", false, "fail verification if a removed or converted user retains unexpected access or unverifiable visibility")
	expectReviewID := flags.String("expect-review-id", "", "require the fresh plan review_id to match before applying")
	help, err := parseFlags(flags, args, out)
	if err != nil || help {
		return err
	}
	if err := opts.validateLimits(flags); err != nil {
		return err
	}
	expectReviewSet := false
	flags.Visit(func(fl *flag.Flag) {
		if fl.Name == "expect-review-id" {
			expectReviewSet = true
		}
	})
	if expectReviewSet && strings.TrimSpace(*expectReviewID) == "" {
		return errors.New("--expect-review-id cannot be empty")
	}
	if *enforceOffboarding && !*verify {
		return errors.New("--enforce-offboarding requires --verify")
	}
	opts.apply = true
	opts.verify = *verify
	opts.enforceOffboarding = *enforceOffboarding
	opts.expectedReviewID = strings.TrimSpace(*expectReviewID)
	return runReconcile(ctx, opts, out)
}
