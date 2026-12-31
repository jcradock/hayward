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
	"strings"
	"time"

	"github.com/jcradock/hayward/internal/config"
	"github.com/jcradock/hayward/internal/github"
)

var nowUTC = func() time.Time { return time.Now().UTC() }

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		printRootUsage(out)
		return nil
	}
	switch args[0] {
	case "plan":
		return runPlan(ctx, args[1:], out)
	case "apply":
		return runApply(ctx, args[1:], out)
	case "validate":
		return runValidate(args[1:], out)
	case "import":
		return runImport(ctx, args[1:], out)
	case "audit":
		return runAudit(ctx, args[1:], out)
	case "version":
		return runVersion(args[1:], out)
	}
	if strings.HasPrefix(args[0], "-") {
		flags := flag.NewFlagSet("hayward", flag.ContinueOnError)
		flags.Usage = func() { printRootUsage(flags.Output()) }
		showVersion := flags.Bool("version", false, "print version and build information")
		help, err := parseFlags(flags, args, out)
		if err != nil || help {
			return err
		}
		if *showVersion {
			_, err := fmt.Fprintln(out, versionString())
			return err
		}
		return fmt.Errorf("unexpected argument %q, use hayward --help", args[0])
	}
	return fmt.Errorf("unknown command %q, use hayward --help", args[0])
}

func printRootUsage(w io.Writer) {
	fmt.Fprint(w, `Usage: hayward <command> [flags]
       hayward --version

Manage GitHub organisation access from YAML.

Commands:
  plan      Preview GitHub access changes (read-only)
  apply     Apply planned access changes to GitHub
  validate  Check configuration offline without GITHUB_TOKEN
  import    Export existing GitHub access as YAML
  audit     Inspect observed GitHub access for one user or repository (read-only)
  version   Print version and build information

Flags:
  --version
        print version and build information

Run "hayward <command> --help" for command flags.
`)
}

func parseFlags(flags *flag.FlagSet, args []string, out io.Writer) (bool, error) {
	flags.SetOutput(io.Discard)
	err := flags.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		flags.SetOutput(out)
		flags.Usage()
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("%w, use %s --help", err, flags.Name())
	}
	if flags.NArg() > 0 {
		return false, fmt.Errorf("unexpected argument %q, use %s --help", flags.Arg(0), flags.Name())
	}
	return false, nil
}

func loadConfig(path string) (*config.Org, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return config.Load(root.FS(), filepath.Base(path))
}

func printRequestStats(client *github.Client, started time.Time) {
	fmt.Fprintf(os.Stderr, "\n%d requests in %s, %d REST and %d GraphQL left this hour\n", client.Requests, time.Since(started).Round(time.Second), client.Remaining["core"], client.Remaining["graphql"])
}
