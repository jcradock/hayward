package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/jcradock/hayward/internal/access"
	"github.com/jcradock/hayward/internal/config"
	"github.com/jcradock/hayward/internal/github"
)

func runImport(ctx context.Context, args []string, out io.Writer) error {
	flags := flag.NewFlagSet("hayward import", flag.ContinueOnError)
	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), "Usage: hayward import --org <org> [flags]\n\nExport existing GitHub access as YAML (writes hayward.yaml by default).\n\nFlags:")
		flags.PrintDefaults()
	}
	org := flags.String("org", "", "organisation to import")
	output := flags.String("output", "hayward.yaml", "output file, or - for stdout")
	includeRoles := flags.Bool("include-roles", false, "import direct organisation role assignments (requires role access)")
	maxWait := flags.Duration("max-wait", 10*time.Minute, "total rate limit wait")
	noColor := flags.Bool("no-color", false, "disable ANSI colour output")
	help, err := parseFlags(flags, args, out)
	if err != nil || help {
		return err
	}
	if !config.ValidOrganization(*org) {
		return errors.New("import requires a valid --org")
	}
	if *output == "" {
		return errors.New("--output cannot be empty")
	}
	if *maxWait < 0 {
		return errors.New("limits cannot be negative")
	}
	token := os.Getenv("GITHUB_TOKEN")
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
