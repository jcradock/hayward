package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/jcradock/hayward/internal/access"
)

func runValidate(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("hayward validate", flag.ContinueOnError)
	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), "Usage: hayward validate [flags]\n\nCheck configuration offline without GITHUB_TOKEN.\n\nFlags:")
		flags.PrintDefaults()
	}
	file := flags.String("config", "hayward.yaml", "configuration file")
	noColor := flags.Bool("no-color", false, "disable ANSI colour output")
	help, err := parseFlags(flags, args, out)
	if err != nil || help {
		return err
	}
	head, err := loadConfig(*file)
	if err != nil {
		return err
	}
	color := access.ColorEnabled(out, *noColor, os.Getenv)
	_, err = fmt.Fprintln(out, access.FormatSuccess("Valid configuration for "+head.Name, color))
	return err
}
