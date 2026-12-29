package main

import (
	"flag"
	"fmt"
	"io"
	"runtime"
	"runtime/debug"
	"strings"
)

var (
	version = "dev"
	commit  = "unknown"
)

func runVersion(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("hayward version", flag.ContinueOnError)
	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), "Usage: hayward version\n\nPrint version and build information offline.")
	}
	help, err := parseFlags(flags, args, out)
	if err != nil || help {
		return err
	}
	_, err = fmt.Fprintln(out, versionString())
	return err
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
