package access

import (
	"fmt"
	"io"
)

func (p *Plan) Render(w io.Writer, all bool, limits Limits) {
	section := func(title string, count int) bool {
		if count > 0 {
			fmt.Fprintf(w, "\n%s (%d)\n", title, count)
		}
		return count > 0
	}
	fmt.Fprintln(w, p.Org)
	if section("CHANGE", len(p.Changes)) {
		for _, change := range p.Changes {
			sign := "+"
			if change.Removal {
				sign = "-"
			}
			fmt.Fprintf(w, "  %s %s\n", sign, change.Text)
		}
		if err := limits.Check(p); err != nil {
			fmt.Fprintf(w, "  Apply will stop before making any changes. %v\n", err)
		}
	}
	for _, group := range []struct {
		title, sign string
		lines       []string
	}{{"BLOCKED", "x", p.Blocked}, {"RENAMED", ">", p.Renamed}, {"WAITING", "~", p.Waiting}} {
		if section(group.title, len(group.lines)) {
			for _, line := range group.lines {
				fmt.Fprintf(w, "  %s %s\n", group.sign, line)
			}
		}
	}
	if section("UNDECLARED", len(p.Undeclared)) {
		for start := 0; start < len(p.Undeclared); {
			end := start
			for end < len(p.Undeclared) && p.Undeclared[end].Kind == p.Undeclared[start].Kind {
				end++
			}
			fmt.Fprintf(w, "  ! %d %s\n", end-start, p.Undeclared[start].Kind)
			for _, finding := range p.Undeclared[start:end] {
				if all {
					fmt.Fprintf(w, "      %s\n", finding.Text)
				}
			}
			start = end
		}
		if !all {
			fmt.Fprintln(w, "  Run with --all to list them.")
		}
	}
	if len(p.Changes)+len(p.Blocked)+len(p.Renamed)+len(p.Waiting)+len(p.Undeclared) == 0 {
		fmt.Fprintln(w, "\nGitHub matches the configuration.")
	}
}
