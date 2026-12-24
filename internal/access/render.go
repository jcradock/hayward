package access

import (
	"fmt"
	"io"
	"strings"
)

const (
	ansiReset   = "\x1b[0m"
	ansiBold    = "\x1b[1m"
	ansiDim     = "\x1b[2m"
	ansiRed     = "\x1b[31m"
	ansiBoldRed = "\x1b[1;31m"
	ansiGreen   = "\x1b[32m"
	ansiYellow  = "\x1b[33m"
	ansiMagenta = "\x1b[35m"
	ansiCyan    = "\x1b[36m"
)

// RenderOptions controls human-readable plan rendering.
type RenderOptions struct {
	All    bool
	Limits Limits
	Color  bool
}

// ColorEnabled reports whether ANSI colour output should be used for w.
// Colour is disabled if noColor is true, NO_COLOR is set to a non-empty value,
// TERM is "dumb", or w is not an interactive terminal.
func ColorEnabled(w io.Writer, noColor bool, getenv func(string) string) bool {
	return colorEnabled(w, noColor, getenv, IsTerminal)
}

func colorEnabled(w io.Writer, noColor bool, getenv func(string) string, isTTY func(io.Writer) bool) bool {
	if noColor {
		return false
	}
	if getenv != nil {
		if getenv("NO_COLOR") != "" || getenv("TERM") == "dumb" {
			return false
		}
	}
	return isTTY(w)
}

func paint(color bool, code, text string) string {
	if !color || text == "" {
		return text
	}
	return code + text + ansiReset
}

// FormatHeader styles a top-level heading when colour is enabled.
func FormatHeader(text string, color bool) string {
	return paint(color, ansiBold, text)
}

// FormatSuccess styles a positive status line when colour is enabled.
func FormatSuccess(text string, color bool) string {
	return paint(color, ansiGreen, text)
}

// FormatHint styles a secondary guidance line when colour is enabled.
func FormatHint(text string, color bool) string {
	return paint(color, ansiDim, text)
}

// StyleApplyWriter wraps w to tastefully colour apply progress lines when colour is enabled.
func StyleApplyWriter(w io.Writer, color bool) io.Writer {
	if !color {
		return w
	}
	return &applyStyleWriter{w: w}
}

type applyStyleWriter struct {
	w   io.Writer
	buf string
}

func (s *applyStyleWriter) Write(p []byte) (int, error) {
	s.buf += string(p)
	for {
		i := strings.IndexByte(s.buf, '\n')
		if i < 0 {
			break
		}
		line := s.buf[:i+1]
		s.buf = s.buf[i+1:]
		switch {
		case strings.HasPrefix(line, "  done: "):
			line = "  " + paint(true, ansiGreen, "done:") + line[len("  done:"):]
		case strings.HasPrefix(line, "  failed: "):
			line = "  " + paint(true, ansiBoldRed, "failed:") + line[len("  failed:"):]
		}
		if _, err := io.WriteString(s.w, line); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

// Render writes a plain-text plan report to w without ANSI colour codes.
func (p *Plan) Render(w io.Writer, all bool, limits Limits) {
	p.RenderWithOptions(w, RenderOptions{All: all, Limits: limits})
}

// Group downgrades with removals so the preview matches --max-removals.
func classifyPreview(change Change) Classification {
	cl := Classify(change)
	if change.Removal {
		cl.Kind = KindRemoval
	}
	return cl
}

// RenderWithOptions writes a human-readable, accessible plan report to w.
func (p *Plan) RenderWithOptions(w io.Writer, opts RenderOptions) {
	c := opts.Color
	summary := p.summarize(classifyPreview)

	section := func(title string, count int) bool {
		if count > 0 {
			fmt.Fprintf(w, "\n%s\n", paint(c, ansiBold, fmt.Sprintf("%s (%d)", title, count)))
		}
		return count > 0
	}

	fmt.Fprintln(w, paint(c, ansiBold, p.Org))
	if summary.TotalChanges > 0 {
		header := fmt.Sprintf("CHANGE (%d: +%d add, ~%d modify, -%d remove", summary.TotalChanges, summary.Additions, summary.Modifications, summary.Removals)
		if summary.Risky > 0 {
			header += fmt.Sprintf("; %d risky", summary.Risky)
		}
		header += ")"
		fmt.Fprintf(w, "\n%s\n", paint(c, ansiBold, header))
		for _, change := range p.Changes {
			cl := classifyPreview(change)
			sign, code := "+", ansiGreen
			switch cl.Kind {
			case KindModification:
				sign, code = "~", ansiYellow
			case KindRemoval:
				sign, code = "-", ansiRed
			}
			line := fmt.Sprintf("  %s %s", paint(c, code, sign), change.Text)
			if cl.Risky {
				tag := fmt.Sprintf("[risky: %s]", cl.RiskReason)
				line += " " + paint(c, ansiBoldRed, tag)
			}
			fmt.Fprintln(w, line)
		}
		if err := opts.Limits.Check(p); err != nil {
			msg := fmt.Sprintf("Apply will stop before making any changes. %v", err)
			fmt.Fprintf(w, "  %s\n", paint(c, ansiBoldRed, msg))
		}
	}

	for _, group := range []struct {
		title, sign, code string
		lines             []string
	}{
		{"BLOCKED", "x", ansiBoldRed, p.Blocked},
		{"RENAMED", ">", ansiCyan, p.Renamed},
		{"WAITING", "~", ansiYellow, p.Waiting},
	} {
		if section(group.title, len(group.lines)) {
			for _, line := range group.lines {
				fmt.Fprintf(w, "  %s %s\n", paint(c, group.code, group.sign), line)
			}
		}
	}

	if section("UNDECLARED", len(p.Undeclared)) {
		for start := 0; start < len(p.Undeclared); {
			end := start
			for end < len(p.Undeclared) && p.Undeclared[end].Kind == p.Undeclared[start].Kind {
				end++
			}
			fmt.Fprintf(w, "  %s %d %s\n", paint(c, ansiMagenta, "!"), end-start, p.Undeclared[start].Kind)
			for _, finding := range p.Undeclared[start:end] {
				if opts.All {
					fmt.Fprintf(w, "      %s\n", finding.Text)
				}
			}
			start = end
		}
		if !opts.All {
			fmt.Fprintf(w, "  %s\n", paint(c, ansiDim, "Run with --all to list them."))
		}
	}

	if summary.InSync {
		fmt.Fprintf(w, "\n%s\n", paint(c, ansiGreen, "GitHub matches the configuration."))
		return
	}

	renderSummary(w, summary, c)
}

func renderSummary(w io.Writer, s Summary, color bool) {
	fmt.Fprintf(w, "\n%s\n", paint(color, ansiBold, "SUMMARY"))
	parts := []string{
		paint(color, ansiGreen, plural(s.Additions, "addition", "additions")),
		paint(color, ansiYellow, plural(s.Modifications, "modification", "modifications")),
		paint(color, ansiRed, plural(s.Removals, "removal", "removals")),
	}
	breakdown := strings.Join(parts, ", ")
	if s.Risky > 0 {
		breakdown += "; " + paint(color, ansiBoldRed, fmt.Sprintf("%d risky", s.Risky))
	}
	fmt.Fprintf(w, "  Changes: %d total (%s)\n", s.TotalChanges, breakdown)

	var other []string
	if s.Blocked > 0 {
		other = append(other, paint(color, ansiBoldRed, fmt.Sprintf("%d blocked", s.Blocked)))
	}
	if s.Renamed > 0 {
		other = append(other, paint(color, ansiCyan, fmt.Sprintf("%d renamed", s.Renamed)))
	}
	if s.Waiting > 0 {
		other = append(other, paint(color, ansiYellow, fmt.Sprintf("%d waiting", s.Waiting)))
	}
	if s.Undeclared > 0 {
		other = append(other, paint(color, ansiMagenta, fmt.Sprintf("%d undeclared", s.Undeclared)))
	}
	if len(other) > 0 {
		fmt.Fprintf(w, "  Other: %s\n", strings.Join(other, ", "))
	}
	if s.Risky > 0 {
		note := fmt.Sprintf("Review the %s marked [risky: ...] before applying.", plural(s.Risky, "risky change", "risky changes"))
		fmt.Fprintf(w, "  %s\n", paint(color, ansiBoldRed, note))
	}
}

func plural(n int, singular, many string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", singular)
	}
	return fmt.Sprintf("%d %s", n, many)
}
