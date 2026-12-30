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

	fmt.Fprintln(w, paint(c, ansiBold, p.Org))
	if p.DefaultRepoPermission != "" && p.DefaultRepoPermission != "none" {
		baseColor := ansiDim
		if p.DefaultRepoPermission == "admin" {
			baseColor = ansiBoldRed
		}
		fmt.Fprintf(w, "%s\n", paint(c, baseColor, fmt.Sprintf("Organisation base permission: %s (active members)", p.DefaultRepoPermission)))
	}
	if summary.TotalChanges > 0 {
		renderChanges(w, "CHANGE", p.Changes, summary, "", c)
		if err := opts.Limits.Check(p); err != nil {
			msg := fmt.Sprintf("Apply will stop before making any changes. %v", err)
			fmt.Fprintf(w, "  %s\n", paint(c, ansiBoldRed, msg))
		}
	}

	renderEffectiveAccess(w, p.EffectiveAccess, opts)
	renderPlanFindings(w, p, opts, "")

	if summary.InSync {
		fmt.Fprintf(w, "\n%s\n", paint(c, ansiGreen, "GitHub matches the configuration."))
		return
	}

	renderSummary(w, summary, p.EffectiveAccess.Summary, c)
}

func renderChanges(w io.Writer, title string, changes []Change, summary Summary, indent string, c bool) {
	renderChangesWithDetail(w, title, changes, summary, indent, c, nil)
}

func renderChangesWithDetail(w io.Writer, title string, changes []Change, summary Summary, indent string, c bool, detail func(int) string) {
	header := fmt.Sprintf("%s (%d: +%d add, ~%d modify, -%d remove", title, summary.TotalChanges, summary.Additions, summary.Modifications, summary.Removals)
	if summary.Risky > 0 {
		header += fmt.Sprintf("; %d risky", summary.Risky)
	}
	header += ")"
	fmt.Fprintf(w, "\n%s%s\n", indent, paint(c, ansiBold, header))
	for i, change := range changes {
		cl := classifyPreview(change)
		sign, code := "+", ansiGreen
		switch cl.Kind {
		case KindModification:
			sign, code = "~", ansiYellow
		case KindRemoval:
			sign, code = "-", ansiRed
		}
		line := fmt.Sprintf("%s  %s %s", indent, paint(c, code, sign), change.Text)
		if cl.Risky {
			tag := fmt.Sprintf("[risky: %s]", cl.RiskReason)
			line += " " + paint(c, ansiBoldRed, tag)
		}
		fmt.Fprintln(w, line)
		if detail != nil {
			if extra := detail(i); extra != "" {
				fmt.Fprintf(w, "%s      %s\n", indent, paint(c, ansiDim, extra))
			}
		}
	}
}

func renderFindingGroup(w io.Writer, title, sign, code string, lines []string, indent string, c bool) {
	if len(lines) == 0 {
		return
	}
	fmt.Fprintf(w, "\n%s%s\n", indent, paint(c, ansiBold, fmt.Sprintf("%s (%d)", title, len(lines))))
	for _, line := range lines {
		fmt.Fprintf(w, "%s  %s %s\n", indent, paint(c, code, sign), line)
	}
}

func renderUndeclaredFindings(w io.Writer, title string, findings []Finding, opts RenderOptions, indent string) {
	if len(findings) == 0 {
		return
	}
	c := opts.Color
	fmt.Fprintf(w, "\n%s%s\n", indent, paint(c, ansiBold, fmt.Sprintf("%s (%d)", title, len(findings))))
	for start := 0; start < len(findings); {
		end := start
		for end < len(findings) && findings[end].Kind == findings[start].Kind {
			end++
		}
		fmt.Fprintf(w, "%s  %s %d %s\n", indent, paint(c, ansiMagenta, "!"), end-start, findings[start].Kind)
		if opts.All {
			for _, finding := range findings[start:end] {
				fmt.Fprintf(w, "%s      %s\n", indent, finding.Text)
			}
		}
		start = end
	}
	if !opts.All {
		fmt.Fprintf(w, "%s  %s\n", indent, paint(c, ansiDim, "Run with --all to list them."))
	}
}

func renderPlanFindings(w io.Writer, p *Plan, opts RenderOptions, indent string) {
	c := opts.Color
	renderFindingGroup(w, "BLOCKED", "x", ansiBoldRed, p.Blocked, indent, c)
	renderFindingGroup(w, "WARNING", "!", ansiYellow, p.Warnings, indent, c)
	renderFindingGroup(w, "RENAMED", ">", ansiCyan, p.Renamed, indent, c)
	renderFindingGroup(w, "WAITING", "~", ansiYellow, p.Waiting, indent, c)
	renderUndeclaredFindings(w, "UNDECLARED", p.Undeclared, opts, indent)
}

const (
	maxCompactEffectiveGroups = 10
	maxCompactEffectiveRepos  = 3
)

type effectiveAccessGroup struct {
	User                  string
	Direction             AccessDirection
	Before                string
	After                 string
	Pending               bool
	AdminExposure         bool
	PossibleAdminExposure bool
	Certainty             AccessCertainty
	BeforeSource          string
	AfterSource           string
	Uncertainties         string
	Repos                 []string
	BaselineRepos         int
	HasNamedRepos         bool
}

func groupEffectiveChanges(changes []EffectiveAccessChange) []effectiveAccessGroup {
	var groups []effectiveAccessGroup
	index := map[string]int{}
	namedByUser := map[string]bool{}
	for _, ch := range changes {
		if ch.Repo != "" {
			namedByUser[ch.User] = true
		}
	}
	for _, ch := range changes {
		beforeSrc := formatAccessSources(ch.BeforeSources)
		afterSrc := formatAccessSources(ch.AfterSources)
		unc := strings.Join(ch.Uncertainties, ",")
		if ch.Repo == "" && ch.RepoCount > 0 {
			groups = append(groups, effectiveAccessGroup{
				User:                  ch.User,
				Direction:             ch.Direction,
				Before:                ch.Before,
				After:                 ch.After,
				Pending:               ch.Pending,
				AdminExposure:         ch.AdminExposure,
				PossibleAdminExposure: ch.PossibleAdminExposure,
				Certainty:             ch.Certainty,
				BeforeSource:          beforeSrc,
				AfterSource:           afterSrc,
				Uncertainties:         unc,
				BaselineRepos:         ch.RepoCount,
				HasNamedRepos:         namedByUser[ch.User] || len(ch.ExcludedRepos) > 0,
			})
			continue
		}
		key := strings.Join([]string{
			ch.User,
			string(ch.Direction),
			ch.Before,
			ch.After,
			fmt.Sprintf("%t", ch.Pending),
			fmt.Sprintf("%t", ch.AdminExposure),
			fmt.Sprintf("%t", ch.PossibleAdminExposure),
			string(ch.Certainty),
			beforeSrc,
			afterSrc,
			unc,
		}, "\x00")
		if idx, ok := index[key]; ok {
			groups[idx].Repos = append(groups[idx].Repos, ch.Repo)
			continue
		}
		index[key] = len(groups)
		groups = append(groups, effectiveAccessGroup{
			User:                  ch.User,
			Direction:             ch.Direction,
			Before:                ch.Before,
			After:                 ch.After,
			Pending:               ch.Pending,
			AdminExposure:         ch.AdminExposure,
			PossibleAdminExposure: ch.PossibleAdminExposure,
			Certainty:             ch.Certainty,
			BeforeSource:          beforeSrc,
			AfterSource:           afterSrc,
			Uncertainties:         unc,
			Repos:                 []string{ch.Repo},
		})
	}
	return groups
}

func formatAccessSources(sources []AccessSource) string {
	if len(sources) == 0 {
		return ""
	}
	labels := make([]string, len(sources))
	for i, s := range sources {
		labels[i] = s.Label
	}
	return strings.Join(labels, ", ")
}

func adminExposureParts(s EffectiveAccessSummary) []string {
	var parts []string
	if s.DefiniteAdminEscalations > 0 {
		parts = append(parts, plural(s.DefiniteAdminEscalations, "definite admin escalation", "definite admin escalations"))
	}
	if s.KnownAdminPaths > 0 {
		parts = append(parts, plural(s.KnownAdminPaths, "known admin path", "known admin paths"))
	}
	if s.PendingAdminPaths > 0 {
		parts = append(parts, plural(s.PendingAdminPaths, "pending admin path", "pending admin paths"))
	}
	if s.PossibleAdminPaths > 0 {
		parts = append(parts, plural(s.PossibleAdminPaths, "possible masked admin path", "possible masked admin paths"))
	}
	return parts
}

func renderEffectiveAccess(w io.Writer, ea EffectiveAccess, opts RenderOptions) {
	if len(ea.Changes) == 0 && len(ea.Notes) == 0 {
		return
	}
	renderEffectiveAccessChanges(w, "EFFECTIVE ACCESS", ea.Summary, ea.Changes, opts)
	for _, note := range ea.Notes {
		fmt.Fprintf(w, "  %s %s\n", paint(opts.Color, ansiDim, "Note:"), paint(opts.Color, ansiDim, note))
	}
}

func renderEffectiveAccessChanges(w io.Writer, title string, s EffectiveAccessSummary, changes []EffectiveAccessChange, opts RenderOptions) {
	c := opts.Color
	header := title
	if s.Total > 0 {
		detail := fmt.Sprintf("%s, %s", plural(s.People, "person", "people"), plural(s.Repositories, "repository", "repositories"))
		if adminParts := adminExposureParts(s); len(adminParts) > 0 {
			detail += "; " + strings.Join(adminParts, ", ")
		}
		header = fmt.Sprintf("%s (%s)", title, detail)
	}
	fmt.Fprintf(w, "\n%s\n", paint(c, ansiBold, header))

	groups := groupEffectiveChanges(changes)
	limit := len(groups)
	truncatedGroups := false
	if !opts.All && limit > maxCompactEffectiveGroups {
		limit = maxCompactEffectiveGroups
		truncatedGroups = true
	}
	truncatedRepos := false
	for _, g := range groups[:limit] {
		if !opts.All && len(g.Repos) > maxCompactEffectiveRepos {
			truncatedRepos = true
		}
		fmt.Fprintf(w, "  %s\n", formatEffectiveGroupLine(g, opts.All, c))
	}
	if truncatedGroups {
		fmt.Fprintf(w, "  %s\n", paint(c, ansiDim, fmt.Sprintf("... %s omitted.", plural(len(groups)-limit, "more entry", "more entries"))))
	}
	if truncatedGroups || truncatedRepos {
		fmt.Fprintf(w, "  %s\n", paint(c, ansiDim, "Run with --all to list all affected people and repositories."))
	}
}

func formatEffectiveGroupLine(g effectiveAccessGroup, all, color bool) string {
	var repoText string
	switch {
	case g.BaselineRepos > 0:
		if g.HasNamedRepos {
			repoText = plural(g.BaselineRepos, "other organisation repository", "other organisation repositories")
		} else {
			repoText = plural(g.BaselineRepos, "organisation repository", "organisation repositories")
		}
	case len(g.Repos) == 1:
		repoText = g.Repos[0]
	case all || len(g.Repos) <= maxCompactEffectiveRepos:
		repoText = fmt.Sprintf("%s (%s)", plural(len(g.Repos), "repository", "repositories"), strings.Join(g.Repos, ", "))
	default:
		shown := strings.Join(g.Repos[:maxCompactEffectiveRepos], ", ")
		repoText = fmt.Sprintf("%s (%s, +%d more)", plural(len(g.Repos), "repository", "repositories"), shown, len(g.Repos)-maxCompactEffectiveRepos)
	}

	var action, actionColor string
	uncertainBound := strings.Contains(g.Uncertainties, "masked_team_grant") || strings.Contains(g.Uncertainties, "ambiguous_direct_access")
	switch {
	case g.Pending:
		actionColor = ansiYellow
		switch {
		case uncertainBound && g.Before == "" && g.After == "":
			action = fmt.Sprintf("pending possible access on %s via %s", repoText, g.AfterSource)
		case uncertainBound && g.Before == "":
			action = fmt.Sprintf("pending at least %s on %s via %s", g.After, repoText, g.AfterSource)
		case uncertainBound && g.After == "":
			action = fmt.Sprintf("pending uncertain %s -> %s on %s", g.Before, g.AfterSource, repoText)
		case uncertainBound:
			action = fmt.Sprintf("pending uncertain %s -> at least %s on %s via %s", g.Before, g.After, repoText, g.AfterSource)
		case g.Before == "":
			action = fmt.Sprintf("pending %s on %s", g.After, repoText)
			if g.AfterSource != "" {
				action += " via " + g.AfterSource
			}
		default:
			action = fmt.Sprintf("pending %s -> %s on %s", g.Before, g.After, repoText)
			if g.AfterSource != "" {
				action += " via " + g.AfterSource
			}
		}
	case g.Direction == AccessGain:
		actionColor = ansiGreen
		action = fmt.Sprintf("gains %s on %s", g.After, repoText)
		if g.AfterSource != "" {
			action += " via " + g.AfterSource
		}
	case g.Direction == AccessUpgrade:
		actionColor = ansiYellow
		action = fmt.Sprintf("upgrades %s -> %s on %s", g.Before, g.After, repoText)
		if g.AfterSource != "" {
			action += " via " + g.AfterSource
		}
	case g.Direction == AccessDowngrade:
		actionColor = ansiRed
		action = fmt.Sprintf("downgrades %s -> %s on %s", g.Before, g.After, repoText)
		if g.AfterSource != "" {
			action += " via " + g.AfterSource
		}
		if g.BeforeSource != "" && g.BeforeSource != g.AfterSource {
			action += fmt.Sprintf(" (was %s)", g.BeforeSource)
		}
	case g.Direction == AccessLoss:
		actionColor = ansiRed
		action = fmt.Sprintf("loses known %s on %s", g.Before, repoText)
		if g.BeforeSource != "" {
			action += fmt.Sprintf(" (was %s)", g.BeforeSource)
		}
	case g.Direction == AccessRetained:
		actionColor = ansiCyan
		action = fmt.Sprintf("retains %s on %s", g.After, repoText)
		if g.AfterSource != "" {
			action += " via " + g.AfterSource
		}
		if g.BeforeSource != "" && g.BeforeSource != g.AfterSource {
			action += fmt.Sprintf(" (was %s)", g.BeforeSource)
		}
	default:
		actionColor = ansiYellow
		switch {
		case uncertainBound && g.Before == "" && g.After == "":
			action = fmt.Sprintf("possible access on %s via %s", repoText, g.AfterSource)
		case uncertainBound && g.Before == "":
			action = fmt.Sprintf("gains at least %s on %s via %s", g.After, repoText, g.AfterSource)
		case g.After == "":
			action = fmt.Sprintf("uncertain %s -> %s on %s", g.Before, g.AfterSource, repoText)
			if g.BeforeSource != "" {
				action += fmt.Sprintf(" (was %s)", g.BeforeSource)
			}
		case uncertainBound:
			action = fmt.Sprintf("uncertain %s -> at least %s on %s via %s", g.Before, g.After, repoText, g.AfterSource)
			if g.BeforeSource != "" && g.BeforeSource != g.AfterSource && g.Before != g.After {
				action += fmt.Sprintf(" (was %s)", g.BeforeSource)
			}
		default:
			action = fmt.Sprintf("changes %s -> %s on %s", g.Before, g.After, repoText)
			if g.AfterSource != "" {
				action += " via " + g.AfterSource
			}
		}
	}

	tag, tagColor := effectiveTag(g)
	line := fmt.Sprintf("%s: %s", g.User, paint(color, actionColor, action))
	if tag != "" {
		line += " " + paint(color, tagColor, tag)
	}
	return line
}

func effectiveTag(g effectiveAccessGroup) (string, string) {
	if g.AdminExposure {
		switch g.Certainty {
		case CertaintyDefinite:
			return "[definite admin escalation]", ansiBoldRed
		case CertaintyKnownPath:
			return "[known admin path]", ansiBoldRed
		case CertaintyPending:
			return "[pending admin path]", ansiBoldRed
		}
	}
	if g.PossibleAdminExposure {
		if g.Pending {
			return "[pending possible masked admin path]", ansiBoldRed
		}
		return "[possible masked admin path]", ansiBoldRed
	}
	if g.Pending {
		if strings.Contains(g.Uncertainties, "masked_team_grant") {
			return "[pending possible masked team grant]", ansiYellow
		}
		return "[pending acceptance]", ansiYellow
	}
	if g.Direction == AccessChange {
		var reasons []string
		if strings.Contains(g.Uncertainties, "ambiguous_direct_access") {
			reasons = append(reasons, "ambiguous direct access")
		}
		if strings.Contains(g.Uncertainties, "masked_team_grant") {
			reasons = append(reasons, "possible masked team grant")
		}
		if len(reasons) > 0 {
			return "[" + strings.Join(reasons, ", ") + "]", ansiYellow
		}
		return "[uncertain rank]", ansiYellow
	}
	if (g.Direction == AccessGain || g.Direction == AccessUpgrade) && g.Certainty == CertaintyDefinite {
		return "[definite escalation]", ansiYellow
	}
	return "", ""
}

func formatChangeBreakdown(s Summary, color bool) string {
	parts := []string{
		paint(color, ansiGreen, plural(s.Additions, "addition", "additions")),
		paint(color, ansiYellow, plural(s.Modifications, "modification", "modifications")),
		paint(color, ansiRed, plural(s.Removals, "removal", "removals")),
	}
	breakdown := strings.Join(parts, ", ")
	if s.Risky > 0 {
		breakdown += "; " + paint(color, ansiBoldRed, fmt.Sprintf("%d risky", s.Risky))
	}
	return breakdown
}

func renderSummary(w io.Writer, s Summary, ea EffectiveAccessSummary, color bool) {
	fmt.Fprintf(w, "\n%s\n", paint(color, ansiBold, "SUMMARY"))
	fmt.Fprintf(w, "  Changes: %d total (%s)\n", s.TotalChanges, formatChangeBreakdown(s, color))
	renderSummaryTail(w, s, ea, nil, color)
}

func renderSummaryTail(w io.Writer, s Summary, ea EffectiveAccessSummary, extraOther []string, color bool) {
	if ea.Total > 0 {
		eaLine := fmt.Sprintf("%s, %s", plural(ea.People, "person", "people"), plural(ea.Repositories, "repository", "repositories"))
		if adminParts := adminExposureParts(ea); len(adminParts) > 0 {
			eaLine += " (" + paint(color, ansiBoldRed, strings.Join(adminParts, ", ")) + ")"
		}
		fmt.Fprintf(w, "  Effective access: %s\n", eaLine)
	}

	var other []string
	if s.Blocked > 0 {
		other = append(other, paint(color, ansiBoldRed, fmt.Sprintf("%d blocked", s.Blocked)))
	}
	other = append(other, extraOther...)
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
	if ea.AdminExposures > 0 || ea.PossibleAdminPaths > 0 {
		note := fmt.Sprintf("Review the %s in EFFECTIVE ACCESS before applying.", joinList(adminExposureParts(ea)))
		fmt.Fprintf(w, "  %s\n", paint(color, ansiBoldRed, note))
	}
}

func plural(n int, singular, many string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", singular)
	}
	return fmt.Sprintf("%d %s", n, many)
}
