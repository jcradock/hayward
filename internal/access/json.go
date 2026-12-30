package access

import (
	"context"
	"encoding/json"
	"io"

	"github.com/jcradock/hayward/internal/github"
)

// JSONSchemaVersion is the schema version emitted by --json output.
const JSONSchemaVersion = 1

// JSONOptions captures the CLI execution options reflected in JSON output.
type JSONOptions struct {
	Apply              bool
	Strict             bool
	OnlyInvites        bool
	Verify             bool
	EnforceOffboarding bool
	Limits             Limits
	ExpectedReviewID   string
	Comparison         *PlanComparison
}

// JSONReport is the stable machine-readable output for preview and apply runs.
type JSONReport struct {
	SchemaVersion         int                 `json:"schema_version"`
	Mode                  string              `json:"mode"`
	Organization          string              `json:"organization"`
	DefaultRepoPermission string              `json:"default_repository_permission,omitempty"`
	ReviewID              string              `json:"review_id"`
	ExpectedReviewID      string              `json:"expected_review_id,omitempty"`
	OK                    bool                `json:"ok"`
	Error                 string              `json:"error,omitempty"`
	DryRun                bool                `json:"dry_run"`
	Strict                bool                `json:"strict"`
	OnlyInvites           bool                `json:"only_invites"`
	Verify                bool                `json:"verify"`
	EnforceOffboarding    bool                `json:"enforce_offboarding,omitempty"`
	Limits                JSONLimits          `json:"limits"`
	Summary               JSONSummary         `json:"summary"`
	Changes               []JSONChange        `json:"changes"`
	EffectiveAccess       EffectiveAccess     `json:"effective_access"`
	Warnings              []string            `json:"warnings,omitempty"`
	Blocked               []string            `json:"blocked"`
	Renamed               []string            `json:"renamed"`
	Waiting               []string            `json:"waiting"`
	Undeclared            []JSONFinding       `json:"undeclared"`
	BaseComparison        *JSONBaseComparison `json:"base_comparison,omitempty"`
	Apply                 *JSONApply          `json:"apply,omitempty"`
	Verification          *JSONVerification   `json:"verification,omitempty"`
}

// JSONLimits records configured limits and whether the plan exceeds them.
type JSONLimits struct {
	MaxChanges        int    `json:"max_changes"`
	MaxRemovals       int    `json:"max_removals"`
	MaxAdminExposures *int   `json:"max_admin_exposures,omitempty"`
	Changes           int    `json:"changes"`
	Removals          int    `json:"removals"`
	AdminExposures    int    `json:"admin_exposures"`
	Exceeded          bool   `json:"exceeded"`
	Error             string `json:"error,omitempty"`
}

// JSONSummary mirrors Summary with stable snake_case JSON fields.
type JSONSummary struct {
	TotalChanges  int  `json:"total_changes"`
	Additions     int  `json:"additions"`
	Modifications int  `json:"modifications"`
	Removals      int  `json:"removals"`
	Risky         int  `json:"risky"`
	Blocked       int  `json:"blocked"`
	Renamed       int  `json:"renamed"`
	Waiting       int  `json:"waiting"`
	Undeclared    int  `json:"undeclared"`
	InSync        bool `json:"in_sync"`
}

// JSONChange describes a single planned change in JSON output.
type JSONChange struct {
	Op         string       `json:"op"`
	Kind       ChangeKind   `json:"kind"`
	Origin     ChangeOrigin `json:"origin,omitempty"`
	Removal    bool         `json:"removal"`
	Risky      bool         `json:"risky"`
	RiskReason string       `json:"risk_reason,omitempty"`
	Text       string       `json:"text"`
	Team       string       `json:"team,omitempty"`
	FromTeam   string       `json:"from_team,omitempty"`
	User       string       `json:"user,omitempty"`
	Repo       string       `json:"repo,omitempty"`
	Permission string       `json:"permission,omitempty"`
	Teams      []string     `json:"teams,omitempty"`
}

// JSONFinding describes a single undeclared access finding.
type JSONFinding struct {
	Kind string `json:"kind"`
	Text string `json:"text"`
}

// JSONApply records the outcome of an --apply run.
type JSONApply struct {
	Attempted bool              `json:"attempted"`
	Applied   int               `json:"applied"`
	Failed    int               `json:"failed"`
	Skipped   int               `json:"skipped"`
	Error     string            `json:"error,omitempty"`
	Results   []JSONApplyResult `json:"results"`
}

// JSONApplyResult records the per-change outcome during --apply.
type JSONApplyResult struct {
	Op         string     `json:"op"`
	Kind       ChangeKind `json:"kind"`
	Risky      bool       `json:"risky"`
	RiskReason string     `json:"risk_reason,omitempty"`
	Text       string     `json:"text"`
	Status     string     `json:"status"`
	Error      string     `json:"error,omitempty"`
}

// BuildJSONReport builds a deterministic, non-null JSONReport for plan.
func BuildJSONReport(plan *Plan, opts JSONOptions, apply *JSONApply, runErr error) JSONReport {
	mode := "preview"
	if opts.Apply {
		mode = "apply"
	}
	summary := plan.Summarize()
	limitErr := opts.Limits.Check(plan)
	limits := JSONLimits{
		MaxChanges:        opts.Limits.Changes,
		MaxRemovals:       opts.Limits.Removals,
		MaxAdminExposures: opts.Limits.MaxAdminExposures,
		Changes:           len(plan.Changes),
		Removals:          plan.Removals(),
		AdminExposures:    plan.AdminExposures(),
		Exceeded:          limitErr != nil,
	}
	if limitErr != nil {
		limits.Error = limitErr.Error()
	}

	changes := make([]JSONChange, 0, len(plan.Changes))
	for i, change := range plan.Changes {
		var origin ChangeOrigin
		if opts.Comparison != nil && i < len(opts.Comparison.Origins) {
			origin = opts.Comparison.Origins[i]
		}
		changes = append(changes, toJSONChange(change, origin))
	}

	var warnings []string
	if len(plan.Warnings) > 0 {
		warnings = make([]string, len(plan.Warnings))
		copy(warnings, plan.Warnings)
	}
	blocked := make([]string, len(plan.Blocked))
	copy(blocked, plan.Blocked)
	renamed := make([]string, len(plan.Renamed))
	copy(renamed, plan.Renamed)
	waiting := make([]string, len(plan.Waiting))
	copy(waiting, plan.Waiting)

	undeclared := make([]JSONFinding, 0, len(plan.Undeclared))
	for _, finding := range plan.Undeclared {
		undeclared = append(undeclared, JSONFinding{
			Kind: finding.Kind,
			Text: finding.Text,
		})
	}

	effectiveChanges := make([]EffectiveAccessChange, len(plan.EffectiveAccess.Changes))
	for i, ch := range plan.EffectiveAccess.Changes {
		if len(ch.ExcludedRepos) > 0 {
			ch.ExcludedRepos = nonNilSlice(ch.ExcludedRepos)
		}
		ch.BeforeSources = nonNilSlice(ch.BeforeSources)
		ch.AfterSources = nonNilSlice(ch.AfterSources)
		ch.Uncertainties = nonNilSlice(ch.Uncertainties)
		effectiveChanges[i] = ch
	}

	report := JSONReport{
		SchemaVersion:         JSONSchemaVersion,
		Mode:                  mode,
		Organization:          plan.Org,
		DefaultRepoPermission: displayBasePermission(plan.DefaultRepoPermission),
		ReviewID:              plan.ReviewID(),
		ExpectedReviewID:      opts.ExpectedReviewID,
		OK:                    runErr == nil,
		DryRun:                !opts.Apply,
		Strict:                opts.Strict,
		OnlyInvites:           opts.OnlyInvites,
		Verify:                opts.Verify,
		EnforceOffboarding:    opts.EnforceOffboarding,
		Limits:                limits,
		Summary: JSONSummary{
			TotalChanges:  summary.TotalChanges,
			Additions:     summary.Additions,
			Modifications: summary.Modifications,
			Removals:      summary.Removals,
			Risky:         summary.Risky,
			Blocked:       summary.Blocked,
			Renamed:       summary.Renamed,
			Waiting:       summary.Waiting,
			Undeclared:    summary.Undeclared,
			InSync:        summary.InSync,
		},
		Changes: changes,
		EffectiveAccess: EffectiveAccess{
			Summary: plan.EffectiveAccess.Summary,
			Changes: effectiveChanges,
			Notes:   nonNilSlice(plan.EffectiveAccess.Notes),
		},
		Warnings:       warnings,
		Blocked:        blocked,
		Renamed:        renamed,
		Waiting:        waiting,
		Undeclared:     undeclared,
		BaseComparison: opts.Comparison.ToJSON(),
		Apply:          apply,
	}
	if runErr != nil {
		report.Error = runErr.Error()
	}
	return report
}

func toJSONChange(change Change, origin ChangeOrigin) JSONChange {
	cl := Classify(change)
	var teams []string
	if len(change.Teams) > 0 {
		teams = append([]string(nil), change.Teams...)
	}
	return JSONChange{
		Op:         change.Op.String(),
		Kind:       cl.Kind,
		Origin:     origin,
		Removal:    change.Removal,
		Risky:      cl.Risky,
		RiskReason: cl.RiskReason,
		Text:       change.Text,
		Team:       change.Team,
		FromTeam:   change.FromTeam,
		User:       change.User,
		Repo:       change.Repo,
		Permission: change.Permission,
		Teams:      teams,
	}
}

func nonNilSlice[T any](in []T) []T {
	out := make([]T, len(in))
	copy(out, in)
	return out
}

// WriteJSONReport encodes report as formatted, HTML-unescaped JSON to w.
func WriteJSONReport(w io.Writer, report JSONReport) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

// SkippedApplyReport constructs a JSONApply report when apply did not run
// (for example, because there were no changes, blockers, or exceeded limits).
func SkippedApplyReport(plan *Plan, err error) *JSONApply {
	results := make([]JSONApplyResult, 0, len(plan.Changes))
	for _, change := range plan.Changes {
		cl := Classify(change)
		results = append(results, JSONApplyResult{
			Op:         change.Op.String(),
			Kind:       cl.Kind,
			Risky:      cl.Risky,
			RiskReason: cl.RiskReason,
			Text:       change.Text,
			Status:     "skipped",
		})
	}
	report := &JSONApply{
		Attempted: false,
		Skipped:   len(results),
		Results:   results,
	}
	if err != nil {
		report.Error = err.Error()
	}
	return report
}

type applyObserver interface {
	recordRefusal(index int, err error)
	recordApply(index int, applied bool, err error)
}

type applyRecorder struct {
	report *JSONApply
}

func (r *applyRecorder) Write(p []byte) (int, error) { return len(p), nil }

func (r *applyRecorder) recordRefusal(index int, err error) {
	// The operation was skipped locally, before any write to GitHub.
	r.report.Results[index].Error = err.Error()
}

func (r *applyRecorder) recordApply(index int, applied bool, err error) {
	r.report.Attempted = true
	if applied {
		r.report.Results[index].Status = "applied"
		r.report.Applied++
		r.report.Skipped--
		return
	}
	r.report.Results[index].Status = "failed"
	if err != nil {
		r.report.Results[index].Error = err.Error()
	}
	r.report.Failed++
	r.report.Skipped--
}

// ApplyWithReport runs Apply without writing plain text to stdout and returns
// structured per-change outcomes directly from the apply loop alongside any error.
func ApplyWithReport(ctx context.Context, client *github.Client, plan *Plan, live *github.Live, limits Limits) (*JSONApply, error) {
	report := SkippedApplyReport(plan, nil)
	err := Apply(ctx, client, plan, live, limits, &applyRecorder{report: report})
	if err != nil {
		report.Error = err.Error()
	}
	return report, err
}
