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
	Apply       bool
	Strict      bool
	OnlyInvites bool
	Limits      Limits
}

// JSONReport is the stable machine-readable output for preview and apply runs.
type JSONReport struct {
	SchemaVersion   int                 `json:"schema_version"`
	Mode            string              `json:"mode"`
	Organization    string              `json:"organization"`
	OK              bool                `json:"ok"`
	Error           string              `json:"error,omitempty"`
	DryRun          bool                `json:"dry_run"`
	Strict          bool                `json:"strict"`
	OnlyInvites     bool                `json:"only_invites"`
	Limits          JSONLimits          `json:"limits"`
	Summary         JSONSummary         `json:"summary"`
	Changes         []JSONChange        `json:"changes"`
	EffectiveAccess JSONEffectiveAccess `json:"effective_access"`
	Blocked         []string            `json:"blocked"`
	Renamed         []string            `json:"renamed"`
	Waiting         []string            `json:"waiting"`
	Undeclared      []JSONFinding       `json:"undeclared"`
	Apply           *JSONApply          `json:"apply,omitempty"`
}

type JSONEffectiveAccess struct {
	Summary JSONEffectiveAccessSummary  `json:"summary"`
	Changes []JSONEffectiveAccessChange `json:"changes"`
	Notes   []string                    `json:"notes"`
}

type JSONEffectiveAccessSummary struct {
	People                   int `json:"people"`
	Repositories             int `json:"repositories"`
	Total                    int `json:"total"`
	Gains                    int `json:"gains"`
	Upgrades                 int `json:"upgrades"`
	Downgrades               int `json:"downgrades"`
	Losses                   int `json:"losses"`
	Retained                 int `json:"retained"`
	Changes                  int `json:"changes"`
	Pending                  int `json:"pending"`
	AdminExposures           int `json:"admin_exposures"`
	DefiniteAdminEscalations int `json:"definite_admin_escalations"`
	KnownAdminPaths          int `json:"known_admin_paths"`
	PendingAdminPaths        int `json:"pending_admin_paths"`
}

type JSONEffectiveAccessChange struct {
	User          string          `json:"user"`
	Repo          string          `json:"repo"`
	Direction     AccessDirection `json:"direction"`
	Before        string          `json:"before,omitempty"`
	After         string          `json:"after,omitempty"`
	Pending       bool            `json:"pending"`
	AdminExposure bool            `json:"admin_exposure"`
	Certainty     AccessCertainty `json:"certainty"`
	BeforeSources []AccessSource  `json:"before_sources"`
	AfterSources  []AccessSource  `json:"after_sources"`
	Uncertainties []string        `json:"uncertainties"`
}

// JSONLimits records configured limits and whether the plan exceeds them.
type JSONLimits struct {
	MaxChanges  int    `json:"max_changes"`
	MaxRemovals int    `json:"max_removals"`
	Changes     int    `json:"changes"`
	Removals    int    `json:"removals"`
	Exceeded    bool   `json:"exceeded"`
	Error       string `json:"error,omitempty"`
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
	Op         string     `json:"op"`
	Kind       ChangeKind `json:"kind"`
	Removal    bool       `json:"removal"`
	Risky      bool       `json:"risky"`
	RiskReason string     `json:"risk_reason,omitempty"`
	Text       string     `json:"text"`
	Team       string     `json:"team,omitempty"`
	User       string     `json:"user,omitempty"`
	Repo       string     `json:"repo,omitempty"`
	Permission string     `json:"permission,omitempty"`
	Teams      []string   `json:"teams,omitempty"`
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
		MaxChanges:  opts.Limits.Changes,
		MaxRemovals: opts.Limits.Removals,
		Changes:     len(plan.Changes),
		Removals:    plan.Removals(),
		Exceeded:    limitErr != nil,
	}
	if limitErr != nil {
		limits.Error = limitErr.Error()
	}

	changes := make([]JSONChange, 0, len(plan.Changes))
	for _, change := range plan.Changes {
		cl := Classify(change)
		var teams []string
		if len(change.Teams) > 0 {
			teams = append([]string(nil), change.Teams...)
		}
		changes = append(changes, JSONChange{
			Op:         change.Op.String(),
			Kind:       cl.Kind,
			Removal:    change.Removal,
			Risky:      cl.Risky,
			RiskReason: cl.RiskReason,
			Text:       change.Text,
			Team:       change.Team,
			User:       change.User,
			Repo:       change.Repo,
			Permission: change.Permission,
			Teams:      teams,
		})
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

	effectiveChanges := make([]JSONEffectiveAccessChange, 0, len(plan.EffectiveAccess.Changes))
	for _, change := range plan.EffectiveAccess.Changes {
		beforeSources := make([]AccessSource, len(change.BeforeSources))
		copy(beforeSources, change.BeforeSources)
		afterSources := make([]AccessSource, len(change.AfterSources))
		copy(afterSources, change.AfterSources)
		uncertainties := make([]string, len(change.Uncertainties))
		copy(uncertainties, change.Uncertainties)
		effectiveChanges = append(effectiveChanges, JSONEffectiveAccessChange{
			User:          change.User,
			Repo:          change.Repo,
			Direction:     change.Direction,
			Before:        change.Before,
			After:         change.After,
			Pending:       change.Pending,
			AdminExposure: change.AdminExposure,
			Certainty:     change.Certainty,
			BeforeSources: beforeSources,
			AfterSources:  afterSources,
			Uncertainties: uncertainties,
		})
	}
	effectiveNotes := make([]string, len(plan.EffectiveAccess.Notes))
	copy(effectiveNotes, plan.EffectiveAccess.Notes)
	eaSummary := plan.EffectiveAccess.Summary

	report := JSONReport{
		SchemaVersion: JSONSchemaVersion,
		Mode:          mode,
		Organization:  plan.Org,
		OK:            runErr == nil,
		DryRun:        !opts.Apply,
		Strict:        opts.Strict,
		OnlyInvites:   opts.OnlyInvites,
		Limits:        limits,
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
		EffectiveAccess: JSONEffectiveAccess{
			Summary: JSONEffectiveAccessSummary{
				People:                   eaSummary.People,
				Repositories:             eaSummary.Repositories,
				Total:                    eaSummary.Total,
				Gains:                    eaSummary.Gains,
				Upgrades:                 eaSummary.Upgrades,
				Downgrades:               eaSummary.Downgrades,
				Losses:                   eaSummary.Losses,
				Retained:                 eaSummary.Retained,
				Changes:                  eaSummary.Changes,
				Pending:                  eaSummary.Pending,
				AdminExposures:           eaSummary.AdminExposures,
				DefiniteAdminEscalations: eaSummary.DefiniteAdminEscalations,
				KnownAdminPaths:          eaSummary.KnownAdminPaths,
				PendingAdminPaths:        eaSummary.PendingAdminPaths,
			},
			Changes: effectiveChanges,
			Notes:   effectiveNotes,
		},
		Blocked:    blocked,
		Renamed:    renamed,
		Waiting:    waiting,
		Undeclared: undeclared,
		Apply:      apply,
	}
	if runErr != nil {
		report.Error = runErr.Error()
	}
	return report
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
