package access

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/jcradock/hayward/internal/config"
)

type PlanScope struct {
	Members      config.Mode
	Teams        config.Mode
	Repositories config.Mode
	OnlyInvites  bool
	RepoModes    []RepoModeScope
}

type RepoModeScope struct {
	Repo string      `json:"repo"`
	Mode config.Mode `json:"mode"`
}

type renameRecord struct {
	Kind string `json:"kind"`
	From string `json:"from"`
	To   string `json:"to"`
}

type waitingRecord struct {
	Kind       string `json:"kind"`
	User       string `json:"user"`
	Repo       string `json:"repo,omitempty"`
	Permission string `json:"permission"`
}

type reviewPayload struct {
	Version      string                `json:"version"`
	Organization string                `json:"organization"`
	Scope        reviewScopePayload    `json:"scope"`
	HasBlockers  bool                  `json:"has_blockers"`
	Changes      []reviewChangePayload `json:"changes"`
	Effective    []reviewEffectPayload `json:"effective"`
	Renames      []renameRecord        `json:"renames"`
	Waiting      []waitingRecord       `json:"waiting"`
}

type reviewScopePayload struct {
	Members      config.Mode     `json:"members"`
	Teams        config.Mode     `json:"teams"`
	Repositories config.Mode     `json:"repositories"`
	OnlyInvites  bool            `json:"only_invites"`
	RepoModes    []RepoModeScope `json:"repo_modes,omitempty"`
}

type reviewTeamSettings struct {
	Name          string `json:"name"`
	Description   string `json:"description,omitempty"`
	Privacy       string `json:"privacy,omitempty"`
	Notifications string `json:"notifications,omitempty"`
	Parent        string `json:"parent,omitempty"`
}

type reviewChangePayload struct {
	Op           string              `json:"op"`
	Removal      bool                `json:"removal"`
	Team         string              `json:"team,omitempty"`
	User         string              `json:"user,omitempty"`
	UserID       int64               `json:"user_id,omitempty"`
	Repo         string              `json:"repo,omitempty"`
	Permission   string              `json:"permission,omitempty"`
	Teams        []string            `json:"teams,omitempty"`
	InvitationID int64               `json:"invitation_id,omitempty"`
	Settings     *reviewTeamSettings `json:"settings,omitempty"`
	Requires     []string            `json:"requires,omitempty"`
}

type reviewSourcePayload struct {
	Kind      string   `json:"kind"`
	Team      string   `json:"team,omitempty"`
	GrantTeam string   `json:"grant_team,omitempty"`
	Path      []string `json:"path,omitempty"`
}

type reviewEffectPayload struct {
	User                  string                `json:"user"`
	UserID                int64                 `json:"user_id,omitempty"`
	Repo                  string                `json:"repo"`
	Direction             AccessDirection       `json:"direction"`
	Before                string                `json:"before,omitempty"`
	After                 string                `json:"after,omitempty"`
	Pending               bool                  `json:"pending"`
	AdminExposure         bool                  `json:"admin_exposure"`
	PossibleAdminExposure bool                  `json:"possible_admin_exposure"`
	Certainty             AccessCertainty       `json:"certainty"`
	BeforeSources         []reviewSourcePayload `json:"before_sources"`
	AfterSources          []reviewSourcePayload `json:"after_sources"`
	Uncertainties         []string              `json:"uncertainties"`
}

func (p *Plan) ReviewID() string {
	if p == nil {
		return ""
	}
	repoModes := slices.Clone(p.Scope.RepoModes)
	slices.SortFunc(repoModes, func(a, b RepoModeScope) int {
		return cmp.Or(strings.Compare(a.Repo, b.Repo), strings.Compare(string(a.Mode), string(b.Mode)))
	})
	changes := make([]reviewChangePayload, 0, len(p.Changes))
	for _, c := range p.Changes {
		var teams []string
		if len(c.Teams) > 0 {
			teams = slices.Clone(c.Teams)
			slices.Sort(teams)
		}
		var reqs []string
		if len(c.requires) > 0 {
			reqs = slices.Clone(c.requires)
			slices.Sort(reqs)
		}
		var settings *reviewTeamSettings
		if c.Op == CreateTeam || c.Op == UpdateTeam {
			settings = &reviewTeamSettings{
				Name:          c.Settings.Name,
				Description:   c.Settings.Description,
				Privacy:       c.Settings.Privacy,
				Notifications: c.Settings.Notifications,
				Parent:        c.Settings.Parent,
			}
		}
		changes = append(changes, reviewChangePayload{
			Op:           c.Op.String(),
			Removal:      c.Removal,
			Team:         c.Team,
			User:         config.Key(c.User),
			UserID:       c.UserID,
			Repo:         config.Key(c.Repo),
			Permission:   c.Permission,
			Teams:        teams,
			InvitationID: c.InvitationID,
			Settings:     settings,
			Requires:     reqs,
		})
	}
	effective := make([]reviewEffectPayload, 0, len(p.EffectiveAccess.Changes))
	for _, ch := range p.EffectiveAccess.Changes {
		uk := config.Key(ch.User)
		effective = append(effective, reviewEffectPayload{
			User:                  uk,
			UserID:                p.userIDs[uk],
			Repo:                  config.Key(ch.Repo),
			Direction:             ch.Direction,
			Before:                ch.Before,
			After:                 ch.After,
			Pending:               ch.Pending,
			AdminExposure:         ch.AdminExposure,
			PossibleAdminExposure: ch.PossibleAdminExposure,
			Certainty:             ch.Certainty,
			BeforeSources:         canonicalSources(ch.BeforeSources),
			AfterSources:          canonicalSources(ch.AfterSources),
			Uncertainties:         nonNilSlice(ch.Uncertainties),
		})
	}
	renames := slices.Clone(p.renames)
	slices.SortFunc(renames, func(a, b renameRecord) int {
		return cmp.Or(strings.Compare(a.Kind, b.Kind), strings.Compare(a.From, b.From), strings.Compare(a.To, b.To))
	})
	waiting := slices.Clone(p.waiting)
	slices.SortFunc(waiting, func(a, b waitingRecord) int {
		return cmp.Or(strings.Compare(a.Kind, b.Kind), strings.Compare(a.User, b.User), strings.Compare(a.Repo, b.Repo), strings.Compare(a.Permission, b.Permission))
	})
	payload := reviewPayload{
		Version:      "hayward-review-v1",
		Organization: config.Key(p.Org),
		Scope: reviewScopePayload{
			Members:      p.Scope.Members,
			Teams:        p.Scope.Teams,
			Repositories: p.Scope.Repositories,
			OnlyInvites:  p.Scope.OnlyInvites,
			RepoModes:    repoModes,
		},
		HasBlockers: len(p.Blocked) > 0,
		Changes:     changes,
		Effective:   effective,
		Renames:     nonNilSlice(renames),
		Waiting:     nonNilSlice(waiting),
	}
	data, _ := json.Marshal(payload)
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func canonicalSources(in []AccessSource) []reviewSourcePayload {
	out := make([]reviewSourcePayload, 0, len(in))
	for _, s := range in {
		var path []string
		if len(s.Path) > 0 {
			path = slices.Clone(s.Path)
		}
		out = append(out, reviewSourcePayload{
			Kind:      s.Kind,
			Team:      s.Team,
			GrantTeam: s.GrantTeam,
			Path:      path,
		})
	}
	return out
}

func CheckReviewID(plan *Plan, expected string) error {
	expected = strings.TrimSpace(expected)
	if expected == "" {
		return nil
	}
	actual := plan.ReviewID()
	if actual != expected {
		return fmt.Errorf("fresh plan review_id %s does not match expected %s", actual, expected)
	}
	return nil
}
