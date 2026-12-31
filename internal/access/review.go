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
	Members         config.Mode
	Teams           config.Mode
	Repositories    config.Mode
	OnlyInvites     bool
	RepoModes       []RepoModeScope
	TeamMemberModes []TeamMemberModeScope `json:",omitempty"`
	TemporaryGrants []TemporaryGrantScope `json:",omitempty"`
}

type RepoModeScope struct {
	Repo string      `json:"repo"`
	Mode config.Mode `json:"mode"`
}

type TeamMemberModeScope struct {
	Team string      `json:"team"`
	Mode config.Mode `json:"mode"`
}

type TemporaryGrantScope struct {
	Repo    string `json:"repo"`
	User    string `json:"user"`
	UserID  int64  `json:"user_id,omitempty"`
	Expires string `json:"expires"`
}

type renameRecord struct {
	Kind string `json:"kind"`
	From string `json:"from"`
	To   string `json:"to"`
}

type waitingRecord struct {
	Kind       string `json:"kind"`
	User       string `json:"user"`
	UserID     int64  `json:"user_id,omitempty"`
	Repo       string `json:"repo,omitempty"`
	Permission string `json:"permission"`
	Expires    string `json:"expires,omitempty"`
}

func (b *builder) recordReviewTargets() {
	ids := map[string]int64{}
	team := func(slug string) {
		if slug == "" {
			return
		}
		if t := b.liveTeam(slug); t != nil {
			ids["team:"+slug] = t.ID
		}
		if liveSlug := b.liveTeamSlug(slug); liveSlug != slug {
			if t := b.live.Teams[liveSlug]; t != nil {
				ids["team:"+liveSlug] = t.ID
			}
		}
	}
	repo := func(key string) {
		if r := b.live.Repos[key]; r != nil {
			ids["repo:"+key] = r.ID
		}
	}
	for key, r := range b.head.Repos {
		if r.Management != "" {
			b.plan.Scope.RepoModes = append(b.plan.Scope.RepoModes, RepoModeScope{Repo: b.repo(key), Mode: r.Management})
		}
	}
	if b.head.Management.Teams != config.Unmanaged {
		for slug, t := range b.head.Teams {
			if b.head.TeamMemberManagement(t) == config.Unmanaged {
				b.plan.Scope.TeamMemberModes = append(b.plan.Scope.TeamMemberModes, TeamMemberModeScope{Team: slug, Mode: config.Unmanaged})
			}
		}
	}
	for _, c := range b.plan.Changes {
		team(c.Team)
		team(c.FromTeam)
		team(c.Settings.Parent)
		for _, slug := range c.Teams {
			team(slug)
		}
		repo(config.Key(c.Repo))
		switch c.Op {
		case AddTeamRole, RemoveTeamRole, AddUserRole, RemoveUserRole:
			ids["role:"+c.Permission] = b.live.RoleIDs[c.Permission]
		}
	}
	hasCompactBaseline := false
	for _, ch := range b.plan.EffectiveAccess.Changes {
		uk, rk := config.Key(ch.User), config.Key(ch.Repo)
		if id := b.lookupUserID(uk, rk); id != 0 {
			ids["user:"+uk] = id
		}
		if ch.RepoCount > 0 {
			hasCompactBaseline = true
		} else {
			repo(rk)
		}
		for _, sources := range [][]AccessSource{ch.BeforeSources, ch.AfterSources} {
			for _, src := range sources {
				team(src.Team)
				for _, slug := range src.Path {
					team(slug)
				}
			}
		}
	}
	if hasCompactBaseline {
		for rk := range b.live.Repos {
			repo(rk)
		}
	}
	for _, tg := range b.plan.Scope.TemporaryGrants {
		repo(tg.Repo)
		if id := b.lookupUserID(tg.User, tg.Repo); id != 0 {
			ids["user:"+tg.User] = id
		}
	}
	b.plan.identities = ids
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
	FromTeam     string              `json:"from_team,omitempty"`
	User         string              `json:"user,omitempty"`
	UserID       int64               `json:"user_id,omitempty"`
	Repo         string              `json:"repo,omitempty"`
	Permission   string              `json:"permission,omitempty"`
	Expires      string              `json:"expires,omitempty"`
	Teams        []string            `json:"teams,omitempty"`
	InvitationID int64               `json:"invitation_id,omitempty"`
	Settings     *reviewTeamSettings `json:"settings,omitempty"`
	Requires     []string            `json:"requires,omitempty"`
}

func (p *Plan) ReviewID() string {
	scope := p.Scope
	scope.RepoModes = slices.Clone(scope.RepoModes)
	slices.SortFunc(scope.RepoModes, func(a, b RepoModeScope) int {
		return cmp.Or(strings.Compare(a.Repo, b.Repo), cmp.Compare(a.Mode, b.Mode))
	})
	if len(scope.TeamMemberModes) > 0 {
		scope.TeamMemberModes = slices.Clone(scope.TeamMemberModes)
		slices.SortFunc(scope.TeamMemberModes, func(a, b TeamMemberModeScope) int {
			return cmp.Or(strings.Compare(a.Team, b.Team), cmp.Compare(a.Mode, b.Mode))
		})
	}
	if len(scope.TemporaryGrants) > 0 {
		scope.TemporaryGrants = slices.Clone(scope.TemporaryGrants)
		slices.SortFunc(scope.TemporaryGrants, func(a, b TemporaryGrantScope) int {
			return cmp.Or(strings.Compare(a.Repo, b.Repo), strings.Compare(a.User, b.User), cmp.Compare(a.UserID, b.UserID), strings.Compare(a.Expires, b.Expires))
		})
	}
	renames := slices.Clone(p.renames)
	slices.SortFunc(renames, func(a, b renameRecord) int {
		return cmp.Or(strings.Compare(a.Kind, b.Kind), strings.Compare(a.From, b.From), strings.Compare(a.To, b.To))
	})
	waiting := slices.Clone(p.waiting)
	slices.SortFunc(waiting, func(a, b waitingRecord) int {
		return cmp.Or(strings.Compare(a.Kind, b.Kind), strings.Compare(a.User, b.User), cmp.Compare(a.UserID, b.UserID), strings.Compare(a.Repo, b.Repo), strings.Compare(a.Permission, b.Permission), strings.Compare(a.Expires, b.Expires))
	})
	hash := sha256.New()
	encoder := json.NewEncoder(hash)
	encode := func(v any) {
		if err := encoder.Encode(v); err != nil {
			panic(err)
		}
	}
	encode("hayward-review-v1")
	encode(config.Key(p.Org))
	encode(displayBasePermission(p.DefaultRepoPermission))
	encode(scope)
	encode(p.identities)
	encode(len(p.Blocked) > 0)
	encode(renames)
	encode(waiting)
	for _, c := range p.Changes {
		var settings *reviewTeamSettings
		if c.Op == CreateTeam || c.Op == UpdateTeam {
			settings = &reviewTeamSettings{
				Name: c.Settings.Name, Description: c.Settings.Description, Privacy: c.Settings.Privacy,
				Notifications: c.Settings.Notifications, Parent: c.Settings.Parent,
			}
		}
		encode(reviewChangePayload{
			Op: c.Op.String(), Removal: c.Removal, Team: c.Team, FromTeam: c.FromTeam, User: config.Key(c.User),
			UserID: c.UserID, Repo: config.Key(c.Repo), Permission: c.Permission, Expires: c.Expires, Teams: c.Teams,
			InvitationID: c.InvitationID, Settings: settings, Requires: c.requires,
		})
	}
	for _, ch := range p.EffectiveAccess.Changes {
		ch.User, ch.Repo = config.Key(ch.User), config.Key(ch.Repo)
		ch.ExcludedRepos = canonicalKeys(ch.ExcludedRepos)
		ch.BeforeSources = canonicalSources(ch.BeforeSources)
		ch.AfterSources = canonicalSources(ch.AfterSources)
		encode(ch)
	}
	return "sha256:" + hex.EncodeToString(hash.Sum(nil))
}

func canonicalKeys(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = config.Key(s)
	}
	slices.Sort(out)
	return out
}

func canonicalSources(in []AccessSource) []AccessSource {
	out := slices.Clone(in)
	for i := range out {
		out[i].Label = ""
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
