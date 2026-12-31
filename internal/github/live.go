package github

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/jcradock/hayward/internal/config"
)

type Live struct {
	Seats                 int
	FilledSeats           int
	DefaultRepoPermission string
	Members               map[string]Member
	Invitations           []Invitation
	Teams                 map[string]*Team
	Repos                 map[string]*Repo
	RoleIDs               map[string]int64
	TeamRoles             map[string][]string
	UserRoles             map[string][]string
	RepoAliases           map[string]string
	MissingUsers          map[string]bool
	UserIDs               map[string]int64
	RepoInvitations       map[string][]RepoInvitation
}

type Member struct {
	Login string
	ID    int64
	Admin bool
}

type Invitation struct {
	ID        int64     `json:"id"`
	Login     string    `json:"login"`
	Role      string    `json:"role"`
	CreatedAt time.Time `json:"created_at"`
}

type Team struct {
	ID            int64
	Slug          string
	Name          string
	Description   string
	Notifications string
	Closed        bool
	Parent        string
	Members       map[string]TeamMember
	Repos         map[string]string
}

type TeamMember struct {
	Login      string
	Maintainer bool
}

type Repo struct {
	ID       int64
	Name     string
	Archived bool
	Direct   map[string]DirectAccess
}

type DirectAccess struct {
	Login      string
	ID         int64
	Permission string
	Overall    bool
}

type RepoInvitation struct {
	ID         int64
	Login      string
	UserID     int64
	Permission string
	CreatedAt  time.Time
}

type orgRepoCounts struct {
	public       *int
	totalPrivate *int
	ownedPrivate *int
}

func (r orgRepoCounts) minExpected() (total, public, private int, hasPublic, hasPrivate bool) {
	if r.public != nil && *r.public >= 0 {
		hasPublic = true
		public = *r.public
	}
	if r.totalPrivate != nil && *r.totalPrivate >= 0 {
		hasPrivate = true
		private = *r.totalPrivate
	}
	if r.ownedPrivate != nil && *r.ownedPrivate >= 0 {
		hasPrivate = true
		if *r.ownedPrivate > private {
			private = *r.ownedPrivate
		}
	}
	return public + private, public, private, hasPublic, hasPrivate
}

type pageInfo struct {
	HasNextPage bool
	EndCursor   string
}

type userNode struct {
	Login      string
	DatabaseID int64
}

type memberEdge struct {
	Role string
	Node *userNode
}

type memberPage struct {
	PageInfo pageInfo
	Edges    []*memberEdge
}

type repoEdge struct {
	Permission string
	Node       *struct{ Name string }
}

type repoPage struct {
	PageInfo pageInfo
	Edges    []*repoEdge
}

const teamMembersFields = `pageInfo{hasNextPage endCursor} edges{role node{login databaseId}}`

const teamReposFields = `pageInfo{hasNextPage endCursor} edges{permission node{name}}`

func (c *Client) Fetch(ctx context.Context, org string, includeRoles bool) (*Live, error) {
	live := &Live{
		Members:         map[string]Member{},
		Teams:           map[string]*Team{},
		Repos:           map[string]*Repo{},
		RoleIDs:         map[string]int64{},
		TeamRoles:       map[string][]string{},
		UserRoles:       map[string][]string{},
		RepoAliases:     map[string]string{},
		MissingUsers:    map[string]bool{},
		UserIDs:         map[string]int64{},
		RepoInvitations: map[string][]RepoInvitation{},
	}
	for _, step := range []func(context.Context, string, *Live) error{
		c.fetchSeats, c.fetchMembers, c.fetchInvitations, c.fetchTeams,
	} {
		if err := step(ctx, org, live); err != nil {
			return nil, withOrg(org, err)
		}
	}
	if includeRoles {
		if err := c.fetchRoles(ctx, org, live); err != nil {
			return nil, fmt.Errorf("cannot read organisation roles: %w", withOrg(org, err))
		}
	}
	if err := c.fetchRepos(ctx, org, live); err != nil {
		return nil, withOrg(org, err)
	}
	if err := validateVisibility(org, live, c.orgRepos); err != nil {
		return nil, err
	}
	return live, nil
}

func withOrg(org string, err error) error {
	var vis *VisibilityError
	if errors.As(err, &vis) && vis.Org == "" {
		vis.Org = org
	}
	return err
}

func nextCursor(org, what string, info pageInfo, seen map[string]bool) (*string, error) {
	if !info.HasNextPage {
		return nil, nil
	}
	if info.EndCursor == "" {
		return nil, &VisibilityError{
			Org:    org,
			Reason: fmt.Sprintf("incomplete pagination while reading %s: GitHub reported another page without a cursor", what),
			Hint:   "retry the command",
		}
	}
	if seen[info.EndCursor] {
		return nil, &VisibilityError{
			Org:    org,
			Reason: fmt.Sprintf("incomplete pagination while reading %s: GitHub repeated cursor %q", what, info.EndCursor),
			Hint:   "retry the command",
		}
	}
	seen[info.EndCursor] = true
	cursor := info.EndCursor
	return &cursor, nil
}

func validateVisibility(org string, live *Live, counts orgRepoCounts) error {
	if minRepos, pub, priv, hasPub, hasPriv := counts.minExpected(); len(live.Repos) < minRepos {
		var detail string
		switch {
		case hasPub && hasPriv:
			detail = fmt.Sprintf("at least %d repositories (%d public, %d private)", minRepos, pub, priv)
		case hasPriv:
			detail = fmt.Sprintf("at least %d private repositories", priv)
		default:
			detail = fmt.Sprintf("at least %d public repositories", pub)
		}
		return &VisibilityError{
			Org:    org,
			Reason: fmt.Sprintf("organisation reports %s, but this token can only see %d", detail, len(live.Repos)),
			Hint:   repoVisibilityHint,
		}
	}
	for _, slug := range slices.Sorted(maps.Keys(live.Teams)) {
		team := live.Teams[slug]
		if team.Parent != "" && live.Teams[team.Parent] == nil {
			return &VisibilityError{
				Org:    org,
				Reason: fmt.Sprintf("team %s references parent team %s, which was not returned in the organisation team listing", slug, team.Parent),
				Hint:   orgReadHint,
			}
		}
		for _, memberKey := range slices.Sorted(maps.Keys(team.Members)) {
			if _, ok := live.Members[memberKey]; !ok {
				return &VisibilityError{
					Org:    org,
					Reason: fmt.Sprintf("team %s includes member %s, who was not returned in the organisation member listing", slug, team.Members[memberKey].Login),
					Hint:   orgReadHint,
				}
			}
		}
		for _, repoKey := range slices.Sorted(maps.Keys(team.Repos)) {
			if live.Repos[repoKey] == nil {
				return &VisibilityError{
					Org:    org,
					Reason: fmt.Sprintf("team %s has access to repository %s, which was not returned in the organisation repository listing", slug, repoKey),
					Hint:   repoVisibilityHint,
				}
			}
		}
	}
	for _, slug := range slices.Sorted(maps.Keys(live.TeamRoles)) {
		if live.Teams[slug] == nil {
			return &VisibilityError{
				Org:    org,
				Reason: fmt.Sprintf("organisation role assignment references team %s, which was not returned in the organisation team listing", slug),
				Hint:   orgReadHint,
			}
		}
	}
	for _, login := range slices.Sorted(maps.Keys(live.UserRoles)) {
		if _, ok := live.Members[config.Key(login)]; !ok {
			return &VisibilityError{
				Org:    org,
				Reason: fmt.Sprintf("organisation role assignment references user %s, who was not returned in the organisation member listing", login),
				Hint:   orgReadHint,
			}
		}
	}
	return nil
}

func permission(name string) string {
	switch name = strings.ToLower(name); name {
	case "read":
		return "pull"
	case "write":
		return "push"
	default:
		return name
	}
}
