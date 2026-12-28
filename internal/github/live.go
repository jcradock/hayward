package github

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/jcradock/hayward/internal/config"
)

type Live struct {
	Seats           int
	FilledSeats     int
	Members         map[string]Member
	Invitations     []Invitation
	Teams           map[string]*Team
	Repos           map[string]*Repo
	RoleIDs         map[string]int64
	TeamRoles       map[string][]string
	UserRoles       map[string][]string
	RepoAliases     map[string]string
	MissingUsers    map[string]bool
	UserIDs         map[string]int64
	RepoInvitations map[string][]RepoInvitation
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
	Name     string
	Archived bool
	Direct   map[string]DirectAccess
}

type DirectAccess struct {
	Login      string
	Permission string
	Overall    bool
}

type RepoInvitation struct {
	ID         int64
	Login      string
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

func (c *Client) fetchSeats(ctx context.Context, org string, live *Live) error {
	c.orgRepos = orgRepoCounts{}
	var result struct {
		Type              string `json:"type"`
		PublicRepos       *int   `json:"public_repos"`
		TotalPrivateRepos *int   `json:"total_private_repos"`
		OwnedPrivateRepos *int   `json:"owned_private_repos"`
		Plan              *struct {
			Name   string `json:"name"`
			Seats  int    `json:"seats"`
			Filled int    `json:"filled_seats"`
		} `json:"plan"`
	}
	headers, err := c.send(ctx, "GET", "/orgs/"+org, nil, &result)
	if err != nil {
		return err
	}
	if result.Type != "" && result.Type != "Organization" {
		return &VisibilityError{
			Org:    org,
			Reason: fmt.Sprintf("%s is a GitHub %s, not an organisation", org, result.Type),
			Hint:   "check the organization setting in your configuration or --org flag",
		}
	}
	// Classic tokens advertise their scopes. App tokens may omit the header.
	scopes, err := checkClassicScopes(org, headers)
	if err != nil {
		return err
	}
	c.omitPermissionSources = len(scopes) > 0 && !hasScope(scopes, "admin:org")
	c.orgRepos = orgRepoCounts{
		public:       result.PublicRepos,
		totalPrivate: result.TotalPrivateRepos,
		ownedPrivate: result.OwnedPrivateRepos,
	}
	if result.Plan == nil {
		fmt.Fprintln(c.Log, "this token cannot read the plan, so seats are not checked")
	} else if result.Plan.Name != "free" {
		live.Seats, live.FilledSeats = result.Plan.Seats, result.Plan.Filled
	}
	return nil
}

func (c *Client) fetchMembers(ctx context.Context, org string, live *Live) error {
	seen := map[string]bool{}
	for cursor := (*string)(nil); ; {
		result, err := query[struct {
			Organization *struct {
				MembersWithRole *memberPage
			}
		}](ctx, c, `query($org:String!,$after:String){organization(login:$org){membersWithRole(first:100,after:$after){`+teamMembersFields+`}}}`,
			map[string]any{"org": org, "after": cursor})
		if err != nil {
			return fmt.Errorf("members: %w", err)
		}
		if result.Organization == nil {
			return &VisibilityError{
				Org:    org,
				Reason: "GraphQL returned missing or null organization when reading members",
				Hint:   orgReadHint,
			}
		}
		if result.Organization.MembersWithRole == nil || result.Organization.MembersWithRole.Edges == nil {
			return &VisibilityError{
				Org:    org,
				Reason: "GraphQL returned missing or null membersWithRole",
				Hint:   orgReadHint,
			}
		}
		page := result.Organization.MembersWithRole
		for _, edge := range page.Edges {
			if edge == nil || edge.Node == nil || edge.Node.Login == "" {
				return &VisibilityError{
					Org:    org,
					Reason: "GraphQL returned a null or redacted organisation member entry",
					Hint:   orgReadHint,
				}
			}
			if edge.Role != "ADMIN" && edge.Role != "MEMBER" {
				return &VisibilityError{
					Org:    org,
					Reason: fmt.Sprintf("cannot read organisation member role for %s (got %q)", edge.Node.Login, edge.Role),
					Hint:   orgReadHint,
				}
			}
			live.Members[config.Key(edge.Node.Login)] = Member{Login: edge.Node.Login, ID: edge.Node.DatabaseID, Admin: edge.Role == "ADMIN"}
		}
		next, err := nextCursor(org, "members", page.PageInfo, seen)
		if err != nil {
			return err
		}
		if next == nil {
			break
		}
		cursor = next
	}
	if len(live.Members) == 0 {
		return &VisibilityError{
			Org:    org,
			Reason: "organisation returned no visible members",
			Hint:   orgReadHint,
		}
	}
	hasAdmin := false
	for _, member := range live.Members {
		if member.Admin {
			hasAdmin = true
			break
		}
	}
	if !hasAdmin {
		return &VisibilityError{
			Org:    org,
			Reason: "organisation returned no visible owners (ADMIN)",
			Hint:   orgReadHint,
		}
	}
	return nil
}

func (c *Client) fetchInvitations(ctx context.Context, org string, live *Live) (err error) {
	live.Invitations, err = list[Invitation](ctx, c, "/orgs/"+org+"/invitations?per_page=100")
	return err
}

func (c *Client) fetchTeams(ctx context.Context, org string, live *Live) error {
	type teamPage struct {
		PageInfo pageInfo
		Nodes    []*struct {
			DatabaseID          int64
			Slug                string
			Name                string
			Description         string
			Privacy             string
			NotificationSetting string
			ParentTeam          *struct{ Slug string }
			Members             *memberPage
			Repositories        *repoPage
		}
	}
	seen := map[string]bool{}
	for cursor := (*string)(nil); ; {
		result, err := query[struct {
			Organization *struct {
				Teams *teamPage
			}
		}](ctx, c, `query($org:String!,$after:String){organization(login:$org){teams(first:25,after:$after){pageInfo{hasNextPage endCursor} nodes{databaseId slug name description privacy notificationSetting parentTeam{slug} members(first:100,membership:IMMEDIATE){`+teamMembersFields+`} repositories(first:100){`+teamReposFields+`}}}}}`,
			map[string]any{"org": org, "after": cursor})
		if err != nil {
			return fmt.Errorf("teams: %w", err)
		}
		if result.Organization == nil {
			return &VisibilityError{
				Org:    org,
				Reason: "GraphQL returned missing or null organization when reading teams",
				Hint:   orgReadHint,
			}
		}
		if result.Organization.Teams == nil || result.Organization.Teams.Nodes == nil {
			return &VisibilityError{
				Org:    org,
				Reason: "GraphQL returned missing or null teams",
				Hint:   orgReadHint,
			}
		}
		teams := result.Organization.Teams
		for _, node := range teams.Nodes {
			if node == nil || node.Slug == "" {
				return &VisibilityError{
					Org:    org,
					Reason: "GraphQL returned a null or redacted team entry",
					Hint:   orgReadHint,
				}
			}
			if node.Members == nil || node.Members.Edges == nil {
				return &VisibilityError{
					Org:    org,
					Reason: fmt.Sprintf("team %s: GraphQL returned missing or null members", node.Slug),
					Hint:   orgReadHint,
				}
			}
			if node.Repositories == nil || node.Repositories.Edges == nil {
				return &VisibilityError{
					Org:    org,
					Reason: fmt.Sprintf("team %s: GraphQL returned missing or null repositories", node.Slug),
					Hint:   repoVisibilityHint,
				}
			}
			team := &Team{
				ID: node.DatabaseID, Slug: node.Slug, Name: node.Name, Description: node.Description,
				Notifications: strings.ToLower(node.NotificationSetting),
				Closed:        node.Privacy == "VISIBLE",
				Members:       map[string]TeamMember{},
				Repos:         map[string]string{},
			}
			if node.ParentTeam != nil {
				team.Parent = node.ParentTeam.Slug
			}
			live.Teams[team.Slug] = team
			if err := c.fillTeam(ctx, org, team, node.Members, node.Repositories); err != nil {
				return fmt.Errorf("team %s: %w", team.Slug, err)
			}
		}
		next, err := nextCursor(org, "teams", teams.PageInfo, seen)
		if err != nil {
			return err
		}
		if next == nil {
			return nil
		}
		cursor = next
	}
}

func (c *Client) fillTeam(ctx context.Context, org string, team *Team, members *memberPage, repos *repoPage) error {
	type teamResult struct {
		Organization *struct {
			Team *struct {
				Members      *memberPage
				Repositories *repoPage
			}
		}
	}
	seenMembers := map[string]bool{}
	for {
		if members == nil || members.Edges == nil {
			return &VisibilityError{
				Org:    org,
				Reason: fmt.Sprintf("team %s: GraphQL returned missing or null members", team.Slug),
				Hint:   orgReadHint,
			}
		}
		for _, edge := range members.Edges {
			if edge == nil || edge.Node == nil || edge.Node.Login == "" {
				return &VisibilityError{
					Org:    org,
					Reason: fmt.Sprintf("team %s: GraphQL returned a null or redacted member entry", team.Slug),
					Hint:   orgReadHint,
				}
			}
			if edge.Role != "MEMBER" && edge.Role != "MAINTAINER" {
				return &VisibilityError{
					Org:    org,
					Reason: fmt.Sprintf("team %s: cannot read team role for %s (got %q)", team.Slug, edge.Node.Login, edge.Role),
					Hint:   orgReadHint,
				}
			}
			team.Members[config.Key(edge.Node.Login)] = TeamMember{Login: edge.Node.Login, Maintainer: edge.Role == "MAINTAINER"}
		}
		next, err := nextCursor(org, "team "+team.Slug+" members", members.PageInfo, seenMembers)
		if err != nil {
			return err
		}
		if next == nil {
			break
		}
		result, err := query[teamResult](ctx, c, `query($org:String!,$slug:String!,$after:String){organization(login:$org){team(slug:$slug){members(first:100,after:$after,membership:IMMEDIATE){`+teamMembersFields+`}}}}`,
			map[string]any{"org": org, "slug": team.Slug, "after": *next})
		if err != nil {
			return err
		}
		if result.Organization == nil || result.Organization.Team == nil || result.Organization.Team.Members == nil || result.Organization.Team.Members.Edges == nil {
			return &VisibilityError{
				Org:    org,
				Reason: fmt.Sprintf("team %s: GraphQL returned missing or null members while paginating", team.Slug),
				Hint:   orgReadHint,
			}
		}
		members = result.Organization.Team.Members
	}
	seenRepos := map[string]bool{}
	for {
		if repos == nil || repos.Edges == nil {
			return &VisibilityError{
				Org:    org,
				Reason: fmt.Sprintf("team %s: GraphQL returned missing or null repositories", team.Slug),
				Hint:   repoVisibilityHint,
			}
		}
		for _, edge := range repos.Edges {
			if edge == nil || edge.Node == nil || edge.Node.Name == "" {
				return &VisibilityError{
					Org:    org,
					Reason: fmt.Sprintf("team %s: GraphQL returned a null or redacted repository entry", team.Slug),
					Hint:   repoVisibilityHint,
				}
			}
			perm := permission(edge.Permission)
			if perm == "" {
				return &VisibilityError{
					Org:    org,
					Reason: fmt.Sprintf("team %s: cannot read repository permission for %s", team.Slug, edge.Node.Name),
					Hint:   repoVisibilityHint,
				}
			}
			team.Repos[config.Key(edge.Node.Name)] = perm
		}
		next, err := nextCursor(org, "team "+team.Slug+" repositories", repos.PageInfo, seenRepos)
		if err != nil {
			return err
		}
		if next == nil {
			return nil
		}
		result, err := query[teamResult](ctx, c, `query($org:String!,$slug:String!,$after:String){organization(login:$org){team(slug:$slug){repositories(first:100,after:$after){`+teamReposFields+`}}}}`,
			map[string]any{"org": org, "slug": team.Slug, "after": *next})
		if err != nil {
			return err
		}
		if result.Organization == nil || result.Organization.Team == nil || result.Organization.Team.Repositories == nil || result.Organization.Team.Repositories.Edges == nil {
			return &VisibilityError{
				Org:    org,
				Reason: fmt.Sprintf("team %s: GraphQL returned missing or null repositories while paginating", team.Slug),
				Hint:   repoVisibilityHint,
			}
		}
		repos = result.Organization.Team.Repositories
	}
}

func (c *Client) fetchRoles(ctx context.Context, org string, live *Live) error {
	var result struct {
		Roles []struct {
			ID   int64  `json:"id"`
			Name string `json:"name"`
		} `json:"roles"`
	}
	base := "/orgs/" + org + "/organization-roles"
	if _, err := c.send(ctx, "GET", base, nil, &result); err != nil {
		return err
	}
	if result.Roles == nil {
		return &VisibilityError{
			Org:    org,
			Reason: "GET " + base + " returned missing or null roles list",
			Hint:   roleReadHint,
		}
	}
	for _, role := range result.Roles {
		live.RoleIDs[role.Name] = role.ID

		teams, err := list[struct {
			Slug       string `json:"slug"`
			Assignment string `json:"assignment"`
		}](ctx, c, fmt.Sprintf("%s/%d/teams?per_page=100", base, role.ID))
		if err != nil {
			return err
		}
		for _, team := range teams {
			if team.Slug == "" {
				return &VisibilityError{
					Org:    org,
					Reason: fmt.Sprintf("organisation role %s returned a team assignment without a slug", role.Name),
					Hint:   roleReadHint,
				}
			}
			if team.Assignment != "indirect" {
				live.TeamRoles[team.Slug] = append(live.TeamRoles[team.Slug], role.Name)
			}
		}
		users, err := list[struct {
			Login      string `json:"login"`
			Assignment string `json:"assignment"`
		}](ctx, c, fmt.Sprintf("%s/%d/users?per_page=100", base, role.ID))
		if err != nil {
			return err
		}
		for _, user := range users {
			if user.Login == "" {
				return &VisibilityError{
					Org:    org,
					Reason: fmt.Sprintf("organisation role %s returned a user assignment without a login", role.Name),
					Hint:   roleReadHint,
				}
			}
			if user.Assignment != "indirect" {
				live.UserRoles[user.Login] = append(live.UserRoles[user.Login], role.Name)
			}
		}
	}
	return nil
}

type collaboratorEdge struct {
	Permission        string
	PermissionSources []struct {
		RoleName string
		Source   struct {
			Typename string `json:"__typename"`
		}
	}
	Node *userNode
}

type collaboratorPage struct {
	PageInfo pageInfo
	Edges    []*collaboratorEdge
}

const collaboratorSources = "permissionSources{roleName source{__typename}}"

func collaboratorFields(omitSources bool) string {
	if omitSources {
		return `pageInfo{hasNextPage endCursor} edges{permission node{login databaseId}}`
	}
	return `pageInfo{hasNextPage endCursor} edges{permission ` + collaboratorSources + ` node{login databaseId}}`
}

func (c *Client) fetchRepos(ctx context.Context, org string, live *Live) error {
	type orgRepoPage struct {
		PageInfo pageInfo
		Nodes    []*struct {
			Name          string
			IsArchived    bool
			Collaborators *collaboratorPage
		}
	}
	seen := map[string]bool{}
	for cursor := (*string)(nil); ; {
		repoQuery := `query($org:String!,$after:String){organization(login:$org){repositories(first:100,after:$after){pageInfo{hasNextPage endCursor} nodes{name isArchived collaborators(affiliation:DIRECT,first:100){` + collaboratorFields(c.omitPermissionSources) + `}}}}}`
		result, err := query[struct {
			Organization *struct {
				Repositories *orgRepoPage
			}
		}](ctx, c, repoQuery,
			map[string]any{"org": org, "after": cursor})
		if err != nil {
			var gqlErr *GraphQLError
			if !c.omitPermissionSources && errors.As(err, &gqlErr) && isPermissionSourcesDenial(gqlErr.raw) {
				c.omitPermissionSources = true
				continue
			}
			return fmt.Errorf("repositories: %w", err)
		}
		if result.Organization == nil {
			return &VisibilityError{
				Org:    org,
				Reason: "GraphQL returned missing or null organization when reading repositories",
				Hint:   repoVisibilityHint,
			}
		}
		if result.Organization.Repositories == nil || result.Organization.Repositories.Nodes == nil {
			return &VisibilityError{
				Org:    org,
				Reason: "GraphQL returned missing or null repositories",
				Hint:   repoVisibilityHint,
			}
		}
		repos := result.Organization.Repositories
		for _, node := range repos.Nodes {
			if node == nil || node.Name == "" {
				return &VisibilityError{
					Org:    org,
					Reason: "GraphQL returned a null or redacted repository entry",
					Hint:   repoVisibilityHint,
				}
			}
			repo := &Repo{Name: node.Name, Archived: node.IsArchived, Direct: map[string]DirectAccess{}}
			if err := c.fillRepoCollaborators(ctx, org, repo, node.Collaborators); err != nil {
				return err
			}
			live.Repos[config.Key(node.Name)] = repo
		}
		next, err := nextCursor(org, "repositories", repos.PageInfo, seen)
		if err != nil {
			return err
		}
		if next == nil {
			return nil
		}
		cursor = next
	}
}

func (c *Client) fillRepoCollaborators(ctx context.Context, org string, repo *Repo, collabs *collaboratorPage) error {
	type repoCollabResult struct {
		Organization *struct {
			Repository *struct {
				Collaborators *collaboratorPage
			}
		}
	}
	seen := map[string]bool{}
	for {
		if collabs == nil || collabs.Edges == nil {
			return &VisibilityError{
				Org:    org,
				Reason: fmt.Sprintf("repository %s: the token cannot read collaborators", repo.Name),
				Hint:   "reading repository collaborators requires repository admin or organisation owner access with repo (classic tokens) or Repository Administration: Read and Metadata: Read on All repositories (GitHub Apps / fine-grained tokens)",
			}
		}
		for _, edge := range collabs.Edges {
			if edge == nil || edge.Node == nil || edge.Node.Login == "" {
				return &VisibilityError{
					Org:    org,
					Reason: fmt.Sprintf("repository %s: GraphQL returned a null or redacted collaborator entry", repo.Name),
					Hint:   repoVisibilityHint,
				}
			}
			overallPerm := permission(edge.Permission)
			if overallPerm == "" {
				return &VisibilityError{
					Org:    org,
					Reason: fmt.Sprintf("repository %s: cannot read collaborator permission for %s", repo.Name, edge.Node.Login),
					Hint:   repoVisibilityHint,
				}
			}
			best := ""
			for _, source := range edge.PermissionSources {
				if role := permission(source.RoleName); source.Source.Typename == "Repository" && role != "" && (best == "" || config.Rank(role) > config.Rank(best)) {
					best = role
				}
			}
			overall := best == ""
			if overall {
				best = overallPerm
			}
			repo.Direct[config.Key(edge.Node.Login)] = DirectAccess{Login: edge.Node.Login, Permission: best, Overall: overall}
		}
		next, err := nextCursor(org, "repository "+repo.Name+" collaborators", collabs.PageInfo, seen)
		if err != nil {
			return err
		}
		if next == nil {
			return nil
		}
		for {
			collabQuery := `query($org:String!,$name:String!,$after:String){organization(login:$org){repository(name:$name){collaborators(affiliation:DIRECT,first:100,after:$after){` + collaboratorFields(c.omitPermissionSources) + `}}}}`
			result, err := query[repoCollabResult](ctx, c, collabQuery,
				map[string]any{"org": org, "name": repo.Name, "after": *next})
			if err != nil {
				var gqlErr *GraphQLError
				if !c.omitPermissionSources && errors.As(err, &gqlErr) && isPermissionSourcesDenial(gqlErr.raw) {
					c.omitPermissionSources = true
					continue
				}
				return fmt.Errorf("repository %s collaborators: %w", repo.Name, err)
			}
			if result.Organization == nil || result.Organization.Repository == nil || result.Organization.Repository.Collaborators == nil || result.Organization.Repository.Collaborators.Edges == nil {
				return &VisibilityError{
					Org:    org,
					Reason: fmt.Sprintf("repository %s: GraphQL returned missing or null collaborators while paginating", repo.Name),
					Hint:   "reading repository collaborators requires repository admin or organisation owner access with repo (classic tokens) or Repository Administration: Read and Metadata: Read on All repositories (GitHub Apps / fine-grained tokens)",
				}
			}
			collabs = result.Organization.Repository.Collaborators
			break
		}
	}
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

func (c *Client) Resolve(ctx context.Context, live *Live, org *config.Org, allInvitations bool) error {
	for _, key := range slices.Sorted(maps.Keys(org.Repos)) {
		if err := c.resolveRepo(ctx, live, org.Name, key, org.Repos[key].Name); err != nil {
			return withOrg(org.Name, err)
		}
	}

	active := map[string]bool{}
	for key := range live.Members {
		active[key] = true
	}
	for _, invitation := range live.Invitations {
		active[config.Key(invitation.Login)] = true
	}
	byID := map[int64]string{}
	for key, member := range live.Members {
		if member.ID != 0 {
			byID[member.ID] = key
		}
	}
	renamed := map[string]string{}
	conflicted := map[string]bool{}
	if org.Management.Members != config.Unmanaged {
		for key, member := range org.Members {
			if current, exists := byID[member.ID]; member.ID != 0 && exists && current != key {
				if _, both := org.Members[current]; both {
					conflicted[key] = true
					conflicted[current] = true
					continue
				}
				renamed[key] = current
			}
		}
	}
	for key, member := range org.Members {
		if !active[key] && (member.ID == 0 || byID[member.ID] == "") {
			if err := c.resolveUser(ctx, live, member.Login); err != nil {
				return withOrg(org.Name, err)
			}
		}
	}
	check := map[string]bool{}
	for key, declared := range org.Repos {
		if alias := live.RepoAliases[key]; alias != "" {
			key = alias
		}
		repo, exists := live.Repos[key]
		if !exists {
			continue
		}
		for login, collaborator := range declared.Collaborators {
			if conflicted[login] {
				continue
			}
			target := login
			if current, ok := renamed[login]; ok {
				target = current
			}
			if _, has := repo.Direct[target]; !has {
				check[key] = true
				if !active[target] {
					if err := c.resolveUser(ctx, live, collaborator.Login); err != nil {
						return withOrg(org.Name, err)
					}
				}
			}
		}
		if len(declared.RevokedCollaborators) > 0 {
			check[key] = true
		}
	}
	if allInvitations {
		for key, repo := range live.Repos {
			if !repo.Archived {
				check[key] = true
			}
		}
	}
	for _, key := range slices.Sorted(maps.Keys(check)) {
		if err := c.fetchRepoInvitations(ctx, live, org.Name, key); err != nil {
			return withOrg(org.Name, err)
		}
	}
	return nil
}

func (c *Client) resolveUser(ctx context.Context, live *Live, login string) error {
	key := config.Key(login)
	if _, done := live.UserIDs[key]; done || live.MissingUsers[key] {
		return nil
	}
	var user struct {
		ID int64 `json:"id"`
	}
	_, err := c.send(ctx, "GET", "/users/"+url.PathEscape(login), nil, &user)
	if IsNotFound(err) {
		live.MissingUsers[key] = true
		return nil
	}
	live.UserIDs[key] = user.ID
	return err
}

func (c *Client) resolveRepo(ctx context.Context, live *Live, org, key, name string) error {
	if _, exists := live.Repos[key]; exists {
		return nil
	}
	var current struct {
		Name  string `json:"name"`
		Owner struct {
			Login string `json:"login"`
		} `json:"owner"`
	}
	_, err := c.send(ctx, "GET", "/repos/"+org+"/"+url.PathEscape(name), nil, &current)
	if IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if config.Key(current.Owner.Login) == config.Key(org) {
		currentKey := config.Key(current.Name)
		if _, exists := live.Repos[currentKey]; !exists {
			return &VisibilityError{
				Org:    org,
				Reason: fmt.Sprintf("repository %s exists in %s, but was not returned in the organisation repository listing", current.Name, org),
				Hint:   repoVisibilityHint,
			}
		}
		live.RepoAliases[key] = currentKey
	}
	return nil
}

func (c *Client) fetchRepoInvitations(ctx context.Context, live *Live, org, key string) error {
	invitations, err := list[struct {
		ID          int64     `json:"id"`
		Permissions string    `json:"permissions"`
		Expired     bool      `json:"expired"`
		CreatedAt   time.Time `json:"created_at"`
		Invitee     *struct {
			Login string `json:"login"`
		} `json:"invitee"`
	}](ctx, c, "/repos/"+org+"/"+live.Repos[key].Name+"/invitations?per_page=100")
	if err != nil {
		return err
	}
	for _, invitation := range invitations {
		if invitation.Expired {
			continue
		}
		found := RepoInvitation{ID: invitation.ID, Permission: permission(invitation.Permissions), CreatedAt: invitation.CreatedAt}
		if invitation.Invitee != nil {
			found.Login = invitation.Invitee.Login
		}
		live.RepoInvitations[key] = append(live.RepoInvitations[key], found)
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
