package github

import (
	"context"
	"fmt"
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

type pageInfo struct {
	HasNextPage bool
	EndCursor   string
}

type userNode struct {
	Login      string
	DatabaseID int64
}

type memberPage struct {
	PageInfo pageInfo
	Edges    []struct {
		Role string
		Node userNode
	}
}

type repoPage struct {
	PageInfo pageInfo
	Edges    []struct {
		Permission string
		Node       struct{ Name string }
	}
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
			return nil, err
		}
	}
	if includeRoles {
		if err := c.fetchRoles(ctx, org, live); err != nil {
			return nil, fmt.Errorf("cannot read organisation roles (classic tokens require admin:org): %w", err)
		}
	}
	if err := c.fetchRepos(ctx, org, live); err != nil {
		return nil, err
	}
	return live, nil
}

func (c *Client) fetchSeats(ctx context.Context, org string, live *Live) error {
	var result struct {
		Plan *struct {
			Name   string `json:"name"`
			Seats  int    `json:"seats"`
			Filled int    `json:"filled_seats"`
		} `json:"plan"`
	}
	headers, err := c.send(ctx, "GET", "/orgs/"+org, nil, &result)
	if err != nil {
		return err
	}
	// Classic tokens advertise their scopes. App tokens may omit the header.
	scopes := headers.Get("X-OAuth-Scopes")
	c.omitPermissionSources = scopes != "" && !slices.Contains(strings.Fields(strings.ReplaceAll(scopes, ",", " ")), "admin:org")
	if result.Plan == nil {
		fmt.Fprintln(c.Log, "this token cannot read the plan, so seats are not checked")
	} else if result.Plan.Name != "free" {
		live.Seats, live.FilledSeats = result.Plan.Seats, result.Plan.Filled
	}
	return nil
}

func (c *Client) fetchMembers(ctx context.Context, org string, live *Live) error {
	for cursor := (*string)(nil); ; {
		result, err := query[struct {
			Organization struct{ MembersWithRole memberPage }
		}](ctx, c, `query($org:String!,$after:String){organization(login:$org){membersWithRole(first:100,after:$after){`+teamMembersFields+`}}}`,
			map[string]any{"org": org, "after": cursor})
		if err != nil {
			return fmt.Errorf("members: %w", err)
		}
		page := result.Organization.MembersWithRole
		for _, edge := range page.Edges {
			live.Members[config.Key(edge.Node.Login)] = Member{Login: edge.Node.Login, ID: edge.Node.DatabaseID, Admin: edge.Role == "ADMIN"}
		}
		if !page.PageInfo.HasNextPage {
			return nil
		}
		cursor = &page.PageInfo.EndCursor
	}
}

func (c *Client) fetchInvitations(ctx context.Context, org string, live *Live) (err error) {
	live.Invitations, err = list[Invitation](ctx, c, "/orgs/"+org+"/invitations?per_page=100")
	return err
}

func (c *Client) fetchTeams(ctx context.Context, org string, live *Live) error {
	for cursor := (*string)(nil); ; {
		result, err := query[struct {
			Organization struct {
				Teams struct {
					PageInfo pageInfo
					Nodes    []struct {
						DatabaseID          int64
						Slug                string
						Name                string
						Description         string
						Privacy             string
						NotificationSetting string
						ParentTeam          *struct{ Slug string }
						Members             memberPage
						Repositories        repoPage
					}
				}
			}
		}](ctx, c, `query($org:String!,$after:String){organization(login:$org){teams(first:25,after:$after){pageInfo{hasNextPage endCursor} nodes{databaseId slug name description privacy notificationSetting parentTeam{slug} members(first:100,membership:IMMEDIATE){`+teamMembersFields+`} repositories(first:100){`+teamReposFields+`}}}}}`,
			map[string]any{"org": org, "after": cursor})
		if err != nil {
			return fmt.Errorf("teams: %w", err)
		}
		for _, node := range result.Organization.Teams.Nodes {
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
		if !result.Organization.Teams.PageInfo.HasNextPage {
			return nil
		}
		cursor = &result.Organization.Teams.PageInfo.EndCursor
	}
}

func (c *Client) fillTeam(ctx context.Context, org string, team *Team, members memberPage, repos repoPage) error {
	type teamResult struct {
		Organization struct {
			Team struct {
				Members      memberPage
				Repositories repoPage
			}
		}
	}
	for {
		for _, edge := range members.Edges {
			team.Members[config.Key(edge.Node.Login)] = TeamMember{Login: edge.Node.Login, Maintainer: edge.Role == "MAINTAINER"}
		}
		if !members.PageInfo.HasNextPage {
			break
		}
		result, err := query[teamResult](ctx, c, `query($org:String!,$slug:String!,$after:String){organization(login:$org){team(slug:$slug){members(first:100,after:$after,membership:IMMEDIATE){`+teamMembersFields+`}}}}`,
			map[string]any{"org": org, "slug": team.Slug, "after": members.PageInfo.EndCursor})
		if err != nil {
			return err
		}
		members = result.Organization.Team.Members
	}
	for {
		for _, edge := range repos.Edges {
			team.Repos[config.Key(edge.Node.Name)] = permission(edge.Permission)
		}
		if !repos.PageInfo.HasNextPage {
			return nil
		}
		result, err := query[teamResult](ctx, c, `query($org:String!,$slug:String!,$after:String){organization(login:$org){team(slug:$slug){repositories(first:100,after:$after){`+teamReposFields+`}}}}`,
			map[string]any{"org": org, "slug": team.Slug, "after": repos.PageInfo.EndCursor})
		if err != nil {
			return err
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
			if user.Assignment != "indirect" {
				live.UserRoles[user.Login] = append(live.UserRoles[user.Login], role.Name)
			}
		}
	}
	return nil
}

func (c *Client) fetchRepos(ctx context.Context, org string, live *Live) error {
	const sources = "permissionSources{roleName source{__typename}}"
	repoQuery := `query($org:String!,$after:String){organization(login:$org){repositories(first:100,after:$after){pageInfo{hasNextPage endCursor} nodes{name isArchived collaborators(affiliation:DIRECT,first:100){pageInfo{hasNextPage} edges{permission ` + sources + ` node{login databaseId}}}}}}}`
	if c.omitPermissionSources {
		repoQuery = strings.Replace(repoQuery, sources, "", 1)
	}
	for cursor := (*string)(nil); ; {
		result, err := query[struct {
			Organization struct {
				Repositories struct {
					PageInfo pageInfo
					Nodes    []struct {
						Name          string
						IsArchived    bool
						Collaborators *struct {
							PageInfo pageInfo
							Edges    []struct {
								Permission        string
								PermissionSources []struct {
									RoleName string
									Source   struct {
										Typename string `json:"__typename"`
									}
								}
								Node userNode
							}
						}
					}
				}
			}
		}](ctx, c, repoQuery,
			map[string]any{"org": org, "after": cursor})
		if err != nil {
			// Only retry a denial specific to this optional GraphQL field.
			if strings.Contains(repoQuery, sources) && strings.Contains(err.Error(), "permissionSources") && strings.Contains(err.Error(), "admin:org") {
				repoQuery = strings.Replace(repoQuery, sources, "", 1)
				continue
			}
			return fmt.Errorf("repositories: %w", err)
		}
		for _, node := range result.Organization.Repositories.Nodes {
			if node.Collaborators == nil {
				return fmt.Errorf("repository %s: the token cannot read collaborators", node.Name)
			}
			if node.Collaborators.PageInfo.HasNextPage {
				return fmt.Errorf("repository %s: more than 100 direct collaborators is not supported", node.Name)
			}
			repo := &Repo{Name: node.Name, Archived: node.IsArchived, Direct: map[string]DirectAccess{}}
			for _, edge := range node.Collaborators.Edges {
				best := ""
				for _, source := range edge.PermissionSources {
					if role := permission(source.RoleName); source.Source.Typename == "Repository" && role != "" && (best == "" || config.Rank(role) > config.Rank(best)) {
						best = role
					}
				}
				overall := best == ""
				if overall {
					best = permission(edge.Permission)
				}
				repo.Direct[config.Key(edge.Node.Login)] = DirectAccess{Login: edge.Node.Login, Permission: best, Overall: overall}
			}
			live.Repos[config.Key(node.Name)] = repo
		}
		if !result.Organization.Repositories.PageInfo.HasNextPage {
			return nil
		}
		cursor = &result.Organization.Repositories.PageInfo.EndCursor
	}
}

func (c *Client) Resolve(ctx context.Context, live *Live, org *config.Org, allInvitations bool) error {
	for key, repo := range org.Repos {
		if err := c.resolveRepo(ctx, live, org.Name, key, repo.Name); err != nil {
			return err
		}
	}

	active := map[string]bool{}
	for key := range live.Members {
		active[key] = true
	}
	for _, invitation := range live.Invitations {
		active[config.Key(invitation.Login)] = true
	}
	ids := map[int64]bool{}
	for _, member := range live.Members {
		ids[member.ID] = true
	}
	for key, member := range org.Members {
		if !active[key] && !ids[member.ID] {
			if err := c.resolveUser(ctx, live, member.Login); err != nil {
				return err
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
			if _, has := repo.Direct[login]; !has {
				check[key] = true
				if err := c.resolveUser(ctx, live, collaborator.Login); err != nil {
					return err
				}
			}
		}
	}
	if allInvitations {
		for key, repo := range live.Repos {
			if !repo.Archived {
				check[key] = true
			}
		}
	}
	for key := range check {
		if err := c.fetchRepoInvitations(ctx, live, org.Name, key); err != nil {
			return err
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
	if err == nil && config.Key(current.Owner.Login) == config.Key(org) {
		live.RepoAliases[key] = config.Key(current.Name)
	}
	return err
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
