package github

import (
	"context"
	"fmt"
	"strings"

	"github.com/jcradock/hayward/internal/config"
)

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
