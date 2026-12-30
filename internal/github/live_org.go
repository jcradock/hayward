package github

import (
	"context"
	"fmt"
	"strings"

	"github.com/jcradock/hayward/internal/config"
)

func (c *Client) fetchSeats(ctx context.Context, org string, live *Live) error {
	c.orgRepos = orgRepoCounts{}
	var result struct {
		Type                        string  `json:"type"`
		DefaultRepositoryPermission *string `json:"default_repository_permission"`
		PublicRepos                 *int    `json:"public_repos"`
		TotalPrivateRepos           *int    `json:"total_private_repos"`
		OwnedPrivateRepos           *int    `json:"owned_private_repos"`
		Plan                        *struct {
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
	live.DefaultRepoPermission = parseDefaultRepoPermission(result.DefaultRepositoryPermission)
	if result.Plan == nil {
		fmt.Fprintln(c.Log, "this token cannot read the plan, so seats are not checked")
	} else if result.Plan.Name != "free" {
		live.Seats, live.FilledSeats = result.Plan.Seats, result.Plan.Filled
	}
	return nil
}

func parseDefaultRepoPermission(raw *string) string {
	if raw == nil {
		return ""
	}
	switch p := permission(strings.TrimSpace(*raw)); p {
	case "none", "pull", "push", "admin":
		return p
	default:
		return ""
	}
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
