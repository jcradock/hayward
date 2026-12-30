package github

import (
	"context"
	"fmt"
)

type TeamSettings struct {
	Name          string `json:"name"`
	Description   string `json:"description"`
	Privacy       string `json:"privacy"`
	Notifications string `json:"notification_setting"`
	ParentID      *int64 `json:"parent_team_id"`
}

func (c *Client) write(ctx context.Context, method, path string, body any) error {
	_, err := c.send(ctx, method, path, body, nil)
	return err
}

func (c *Client) CreateTeam(ctx context.Context, org string, settings TeamSettings) (id int64, slug string, err error) {
	var team struct {
		ID   int64  `json:"id"`
		Slug string `json:"slug"`
	}
	body := struct {
		TeamSettings
		ParentID *int64 `json:"parent_team_id,omitempty"`
	}{TeamSettings: settings, ParentID: settings.ParentID}
	_, err = c.send(ctx, "POST", "/orgs/"+org+"/teams", body, &team)
	return team.ID, team.Slug, err
}

func (c *Client) UpdateTeam(ctx context.Context, org, slug string, settings TeamSettings) (id int64, newSlug string, err error) {
	var team struct {
		ID   int64  `json:"id"`
		Slug string `json:"slug"`
	}
	_, err = c.send(ctx, "PATCH", "/orgs/"+org+"/teams/"+slug, settings, &team)
	return team.ID, team.Slug, err
}

func (c *Client) DeleteTeam(ctx context.Context, org, slug string) error {
	return c.write(ctx, "DELETE", "/orgs/"+org+"/teams/"+slug, nil)
}

func (c *Client) SetTeamMember(ctx context.Context, org, slug, login, role string) error {
	return c.write(ctx, "PUT", "/orgs/"+org+"/teams/"+slug+"/memberships/"+login, map[string]string{"role": role})
}

func (c *Client) RemoveTeamMember(ctx context.Context, org, slug, login string) error {
	return c.write(ctx, "DELETE", "/orgs/"+org+"/teams/"+slug+"/memberships/"+login, nil)
}

func (c *Client) SetTeamRepo(ctx context.Context, org, slug, repo, permission string) error {
	return c.write(ctx, "PUT", "/orgs/"+org+"/teams/"+slug+"/repos/"+org+"/"+repo, map[string]string{"permission": permission})
}

func (c *Client) RemoveTeamRepo(ctx context.Context, org, slug, repo string) error {
	return c.write(ctx, "DELETE", "/orgs/"+org+"/teams/"+slug+"/repos/"+org+"/"+repo, nil)
}

func (c *Client) AddTeamRole(ctx context.Context, org, slug string, role int64) error {
	return c.write(ctx, "PUT", fmt.Sprintf("/orgs/%s/organization-roles/teams/%s/%d", org, slug, role), nil)
}

func (c *Client) RemoveTeamRole(ctx context.Context, org, slug string, role int64) error {
	return c.write(ctx, "DELETE", fmt.Sprintf("/orgs/%s/organization-roles/teams/%s/%d", org, slug, role), nil)
}

func (c *Client) AddUserRole(ctx context.Context, org, login string, role int64) error {
	return c.write(ctx, "PUT", fmt.Sprintf("/orgs/%s/organization-roles/users/%s/%d", org, login, role), nil)
}

func (c *Client) RemoveUserRole(ctx context.Context, org, login string, role int64) error {
	return c.write(ctx, "DELETE", fmt.Sprintf("/orgs/%s/organization-roles/users/%s/%d", org, login, role), nil)
}

func (c *Client) Invite(ctx context.Context, org string, user int64, role string, teams []int64) error {
	return c.write(ctx, "POST", "/orgs/"+org+"/invitations", map[string]any{"invitee_id": user, "role": role, "team_ids": teams})
}

type Membership struct {
	State  string
	Role   string
	Login  string
	UserID int64
}

func (c *Client) SetMemberRole(ctx context.Context, org, login, role string) (Membership, error) {
	var body struct {
		State string `json:"state"`
		Role  string `json:"role"`
		User  *struct {
			Login string `json:"login"`
			ID    int64  `json:"id"`
		} `json:"user"`
	}
	if _, err := c.send(ctx, "PUT", "/orgs/"+org+"/memberships/"+login, map[string]string{"role": role}, &body); err != nil {
		return Membership{}, err
	}
	m := Membership{State: body.State, Role: body.Role}
	if body.User != nil {
		m.Login = body.User.Login
		m.UserID = body.User.ID
	}
	return m, nil
}

func (c *Client) RemoveMember(ctx context.Context, org, login string) error {
	return c.write(ctx, "DELETE", "/orgs/"+org+"/memberships/"+login, nil)
}

func (c *Client) ConvertMember(ctx context.Context, org, login string) error {
	return c.write(ctx, "PUT", "/orgs/"+org+"/outside_collaborators/"+login, nil)
}

func (c *Client) SetCollaborator(ctx context.Context, org, repo, login, permission string) error {
	return c.write(ctx, "PUT", "/repos/"+org+"/"+repo+"/collaborators/"+login, map[string]string{"permission": permission})
}

func (c *Client) RemoveCollaborator(ctx context.Context, org, repo, login string) error {
	return c.write(ctx, "DELETE", "/repos/"+org+"/"+repo+"/collaborators/"+login, nil)
}

func (c *Client) CancelRepoInvitation(ctx context.Context, org, repo string, id int64) error {
	return c.write(ctx, "DELETE", fmt.Sprintf("/repos/%s/%s/invitations/%d", org, repo, id), nil)
}
