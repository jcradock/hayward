package access

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/jcradock/hayward/internal/github"
)

type Limits struct{ Changes, Removals int }

func (l Limits) Check(p *Plan) error {
	var errs []error
	if len(p.Changes) > l.Changes {
		errs = append(errs, fmt.Errorf("planned changes (%d) exceed --max-changes=%d", len(p.Changes), l.Changes))
	}
	if n := p.Removals(); n > l.Removals {
		errs = append(errs, fmt.Errorf("planned removals (%d) exceed --max-removals=%d", n, l.Removals))
	}
	return errors.Join(errs...)
}

func Apply(ctx context.Context, client *github.Client, plan *Plan, live *github.Live, limits Limits, out io.Writer) error {
	if err := limits.Check(plan); err != nil {
		return fmt.Errorf("refusing to apply: %w", err)
	}
	if err := client.CheckBudget(ctx, len(plan.Changes)); err != nil {
		return err
	}
	a := &applier{client: client, org: plan.Org, live: live, teams: map[string]int64{}}
	for slug, team := range live.Teams {
		a.teams[slug] = team.ID
	}
	var failures []error
	for i, change := range plan.Changes {
		err := a.apply(ctx, change)
		var limit *github.RateLimitError
		if errors.As(err, &limit) || ctx.Err() != nil {
			return errors.Join(append(failures, fmt.Errorf("stopped with %d of %d changes left: %w", len(plan.Changes)-i, len(plan.Changes), err))...)
		}
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", change.Text, err))
			fmt.Fprintf(out, "  failed: %s\n", change.Text)
			continue
		}
		fmt.Fprintf(out, "  done: %s\n", change.Text)
	}
	return errors.Join(failures...)
}

type applier struct {
	client *github.Client
	org    string
	live   *github.Live
	teams  map[string]int64
}

func (a *applier) apply(ctx context.Context, c Change) error {
	switch c.Op {
	case CreateTeam:
		settings, err := a.settings(c)
		if err != nil {
			return err
		}
		id, slug, err := a.client.CreateTeam(ctx, a.org, settings)
		if err != nil {
			return err
		}
		if slug != c.Team {
			return fmt.Errorf("GitHub gave the team the slug %s", slug)
		}
		if id <= 0 {
			return fmt.Errorf("GitHub returned invalid team id %d", id)
		}
		a.teams[slug] = id
		return nil
	case UpdateTeam:
		settings, err := a.settings(c)
		if err != nil {
			return err
		}
		return a.client.UpdateTeam(ctx, a.org, c.Team, settings)
	case RemoveMember:
		return a.client.RemoveMember(ctx, a.org, c.User)
	case ConvertMember:
		return a.client.ConvertMember(ctx, a.org, c.User)
	case SetMemberRole:
		return a.client.SetMemberRole(ctx, a.org, c.User, c.Permission)
	case Invite:
		ids := []int64{}
		for _, slug := range c.Teams {
			id, err := a.teamID(slug)
			if err != nil {
				return err
			}
			ids = append(ids, id)
		}
		return a.client.Invite(ctx, a.org, c.UserID, c.Permission, ids)
	case SetTeamMember:
		if _, err := a.teamID(c.Team); err != nil {
			return err
		}
		return a.client.SetTeamMember(ctx, a.org, c.Team, c.User, c.Permission)
	case RemoveTeamMember:
		if _, err := a.teamID(c.Team); err != nil {
			return err
		}
		return a.client.RemoveTeamMember(ctx, a.org, c.Team, c.User)
	case AddTeamRole:
		if _, err := a.teamID(c.Team); err != nil {
			return err
		}
		return a.client.AddTeamRole(ctx, a.org, c.Team, a.live.RoleIDs[c.Permission])
	case RemoveTeamRole:
		if _, err := a.teamID(c.Team); err != nil {
			return err
		}
		return a.client.RemoveTeamRole(ctx, a.org, c.Team, a.live.RoleIDs[c.Permission])
	case AddUserRole:
		return a.client.AddUserRole(ctx, a.org, c.User, a.live.RoleIDs[c.Permission])
	case RemoveUserRole:
		return a.client.RemoveUserRole(ctx, a.org, c.User, a.live.RoleIDs[c.Permission])
	case SetTeamRepo:
		if _, err := a.teamID(c.Team); err != nil {
			return err
		}
		return a.client.SetTeamRepo(ctx, a.org, c.Team, c.Repo, c.Permission)
	case RemoveTeamRepo:
		if _, err := a.teamID(c.Team); err != nil {
			return err
		}
		return a.client.RemoveTeamRepo(ctx, a.org, c.Team, c.Repo)
	case SetCollaborator:
		return a.client.SetCollaborator(ctx, a.org, c.Repo, c.User, c.Permission)
	case RemoveCollaborator:
		return a.client.RemoveCollaborator(ctx, a.org, c.Repo, c.User)
	case CancelRepoInvitation:
		return a.client.CancelRepoInvitation(ctx, a.org, c.Repo, c.InvitationID)
	case DeleteTeam:
		return a.client.DeleteTeam(ctx, a.org, c.Team)
	}
	return fmt.Errorf("unknown operation %d", c.Op)
}

func (a *applier) settings(c Change) (github.TeamSettings, error) {
	settings := github.TeamSettings{
		Name: c.Settings.Name, Description: c.Settings.Description,
		Privacy: c.Settings.Privacy, Notifications: c.Settings.Notifications,
	}
	if settings.Privacy == "" {
		settings.Privacy = "closed"
	}
	if c.Settings.Parent == "" {
		return settings, nil
	}
	parent, err := a.teamID(c.Settings.Parent)
	if err != nil {
		return settings, err
	}
	settings.ParentID = &parent
	return settings, nil
}

func (a *applier) teamID(slug string) (int64, error) {
	id, exists := a.teams[slug]
	if !exists {
		return 0, fmt.Errorf("team %s was not created", slug)
	}
	return id, nil
}
