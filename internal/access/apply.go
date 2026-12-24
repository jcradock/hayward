package access

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/jcradock/hayward/internal/config"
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
	if len(plan.Blocked) > 0 {
		return fmt.Errorf("refusing to apply: %d blocked (%s)", len(plan.Blocked), plan.Blocked[0])
	}
	if err := checkOwnerSafety(plan, live); err != nil {
		return fmt.Errorf("refusing to apply: %w", err)
	}
	if err := client.CheckBudget(ctx, len(plan.Changes)); err != nil {
		return err
	}
	a := &applier{client: client, org: plan.Org, live: live, teams: map[string]int64{}}
	for slug, team := range live.Teams {
		a.teams[slug] = team.ID
	}
	owners := newOwnerState(live)
	var failures []error
	for i, change := range plan.Changes {
		if owners.wouldRemoveLastOwner(change) {
			err := fmt.Errorf("refused to %s: would leave no active organisation owner", changeLabel(change))
			failures = append(failures, err)
			fmt.Fprintf(out, "  refused: %s\n", changeLabel(change))
			continue
		}
		err := a.apply(ctx, change)
		var limit *github.RateLimitError
		if errors.As(err, &limit) || ctx.Err() != nil {
			return errors.Join(append(failures, fmt.Errorf("stopped with %d of %d changes left: %w", len(plan.Changes)-i, len(plan.Changes), err))...)
		}
		if err != nil {
			owners.applyAttemptFailure(change)
			failures = append(failures, fmt.Errorf("%s: %w", change.Text, err))
			fmt.Fprintf(out, "  failed: %s\n", change.Text)
			continue
		}
		owners.applySuccess(change)
		fmt.Fprintf(out, "  done: %s\n", change.Text)
	}
	return errors.Join(failures...)
}

type ownerState struct {
	members map[string]bool
	owners  map[string]bool
}

func newOwnerState(live *github.Live) *ownerState {
	s := &ownerState{
		members: map[string]bool{},
		owners:  map[string]bool{},
	}
	if live == nil {
		return s
	}
	for key, member := range live.Members {
		k := config.Key(key)
		if member.Login != "" {
			k = config.Key(member.Login)
		}
		s.members[k] = true
		if member.Admin {
			s.owners[k] = true
		}
	}
	return s
}

func removesOrDemotesOwner(c Change) bool {
	switch c.Op {
	case RemoveMember, ConvertMember:
		return true
	case SetMemberRole:
		return c.Permission != "admin"
	default:
		return false
	}
}

func (s *ownerState) wouldRemoveLastOwner(c Change) bool {
	if !removesOrDemotesOwner(c) {
		return false
	}
	key := config.Key(c.User)
	return s.owners[key] && len(s.owners) <= 1
}

func (s *ownerState) applySuccess(c Change) {
	key := config.Key(c.User)
	switch c.Op {
	case RemoveMember, ConvertMember:
		delete(s.owners, key)
		delete(s.members, key)
	case SetMemberRole:
		if c.Permission == "admin" {
			if s.members[key] {
				s.owners[key] = true
			}
		} else {
			delete(s.owners, key)
		}
	}
}

func (s *ownerState) applyAttemptFailure(c Change) {
	key := config.Key(c.User)
	switch c.Op {
	case RemoveMember, ConvertMember:
		delete(s.owners, key)
		delete(s.members, key)
	case SetMemberRole:
		if c.Permission != "admin" {
			delete(s.owners, key)
		}
	}
}

func checkOwnerSafety(plan *Plan, live *github.Live) error {
	if plan == nil || live == nil {
		return nil
	}
	state := newOwnerState(live)
	for _, change := range plan.Changes {
		if state.wouldRemoveLastOwner(change) {
			return fmt.Errorf("cannot %s: would leave no active organisation owner", changeLabel(change))
		}
		state.applySuccess(change)
	}
	return nil
}

func changeLabel(c Change) string {
	if c.Text != "" {
		return c.Text
	}
	return fmt.Sprintf("change %s", c.User)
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
			id, exists := a.teams[slug]
			if !exists {
				return fmt.Errorf("team %s was not created", slug)
			}
			ids = append(ids, id)
		}
		return a.client.Invite(ctx, a.org, c.UserID, c.Permission, ids)
	case SetTeamMember:
		return a.client.SetTeamMember(ctx, a.org, c.Team, c.User, c.Permission)
	case RemoveTeamMember:
		return a.client.RemoveTeamMember(ctx, a.org, c.Team, c.User)
	case AddTeamRole:
		return a.client.AddTeamRole(ctx, a.org, c.Team, a.live.RoleIDs[c.Permission])
	case RemoveTeamRole:
		return a.client.RemoveTeamRole(ctx, a.org, c.Team, a.live.RoleIDs[c.Permission])
	case AddUserRole:
		return a.client.AddUserRole(ctx, a.org, c.User, a.live.RoleIDs[c.Permission])
	case RemoveUserRole:
		return a.client.RemoveUserRole(ctx, a.org, c.User, a.live.RoleIDs[c.Permission])
	case SetTeamRepo:
		return a.client.SetTeamRepo(ctx, a.org, c.Team, c.Repo, c.Permission)
	case RemoveTeamRepo:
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
	parent, exists := a.teams[c.Settings.Parent]
	if !exists {
		return settings, fmt.Errorf("team %s was not created", c.Settings.Parent)
	}
	settings.ParentID = &parent
	return settings, nil
}
