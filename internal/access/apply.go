package access

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/jcradock/hayward/internal/config"
	"github.com/jcradock/hayward/internal/github"
)

type Limits struct {
	Changes           int
	Removals          int
	MaxAdminExposures *int
}

func (l Limits) Check(p *Plan) error {
	var errs []error
	if len(p.Changes) > l.Changes {
		errs = append(errs, fmt.Errorf("planned changes (%d) exceed --max-changes=%d", len(p.Changes), l.Changes))
	}
	if n := p.Removals(); n > l.Removals {
		errs = append(errs, fmt.Errorf("planned removals (%d) exceed --max-removals=%d", n, l.Removals))
	}
	if l.MaxAdminExposures != nil {
		if n := p.AdminExposures(); n > *l.MaxAdminExposures {
			errs = append(errs, fmt.Errorf("planned admin exposures (%d) exceed --max-admin-exposures=%d", n, *l.MaxAdminExposures))
		}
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
	if err := checkDependencyOrder(plan); err != nil {
		return fmt.Errorf("refusing to apply: %w", err)
	}
	if err := client.CheckBudget(ctx, len(plan.Changes)); err != nil {
		return err
	}
	owners := newOwnerState(live)
	a := &applier{
		client: client,
		org:    plan.Org,
		live:   live,
		teams:  map[string]int64{},
		owners: owners,
	}
	if live != nil {
		for slug, team := range live.Teams {
			a.teams[slug] = team.ID
		}
	}
	for _, change := range plan.Changes {
		if change.Op == UpdateTeam && change.FromTeam != "" {
			id := change.Settings.ID
			if live != nil {
				if lt := live.Teams[change.FromTeam]; lt != nil && lt.ID > 0 {
					id = lt.ID
				}
			}
			a.teams[change.Team] = id
			if a.teamSlugs == nil {
				a.teamSlugs = map[string]string{}
			}
			a.teamSlugs[change.Team] = change.FromTeam
		}
	}
	failedOps := map[string]string{}
	recordFailure := func(c Change) {
		if k := changeKey(c); k != "" {
			if c.Op == CreateTeam {
				failedOps[k] = fmt.Sprintf("team %s was not created", c.Team)
			} else {
				failedOps[k] = changeLabel(c)
			}
		}
		if c.Op == UpdateTeam && c.FromTeam != "" {
			delete(a.teams, c.Team)
			delete(a.teamSlugs, c.Team)
		}
	}
	observer, _ := out.(applyObserver)
	var failures []error
	for i, change := range plan.Changes {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return errors.Join(append(failures, fmt.Errorf("stopped with %d of %d changes left: %w", len(plan.Changes)-i, len(plan.Changes), ctxErr))...)
		}
		if owners.wouldRemoveLastOwner(change) {
			err := fmt.Errorf("refused to %s: would leave no active organisation owner", changeLabel(change))
			recordFailure(change)
			if observer != nil {
				observer.recordRefusal(i, err)
			}
			failures = append(failures, err)
			fmt.Fprintf(out, "  refused: %s\n", changeLabel(change))
			continue
		}
		if prereq, blocked := unmetRequirement(change, failedOps); blocked {
			err := fmt.Errorf("refused to %s: prerequisite failed (%s)", changeLabel(change), prereq)
			recordFailure(change)
			if observer != nil {
				observer.recordRefusal(i, err)
			}
			failures = append(failures, err)
			fmt.Fprintf(out, "  refused: %s\n", changeLabel(change))
			continue
		}
		err := a.apply(ctx, change)
		if err != nil {
			owners.applyAttemptFailure(change)
			recordFailure(change)
			if observer != nil {
				observer.recordApply(i, false, err)
			}
			var limit *github.RateLimitError
			if errors.As(err, &limit) || ctx.Err() != nil {
				return errors.Join(append(failures, fmt.Errorf("stopped with %d of %d changes left: %w", len(plan.Changes)-i, len(plan.Changes), err))...)
			}
			failures = append(failures, fmt.Errorf("%s: %w", change.Text, err))
			fmt.Fprintf(out, "  failed: %s\n", change.Text)
			continue
		}
		owners.applySuccess(change)
		if observer != nil {
			observer.recordApply(i, true, nil)
		}
		fmt.Fprintf(out, "  done: %s\n", change.Text)
	}
	return errors.Join(failures...)
}

func unmetRequirement(c Change, failedOps map[string]string) (string, bool) {
	for _, req := range c.requires {
		if label, failed := failedOps[req]; failed {
			return label, true
		}
	}
	return "", false
}

type ownerState struct {
	members   map[string]bool
	memberIDs map[string]int64
	owners    map[string]bool
}

func newOwnerState(live *github.Live) *ownerState {
	s := &ownerState{
		members:   map[string]bool{},
		memberIDs: map[string]int64{},
		owners:    map[string]bool{},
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
		if member.ID > 0 {
			s.memberIDs[k] = member.ID
		}
		if member.Admin {
			s.owners[k] = true
		}
	}
	return s
}

func (s *ownerState) expectedPromotionID(c Change) (int64, error) {
	key := config.Key(c.User)
	if !s.members[key] {
		return 0, fmt.Errorf("user %s is not an active organisation member", c.User)
	}
	liveID := s.memberIDs[key]
	if c.UserID != 0 && liveID != 0 && c.UserID != liveID {
		return 0, fmt.Errorf("conflicting account ids for %s: planned %d, live %d", c.User, c.UserID, liveID)
	}
	expectedID := c.UserID
	if expectedID == 0 {
		expectedID = liveID
	}
	if expectedID <= 0 {
		return 0, fmt.Errorf("no known account id to verify promotion of %s", c.User)
	}
	return expectedID, nil
}

func (s *ownerState) verifyPromotion(c Change, m github.Membership) error {
	expectedID, err := s.expectedPromotionID(c)
	if err != nil {
		return err
	}
	if m.State != "active" {
		return fmt.Errorf("expected active membership for %s, got state %q", c.User, m.State)
	}
	if m.Role != "admin" {
		return fmt.Errorf("expected admin role for %s, got role %q", c.User, m.Role)
	}
	if m.Login == "" || config.Key(m.Login) != config.Key(c.User) {
		return fmt.Errorf("expected membership for %s, got login %q", c.User, m.Login)
	}
	if m.UserID <= 0 {
		return fmt.Errorf("missing user id in membership response for %s", c.User)
	}
	if m.UserID != expectedID {
		return fmt.Errorf("expected account id %d for %s, got %d", expectedID, c.User, m.UserID)
	}
	return nil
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
		delete(s.memberIDs, key)
	case SetMemberRole:
		if c.Permission == "admin" {
			if _, err := s.expectedPromotionID(c); err == nil {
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
		delete(s.memberIDs, key)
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

func checkDependencyOrder(plan *Plan) error {
	seen := map[string]bool{}
	for _, c := range plan.Changes {
		for _, req := range c.requires {
			if !seen[req] {
				return fmt.Errorf("cannot %s: prerequisite %s is missing or not ordered earlier", changeLabel(c), req)
			}
		}
		if key := changeKey(c); key != "" {
			seen[key] = true
		}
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
	client    *github.Client
	org       string
	live      *github.Live
	teams     map[string]int64
	teamSlugs map[string]string
	owners    *ownerState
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
		targetSlug := c.Team
		if c.FromTeam != "" {
			targetSlug = c.FromTeam
		}
		id, slug, err := a.client.UpdateTeam(ctx, a.org, targetSlug, settings)
		if err != nil {
			return err
		}
		if c.FromTeam != "" {
			if slug != c.Team {
				return fmt.Errorf("GitHub gave the renamed team the slug %q, expected %q", slug, c.Team)
			}
			expectedID := a.teams[c.Team]
			if id <= 0 || (expectedID > 0 && id != expectedID) {
				return fmt.Errorf("GitHub returned team id %d for renamed team %s, expected %d", id, c.Team, expectedID)
			}
			delete(a.teams, c.FromTeam)
			a.teams[c.Team] = id
			delete(a.teamSlugs, c.Team)
		} else if slug != "" && slug != c.Team {
			return fmt.Errorf("GitHub gave the team the slug %s", slug)
		}
		return nil
	case RemoveMember:
		return a.client.RemoveMember(ctx, a.org, c.User)
	case ConvertMember:
		return a.client.ConvertMember(ctx, a.org, c.User)
	case SetMemberRole:
		membership, err := a.client.SetMemberRole(ctx, a.org, c.User, c.Permission)
		if err != nil {
			return err
		}
		if c.Permission == "admin" {
			return a.owners.verifyPromotion(c, membership)
		}
		return nil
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
		slug, err := a.teamSlug(c.Team)
		if err != nil {
			return err
		}
		return a.client.SetTeamMember(ctx, a.org, slug, c.User, c.Permission)
	case RemoveTeamMember:
		slug, err := a.teamSlug(c.Team)
		if err != nil {
			return err
		}
		return a.client.RemoveTeamMember(ctx, a.org, slug, c.User)
	case AddTeamRole:
		slug, err := a.teamSlug(c.Team)
		if err != nil {
			return err
		}
		return a.client.AddTeamRole(ctx, a.org, slug, a.live.RoleIDs[c.Permission])
	case RemoveTeamRole:
		slug, err := a.teamSlug(c.Team)
		if err != nil {
			return err
		}
		return a.client.RemoveTeamRole(ctx, a.org, slug, a.live.RoleIDs[c.Permission])
	case AddUserRole:
		return a.client.AddUserRole(ctx, a.org, c.User, a.live.RoleIDs[c.Permission])
	case RemoveUserRole:
		return a.client.RemoveUserRole(ctx, a.org, c.User, a.live.RoleIDs[c.Permission])
	case SetTeamRepo:
		slug, err := a.teamSlug(c.Team)
		if err != nil {
			return err
		}
		return a.client.SetTeamRepo(ctx, a.org, slug, c.Repo, c.Permission)
	case RemoveTeamRepo:
		slug, err := a.teamSlug(c.Team)
		if err != nil {
			return err
		}
		return a.client.RemoveTeamRepo(ctx, a.org, slug, c.Repo)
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

func (a *applier) teamSlug(slug string) (string, error) {
	if _, err := a.teamID(slug); err != nil {
		return "", err
	}
	if liveSlug, ok := a.teamSlugs[slug]; ok {
		return liveSlug, nil
	}
	return slug, nil
}
