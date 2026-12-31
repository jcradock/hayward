package github

import (
	"context"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"time"

	"github.com/jcradock/hayward/internal/config"
)

func (l *Live) CloneForResolve() *Live {
	if l == nil {
		return nil
	}
	clone := *l
	clone.RepoAliases = map[string]string{}
	clone.MissingUsers = map[string]bool{}
	clone.UserIDs = map[string]int64{}
	clone.RepoInvitations = map[string][]RepoInvitation{}
	return &clone
}

type ResolveOptions struct {
	AllInvitations bool
	Now            time.Time
	Reuse          *Live
	Recheck        []string
}

func (c *Client) Resolve(ctx context.Context, live *Live, org *config.Org, allInvitations bool, recheck ...string) error {
	return c.ResolveWithOptions(ctx, live, org, ResolveOptions{AllInvitations: allInvitations, Recheck: recheck})
}

func (c *Client) ResolveWithOptions(ctx context.Context, live *Live, org *config.Org, opts ResolveOptions) error {
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	return c.resolve(ctx, live, org, opts.AllInvitations, opts.Reuse, now, opts.Recheck...)
}

func (c *Client) resolve(ctx context.Context, live *Live, org *config.Org, allInvitations bool, reuse *Live, now time.Time, recheck ...string) error {
	for _, key := range slices.Sorted(maps.Keys(org.Repos)) {
		if err := c.resolveRepo(ctx, live, org.Name, key, org.Repos[key].Name, reuse); err != nil {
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
	for key, member := range org.Members {
		if !active[key] && (member.ID == 0 || byID[member.ID] == "") {
			if err := c.resolveUser(ctx, live, member.Login, reuse); err != nil {
				return withOrg(org.Name, err)
			}
		}
	}
	check := map[string]bool{}
	for _, key := range recheck {
		if alias := live.RepoAliases[key]; alias != "" {
			key = alias
		}
		if repo := live.Repos[key]; repo != nil && !repo.Archived {
			check[key] = true
		}
	}
	type pendingLookup struct {
		repoKey string
		login   string
		id      int64
	}
	var lookups []pendingLookup
	for key, declared := range org.Repos {
		if org.RepoManagement(declared) == config.Unmanaged {
			continue
		}
		if alias := live.RepoAliases[key]; alias != "" {
			key = alias
		}
		repo, exists := live.Repos[key]
		if !exists {
			continue
		}
		var directByID map[int64]string
		for login, collaborator := range declared.Collaborators {
			if collaborator.ExpiredAt(now) {
				check[key] = true
				continue
			}
			target := login
			if collaborator.ID != 0 {
				if current := byID[collaborator.ID]; current != "" {
					target = current
				} else {
					if directByID == nil {
						directByID = make(map[int64]string, len(repo.Direct))
						for dk, d := range repo.Direct {
							if d.ID != 0 {
								directByID[d.ID] = dk
							}
						}
					}
					if current := directByID[collaborator.ID]; current != "" {
						target = current
					}
				}
			} else if current := byID[org.Members[login].ID]; current != "" && current != login {
				if _, conflict := org.Members[current]; conflict {
					continue
				}
				target = current
			}
			d, has := repo.Direct[target]
			if !has || (collaborator.ID != 0 && d.ID != collaborator.ID) {
				check[key] = true
				if _, member := live.Members[target]; !member {
					lookups = append(lookups, pendingLookup{repoKey: key, login: collaborator.Login, id: collaborator.ID})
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
		if err := c.fetchRepoInvitations(ctx, live, org.Name, key, reuse); err != nil {
			return withOrg(org.Name, err)
		}
	}
	for _, lookup := range lookups {
		if lookup.id != 0 {
			matched := false
			for _, inv := range live.RepoInvitations[lookup.repoKey] {
				if inv.UserID == lookup.id {
					matched = true
					break
				}
			}
			if matched {
				continue
			}
		}
		if err := c.resolveUser(ctx, live, lookup.login, reuse); err != nil {
			return withOrg(org.Name, err)
		}
	}
	return nil
}

func (c *Client) resolveUser(ctx context.Context, live *Live, login string, reuse *Live) error {
	key := config.Key(login)
	if _, done := live.UserIDs[key]; done || live.MissingUsers[key] {
		return nil
	}
	if reuse != nil {
		if id, ok := reuse.UserIDs[key]; ok {
			live.UserIDs[key] = id
			return nil
		}
		if reuse.MissingUsers[key] {
			live.MissingUsers[key] = true
			return nil
		}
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

func (c *Client) resolveRepo(ctx context.Context, live *Live, org, key, name string, reuse *Live) error {
	if _, exists := live.Repos[key]; exists {
		return nil
	}
	if reuse != nil {
		if alias, ok := reuse.RepoAliases[key]; ok {
			live.RepoAliases[key] = alias
			return nil
		}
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

func (c *Client) fetchRepoInvitations(ctx context.Context, live *Live, org, key string, reuse *Live) error {
	if reuse != nil {
		if invitations, ok := reuse.RepoInvitations[key]; ok {
			live.RepoInvitations[key] = invitations
			return nil
		}
	}
	invitations, err := list[struct {
		ID          int64     `json:"id"`
		Permissions string    `json:"permissions"`
		Expired     bool      `json:"expired"`
		CreatedAt   time.Time `json:"created_at"`
		Invitee     *struct {
			ID    int64  `json:"id"`
			Login string `json:"login"`
		} `json:"invitee"`
	}](ctx, c, "/repos/"+org+"/"+live.Repos[key].Name+"/invitations?per_page=100")
	if err != nil {
		return err
	}
	live.RepoInvitations[key] = nil
	for _, invitation := range invitations {
		if invitation.Expired {
			continue
		}
		found := RepoInvitation{ID: invitation.ID, Permission: permission(invitation.Permissions), CreatedAt: invitation.CreatedAt}
		if invitation.Invitee != nil {
			found.Login = invitation.Invitee.Login
			found.UserID = invitation.Invitee.ID
		}
		live.RepoInvitations[key] = append(live.RepoInvitations[key], found)
	}
	return nil
}
