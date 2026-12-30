package access

import (
	"bytes"

	"fmt"
	"slices"

	"go.yaml.in/yaml/v4"

	"github.com/jcradock/hayward/internal/config"
	"github.com/jcradock/hayward/internal/github"
)

type importedRepo struct {
	Teams         map[string]string `yaml:"teams,omitempty"`
	Collaborators map[string]string `yaml:"collaborators,omitempty"`
}

func publicPermission(level string) string {
	switch level {
	case "pull":
		return "read"
	case "push":
		return "write"
	default:
		return level
	}
}

// Import emits only configurations that reproduce the observed access without writes.
func Import(org string, live *github.Live) ([]byte, error) {

	doc := struct {
		Version      int
		Organization string
		Members      map[string]config.Member
		Teams        map[string]config.Team
		Repositories map[string]importedRepo
	}{1, org, map[string]config.Member{}, map[string]config.Team{}, map[string]importedRepo{}}
	for _, m := range live.Members {
		doc.Members[m.Login] = config.Member{ID: m.ID, Role: orgRole(m.Admin)}
	}
	for _, inv := range live.Invitations {
		if inv.Login == "" {
			continue
		}
		if inv.Role != "direct_member" && inv.Role != "admin" {
			return nil, fmt.Errorf("cannot import invitation role %q for %s", inv.Role, inv.Login)
		}
		doc.Members[inv.Login] = config.Member{Role: orgRole(inv.Role == "admin")}
	}
	for login, roles := range live.UserRoles {
		m, exists := doc.Members[login]
		if !exists {
			return nil, fmt.Errorf("cannot import organisation roles for unknown member %s", login)
		}
		m.OrgRoles = slices.Sorted(slices.Values(roles))
		doc.Members[login] = m
	}
	for key, repo := range live.Repos {
		r := importedRepo{Teams: map[string]string{}, Collaborators: map[string]string{}}
		for _, a := range repo.Direct {
			if a.Overall {
				return nil, fmt.Errorf("repository %s: cannot verify direct access for %s, retry with an organisation owner token (admin:org for classic tokens)", repo.Name, a.Login)
			}
			r.Collaborators[a.Login] = publicPermission(a.Permission)
		}
		for _, inv := range live.RepoInvitations[key] {
			if inv.Login != "" {
				r.Collaborators[inv.Login] = publicPermission(inv.Permission)
			}
		}
		doc.Repositories[repo.Name] = r
	}
	for slug, t := range live.Teams {
		team := config.Team{ID: t.ID, Name: t.Name, Parent: t.Parent, Description: t.Description, Notifications: t.Notifications}
		if !t.Closed {
			team.Privacy = "secret"
		}
		team.OrgRoles = slices.Sorted(slices.Values(live.TeamRoles[slug]))
		for _, m := range t.Members {
			if m.Maintainer {
				team.Maintainers = append(team.Maintainers, m.Login)
			} else {
				team.Members = append(team.Members, m.Login)
			}
		}
		slices.Sort(team.Maintainers)
		slices.Sort(team.Members)
		doc.Teams[slug] = team
		for key, level := range t.Repos {
			repo := live.Repos[key]
			if repo == nil {
				return nil, fmt.Errorf("team %s has access to invisible repository %s", slug, key)
			}
			// GitHub includes inherited grants in the team listing.
			if parent := live.Teams[t.Parent]; parent != nil && parent.Repos[key] == level {
				continue
			}
			doc.Repositories[repo.Name].Teams[slug] = publicPermission(level)
		}
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	head, err := config.ParseStandalone(buf.Bytes())
	if err != nil {
		return nil, err
	}
	plan := Build(head, live)
	if len(plan.Blocked) > 0 {
		return nil, fmt.Errorf("import blocked: %s", plan.Blocked[0])
	}
	if len(plan.Changes) > 0 {
		return nil, fmt.Errorf("import would change access: %s", plan.Changes[0].Text)
	}
	return buf.Bytes(), nil
}
