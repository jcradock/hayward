package github

import (
	"context"
	"errors"
	"fmt"

	"github.com/jcradock/hayward/internal/config"
)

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
			DatabaseID    int64
			Name          string
			IsArchived    bool
			Collaborators *collaboratorPage
		}
	}
	seen := map[string]bool{}
	for cursor := (*string)(nil); ; {
		repoQuery := `query($org:String!,$after:String){organization(login:$org){repositories(first:100,after:$after){pageInfo{hasNextPage endCursor} nodes{databaseId name isArchived collaborators(affiliation:DIRECT,first:100){` + collaboratorFields(c.omitPermissionSources) + `}}}}}`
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
			repo := &Repo{ID: node.DatabaseID, Name: node.Name, Archived: node.IsArchived, Direct: map[string]DirectAccess{}}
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
			repo.Direct[config.Key(edge.Node.Login)] = DirectAccess{Login: edge.Node.Login, ID: edge.Node.DatabaseID, Permission: best, Overall: overall}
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
