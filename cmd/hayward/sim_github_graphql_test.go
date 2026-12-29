package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
)

func (s *simGitHub) handleGraphQLLocked(reqBody []byte) (int, string, error) {
	var payload struct {
		Query     string
		Variables struct {
			Org string
		}
	}
	if err := json.Unmarshal(reqBody, &payload); err != nil {
		return http.StatusBadRequest, `{"message":"invalid graphql payload"}`, nil
	}
	if payload.Variables.Org != s.org {
		s.t.Errorf("unexpected GraphQL organisation %q, want %q", payload.Variables.Org, s.org)
		return http.StatusNotFound, `{"errors":[{"message":"org not found"}]}`, nil
	}

	wantsSources := strings.Contains(payload.Query, "permissionSources")
	if wantsSources {
		s.permissionSourceQueries++
	}
	// Classic tokens without admin:org must keep every GraphQL query within the
	// reviewed least-privilege field list.
	if s.oauthScopes != "" && !s.hasAdminOrgScopeLocked() {
		if err := checkReadQuery(payload.Query); err != nil {
			s.t.Errorf("least-privilege GraphQL regression: %v", err)
			return http.StatusForbidden, `{"errors":[{"message":"forbidden field"}]}`, nil
		}
	}

	switch {
	case strings.Contains(payload.Query, "membersWithRole("):
		type edge struct {
			Role string `json:"role"`
			Node struct {
				Login      string `json:"login"`
				DatabaseID int64  `json:"databaseId"`
			} `json:"node"`
		}
		edges := make([]edge, 0, len(s.members))
		for _, k := range slices.Sorted(maps.Keys(s.members)) {
			m := s.members[k]
			role := "MEMBER"
			if m.admin {
				role = "ADMIN"
			}
			e := edge{Role: role}
			e.Node.Login = m.login
			e.Node.DatabaseID = m.id
			edges = append(edges, e)
		}
		data, err := json.Marshal(map[string]any{
			"data": map[string]any{
				"organization": map[string]any{
					"membersWithRole": map[string]any{
						"pageInfo": map[string]any{"hasNextPage": false, "endCursor": ""},
						"edges":    edges,
					},
				},
			},
		})
		return http.StatusOK, string(data), err

	case strings.Contains(payload.Query, "teams("):
		nodes := make([]map[string]any, 0, len(s.teams))
		for _, slug := range slices.Sorted(maps.Keys(s.teams)) {
			team := s.teams[slug]
			privacy := "SECRET"
			if team.closed {
				privacy = "VISIBLE"
			}
			var parent any
			if team.parent != "" {
				parent = map[string]any{"slug": team.parent}
			}

			memberEdges := make([]map[string]any, 0, len(team.members))
			for _, mk := range slices.Sorted(maps.Keys(team.members)) {
				tm := team.members[mk]
				role := "MEMBER"
				if tm.maintainer {
					role = "MAINTAINER"
				}
				id := s.members[mk].id
				memberEdges = append(memberEdges, map[string]any{
					"role": role,
					"node": map[string]any{"login": tm.login, "databaseId": id},
				})
			}

			repoEdges := make([]map[string]any, 0, len(s.repos))
			for _, rk := range slices.Sorted(maps.Keys(s.repos)) {
				if eff := s.effectiveTeamRepoLocked(slug, rk); eff != "" {
					repoEdges = append(repoEdges, map[string]any{
						"permission": simGraphQLPermission(eff),
						"node":       map[string]any{"name": s.repos[rk].name},
					})
				}
			}

			nodes = append(nodes, map[string]any{
				"databaseId":          team.id,
				"slug":                team.slug,
				"name":                team.name,
				"description":         team.description,
				"privacy":             privacy,
				"notificationSetting": strings.ToUpper(team.notifications),
				"parentTeam":          parent,
				"members": map[string]any{
					"pageInfo": map[string]any{"hasNextPage": false, "endCursor": ""},
					"edges":    memberEdges,
				},
				"repositories": map[string]any{
					"pageInfo": map[string]any{"hasNextPage": false, "endCursor": ""},
					"edges":    repoEdges,
				},
			})
		}
		data, err := json.Marshal(map[string]any{
			"data": map[string]any{
				"organization": map[string]any{
					"teams": map[string]any{
						"pageInfo": map[string]any{"hasNextPage": false, "endCursor": ""},
						"nodes":    nodes,
					},
				},
			},
		})
		return http.StatusOK, string(data), err

	case strings.Contains(payload.Query, "collaborators(affiliation:DIRECT"):
		if wantsSources && s.denyPermissionSources {
			return http.StatusOK, `{"errors":[{"message":"permissionSources requires admin:org"}]}`, nil
		}
		if !wantsSources {
			if err := checkReadQuery(payload.Query); err != nil {
				s.t.Errorf("unreviewed fallback GraphQL query: %v", err)
				return http.StatusForbidden, `{"errors":[{"message":"forbidden field"}]}`, nil
			}
		}
		nodes := make([]map[string]any, 0, len(s.repos))
		for _, rk := range slices.Sorted(maps.Keys(s.repos)) {
			repo := s.repos[rk]
			edges := make([]map[string]any, 0, len(repo.collaborators))
			for _, ck := range slices.Sorted(maps.Keys(repo.collaborators)) {
				collab := repo.collaborators[ck]
				edge := map[string]any{
					"permission": simGraphQLPermission(collab.permission),
					"node":       map[string]any{"login": collab.login, "databaseId": s.userIDLocked(ck)},
				}
				if wantsSources {
					edge["permissionSources"] = []map[string]any{
						{
							"roleName": simPublicPermission(collab.permission),
							"source":   map[string]any{"__typename": "Repository"},
						},
					}
				}
				edges = append(edges, edge)
			}
			nodes = append(nodes, map[string]any{
				"name":       repo.name,
				"isArchived": repo.archived,
				"collaborators": map[string]any{
					"pageInfo": map[string]any{"hasNextPage": false, "endCursor": ""},
					"edges":    edges,
				},
			})
		}
		data, err := json.Marshal(map[string]any{
			"data": map[string]any{
				"organization": map[string]any{
					"repositories": map[string]any{
						"pageInfo": map[string]any{"hasNextPage": false, "endCursor": ""},
						"nodes":    nodes,
					},
				},
			},
		})
		return http.StatusOK, string(data), err
	}

	s.t.Errorf("unexpected GraphQL query: %s", payload.Query)
	return http.StatusBadRequest, `{"errors":[{"message":"unexpected query"}]}`, fmt.Errorf("unexpected graphql query")
}
