package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestPaginationSafety(t *testing.T) {
	t.Run("GraphQL repeated cursor fails", func(t *testing.T) {
		client, _ := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
			io.WriteString(w, `{"data":{"organization":{"membersWithRole":{"pageInfo":{"hasNextPage":true,"endCursor":"c1"},"edges":[{"role":"ADMIN","node":{"login":"alice","databaseId":1}}]}}}}`)
		})
		err := client.fetchMembers(context.Background(), "acme", &Live{Members: map[string]Member{}})
		var vis *VisibilityError
		if !errors.As(err, &vis) || !strings.Contains(err.Error(), "repeated cursor") {
			t.Fatalf("got %T (%v), want repeated cursor VisibilityError", err, err)
		}
	})

	t.Run("fillTeam null team on second page fails", func(t *testing.T) {
		client, _ := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
			io.WriteString(w, `{"data":{"organization":{"team":null}}}`)
		})
		team := &Team{Slug: "core", Members: map[string]TeamMember{}, Repos: map[string]string{}}
		err := client.fillTeam(context.Background(), "acme", team,
			&memberPage{PageInfo: pageInfo{HasNextPage: true, EndCursor: "p2"}, Edges: []*memberEdge{}},
			&repoPage{Edges: []*repoEdge{}},
		)
		var vis *VisibilityError
		if !errors.As(err, &vis) || !strings.Contains(err.Error(), "missing or null members while paginating") {
			t.Fatalf("got %T (%v), want VisibilityError", err, err)
		}
	})

	t.Run("fillTeam missing or null edges on paginated pages fails", func(t *testing.T) {
		for name, tc := range map[string]struct {
			members *memberPage
			repos   *repoPage
			body    string
			want    string
		}{
			"members page 2 missing members": {
				members: &memberPage{PageInfo: pageInfo{HasNextPage: true, EndCursor: "m2"}, Edges: []*memberEdge{}},
				repos:   &repoPage{Edges: []*repoEdge{}},
				body:    `{"data":{"organization":{"team":{}}}}`,
				want:    "missing or null members while paginating",
			},
			"members page 2 null edges": {
				members: &memberPage{PageInfo: pageInfo{HasNextPage: true, EndCursor: "m2"}, Edges: []*memberEdge{}},
				repos:   &repoPage{Edges: []*repoEdge{}},
				body:    `{"data":{"organization":{"team":{"members":{"edges":null}}}}}`,
				want:    "missing or null members while paginating",
			},
			"repos page 2 missing repositories": {
				members: &memberPage{Edges: []*memberEdge{}},
				repos:   &repoPage{PageInfo: pageInfo{HasNextPage: true, EndCursor: "r2"}, Edges: []*repoEdge{}},
				body:    `{"data":{"organization":{"team":{}}}}`,
				want:    "missing or null repositories while paginating",
			},
			"repos page 2 null edges": {
				members: &memberPage{Edges: []*memberEdge{}},
				repos:   &repoPage{PageInfo: pageInfo{HasNextPage: true, EndCursor: "r2"}, Edges: []*repoEdge{}},
				body:    `{"data":{"organization":{"team":{"repositories":{"edges":null}}}}}`,
				want:    "missing or null repositories while paginating",
			},
		} {
			t.Run(name, func(t *testing.T) {
				client, _ := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
					io.WriteString(w, tc.body)
				})
				team := &Team{Slug: "core", Members: map[string]TeamMember{}, Repos: map[string]string{}}
				err := client.fillTeam(context.Background(), "acme", team, tc.members, tc.repos)
				var vis *VisibilityError
				if !errors.As(err, &vis) || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("got %T (%v), want VisibilityError containing %q", err, err, tc.want)
				}
			})
		}
	})

	t.Run("Fetch rejects reproduced fail-open team responses and allows explicit empty arrays", func(t *testing.T) {
		for name, body := range map[string]string{
			"empty organization object":       `{"data":{"organization":{}}}`,
			"null teams nodes":                `{"data":{"organization":{"teams":{"nodes":null}}}}`,
			"team missing nested connections": `{"data":{"organization":{"teams":{"nodes":[{"slug":"dev"}]}}}}`,
		} {
			t.Run(name, func(t *testing.T) {
				fake := defaultFakeOrg()
				fake.teamsGQL = body
				client, _ := testClient(t, fake.handler(t))
				_, err := client.Fetch(context.Background(), "acme", false)
				var vis *VisibilityError
				if !errors.As(err, &vis) {
					t.Fatalf("Fetch with teamsGQL=%s: got %T (%v), want *VisibilityError", body, err, err)
				}
			})
		}

		t.Run("explicit empty arrays succeed", func(t *testing.T) {
			fake := defaultFakeOrg()
			fake.orgBody = `{"type":"Organization","public_repos":0,"total_private_repos":0,"plan":{"name":"free"}}`
			fake.teamsGQL = `{"data":{"organization":{"teams":{"nodes":[{"slug":"dev","name":"Dev","members":{"edges":[]},"repositories":{"edges":[]}}]}}}}`
			fake.reposGQL = `{"data":{"organization":{"repositories":{"nodes":[]}}}}`
			fake.rolesBody = `{"roles":[]}`
			fake.orgHeaders.Set("X-OAuth-Scopes", "admin:org, repo")
			client, _ := testClient(t, fake.handler(t))
			live, err := client.Fetch(context.Background(), "acme", true)
			if err != nil {
				t.Fatalf("expected explicit empty arrays to succeed, got %v", err)
			}
			if _, ok := live.Teams["dev"]; !ok {
				t.Fatalf("expected team dev in live.Teams, got %+v", live.Teams)
			}
		})

		t.Run("REST null list and missing roles fail safely", func(t *testing.T) {
			fake := defaultFakeOrg()
			fake.invitations = `null`
			client, _ := testClient(t, fake.handler(t))
			_, err := client.Fetch(context.Background(), "acme", false)
			var vis *VisibilityError
			if !errors.As(err, &vis) {
				t.Fatalf("null invitations: got %T (%v), want *VisibilityError", err, err)
			}

			fake2 := defaultFakeOrg()
			fake2.orgHeaders.Set("X-OAuth-Scopes", "admin:org, repo")
			fake2.rolesBody = `{}`
			client2, _ := testClient(t, fake2.handler(t))
			_, err = client2.Fetch(context.Background(), "acme", true)
			if !errors.As(err, &vis) {
				t.Fatalf("missing roles array: got %T (%v), want *VisibilityError", err, err)
			}
		})
	})

	t.Run("REST pagination loop fails", func(t *testing.T) {
		var base string
		c, _ := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Link", fmt.Sprintf(`<%s/x>; rel="next"`, base))
			io.WriteString(w, `[1]`)
		})
		base = c.BaseURL
		_, err := list[int](context.Background(), c, "/x")
		var vis *VisibilityError
		if !errors.As(err, &vis) || !strings.Contains(err.Error(), "repeated") {
			t.Fatalf("got %T (%v), want repeated pagination VisibilityError", err, err)
		}
	})

	t.Run("REST cross-origin pagination link rejected", func(t *testing.T) {
		client, _ := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Link", `<https://evil.example/x?page=2>; rel="next"`)
			io.WriteString(w, `[1]`)
		})
		if _, err := list[int](context.Background(), client, "/x"); err == nil || !strings.Contains(err.Error(), "unexpected pagination link") {
			t.Fatalf("got %v, want unexpected pagination link error", err)
		}
	})
}

func TestFetchReposCollaboratorPagination(t *testing.T) {
	var pages []string
	client, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Query     string
			Variables struct{ Name, After string }
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			return
		}
		if strings.Contains(req.Query, "repositories(first:100") {
			io.WriteString(w, `{"data":{"organization":{"repositories":{"nodes":[
				{"name":"small","collaborators":{"edges":[]}},
				{"name":"large","collaborators":{"pageInfo":{"hasNextPage":true,"endCursor":"c1"},"edges":[{"permission":"WRITE","node":{"login":"bob"}}]}}
			]}}}}`)
			return
		}
		sources := strings.Contains(req.Query, "permissionSources")
		pages = append(pages, fmt.Sprintf("%s:%s:%t", req.Variables.Name, req.Variables.After, sources))
		if sources {
			io.WriteString(w, `{"errors":[{"message":"permissionSources requires admin:org"}]}`)
			return
		}
		io.WriteString(w, `{"data":{"organization":{"repository":{"collaborators":{"pageInfo":{"hasNextPage":false},"edges":[{"permission":"ADMIN","node":{"login":"cara"}}]}}}}}`)
	})
	live := &Live{Repos: map[string]*Repo{}}
	if err := client.fetchRepos(t.Context(), "acme", live); err != nil {
		t.Fatal(err)
	}
	got := live.Repos["large"].Direct
	if strings.Join(pages, ",") != "large:c1:true,large:c1:false" || len(got) != 2 || !got["cara"].Overall || got["cara"].Permission != "admin" {
		t.Fatalf("pages %v, grants %v", pages, got)
	}
}

func TestPermissionSourcesFallbackIsTargeted(t *testing.T) {
	t.Run("FORBIDDEN on permissionSources path falls back and preserves Overall", func(t *testing.T) {
		calls := 0
		client, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
			calls++
			body, _ := io.ReadAll(r.Body)
			if strings.Contains(string(body), "permissionSources") {
				io.WriteString(w, `{"errors":[{"type":"FORBIDDEN","path":["organization","repositories",0,"collaborators","edges",0,"permissionSources"],"message":"Resource not accessible by integration"}]}`)
				return
			}
			io.WriteString(w, `{"data":{"organization":{"repositories":{"nodes":[{"name":"app","collaborators":{"edges":[{"permission":"WRITE","node":{"login":"guest","databaseId":2}}]}}]}}}}`)
		})
		live := &Live{Repos: map[string]*Repo{}}
		if err := client.fetchRepos(context.Background(), "acme", live); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if calls != 2 {
			t.Fatalf("calls = %d, want 2", calls)
		}
		got := live.Repos["app"].Direct["guest"]
		if !got.Overall || got.Permission != "push" {
			t.Fatalf("got %+v, want Overall push", got)
		}
	})

	t.Run("mixed permissionSources and collaborators error does not retry", func(t *testing.T) {
		calls := 0
		client, _ := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
			calls++
			io.WriteString(w, `{"errors":[{"type":"FORBIDDEN","path":["organization","repositories",0,"collaborators","edges",0,"permissionSources"],"message":"Resource not accessible by integration"},{"type":"FORBIDDEN","path":["organization","repositories",0,"collaborators"],"message":"Resource not accessible by integration"}]}`)
		})
		live := &Live{Repos: map[string]*Repo{}}
		err := client.fetchRepos(context.Background(), "acme", live)
		var gqlErr *GraphQLError
		if !errors.As(err, &gqlErr) || calls != 1 {
			t.Fatalf("got %T (%v) after %d calls, want *GraphQLError after 1 call", err, err, calls)
		}
	})
}
