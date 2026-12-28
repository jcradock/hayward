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

	"github.com/jcradock/hayward/internal/config"
)

type fakeOrgServer struct {
	orgHeaders  http.Header
	orgBody     string
	invitations string
	membersGQL  string
	teamsGQL    string
	reposGQL    string
	rolesBody   string
	roleTeams   map[string]string
	roleUsers   map[string]string
	roleReads   int
	repoQueries []string
}

func defaultFakeOrg() *fakeOrgServer {
	headers := make(http.Header)
	headers.Set("X-OAuth-Scopes", "read:org, repo")
	return &fakeOrgServer{
		orgHeaders:  headers,
		orgBody:     `{"type":"Organization","public_repos":1,"total_private_repos":1,"plan":{"name":"free"}}`,
		invitations: `[]`,
		membersGQL:  `{"data":{"organization":{"membersWithRole":{"edges":[{"role":"ADMIN","node":{"login":"alice","databaseId":1}}]}}}}`,
		teamsGQL:    `{"data":{"organization":{"teams":{"nodes":[]}}}}`,
		reposGQL:    `{"data":{"organization":{"repositories":{"nodes":[{"name":"pub","collaborators":{"edges":[]}},{"name":"priv","collaborators":{"edges":[{"permission":"ADMIN","node":{"login":"guest","databaseId":2}}]}}]}}}}`,
		rolesBody:   `{"roles":[]}`,
		roleTeams:   map[string]string{},
		roleUsers:   map[string]string{},
	}
}

func (f *fakeOrgServer) handler(t *testing.T) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/orgs/acme":
			for k, vals := range f.orgHeaders {
				for _, v := range vals {
					w.Header().Add(k, v)
				}
			}
			io.WriteString(w, f.orgBody)
		case r.Method == http.MethodGet && r.URL.Path == "/orgs/acme/invitations":
			io.WriteString(w, f.invitations)
		case r.Method == http.MethodGet && r.URL.Path == "/orgs/acme/organization-roles":
			f.roleReads++
			io.WriteString(w, f.rolesBody)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/orgs/acme/organization-roles/") && strings.HasSuffix(r.URL.Path, "/teams"):
			f.roleReads++
			if body, ok := f.roleTeams[r.URL.Path]; ok {
				io.WriteString(w, body)
				return
			}
			io.WriteString(w, `[]`)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/orgs/acme/organization-roles/") && strings.HasSuffix(r.URL.Path, "/users"):
			f.roleReads++
			if body, ok := f.roleUsers[r.URL.Path]; ok {
				io.WriteString(w, body)
				return
			}
			io.WriteString(w, `[]`)
		case r.Method == http.MethodPost && r.URL.Path == "/graphql":
			var payload struct{ Query string }
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Fatalf("decode graphql: %v", err)
			}
			switch {
			case strings.Contains(payload.Query, "membersWithRole("):
				io.WriteString(w, f.membersGQL)
			case strings.Contains(payload.Query, "teams("):
				io.WriteString(w, f.teamsGQL)
			case strings.Contains(payload.Query, "collaborators(affiliation:DIRECT"):
				f.repoQueries = append(f.repoQueries, payload.Query)
				io.WriteString(w, f.reposGQL)
			default:
				t.Fatalf("unexpected GraphQL query: %s", payload.Query)
			}
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
	}
}

func TestFetchPreservesLowScopeAndOptInRoles(t *testing.T) {
	for _, scopes := range []string{"read:org, repo", "write:org, repo", "admin:org, repo"} {
		t.Run(scopes, func(t *testing.T) {
			fake := defaultFakeOrg()
			fake.orgHeaders.Set("X-OAuth-Scopes", scopes)
			client, _ := testClient(t, fake.handler(t))
			live, err := client.Fetch(context.Background(), "acme", false)
			if err != nil {
				t.Fatalf("Fetch failed with scopes %q: %v", scopes, err)
			}
			if fake.roleReads != 0 {
				t.Fatalf("role endpoints called %d times when includeRoles=false", fake.roleReads)
			}
			if len(live.Repos) != 2 {
				t.Fatalf("got %d repos, want 2", len(live.Repos))
			}
			wantSources := strings.Contains(scopes, "admin:org")
			if len(fake.repoQueries) != 1 || strings.Contains(fake.repoQueries[0], "permissionSources") != wantSources {
				t.Fatalf("permissionSources in query = %v, want %v", len(fake.repoQueries) == 1 && strings.Contains(fake.repoQueries[0], "permissionSources"), wantSources)
			}
			// Ambiguous direct grant must remain marked Overall rather than silently skipped.
			direct, ok := live.Repos["priv"].Direct["guest"]
			if !ok || !direct.Overall || direct.Permission != "admin" {
				t.Fatalf("direct collaborator = %+v (ok=%v), want Overall admin", direct, ok)
			}
		})
	}
}

func TestClassicScopeVisibilityFailures(t *testing.T) {
	for name, tc := range map[string]struct {
		scopes   string
		accepted string
		want     []string
	}{
		"missing repo": {
			scopes: "read:org",
			want:   []string{"missing repo", "read:org and repo"},
		},
		"public_repo is not repo": {
			scopes: "read:org, public_repo",
			want:   []string{"missing repo", "read:org and repo"},
		},
		"missing read:org": {
			scopes: "repo",
			want:   []string{"missing read:org", "read:org and repo"},
		},
		"missing both": {
			scopes: "gist",
			want:   []string{"read:org and repo"},
		},
		"empty classic scopes": {
			scopes:   "",
			accepted: "read:org, repo",
			want:     []string{"no OAuth scopes", "read:org and repo"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			fake := defaultFakeOrg()
			fake.orgHeaders = make(http.Header)
			fake.orgHeaders.Set("X-OAuth-Scopes", tc.scopes)
			if tc.accepted != "" {
				fake.orgHeaders.Set("X-Accepted-OAuth-Scopes", tc.accepted)
			}
			client, _ := testClient(t, fake.handler(t))
			_, err := client.Fetch(context.Background(), "acme", false)
			var vis *VisibilityError
			if !errors.As(err, &vis) {
				t.Fatalf("got %T (%v), want *VisibilityError", err, err)
			}
			for _, sub := range tc.want {
				if !strings.Contains(err.Error(), sub) {
					t.Errorf("error %q missing %q", err.Error(), sub)
				}
			}
		})
	}
}

func TestSAMLSSODetection(t *testing.T) {
	t.Run("REST 200 partial-results fails safely and redacts org IDs", func(t *testing.T) {
		fake := defaultFakeOrg()
		fake.orgHeaders.Set("X-GitHub-SSO", "partial-results; organizations=12345,67890")
		client, _ := testClient(t, fake.handler(t))
		_, err := client.Fetch(context.Background(), "acme", false)
		var vis *VisibilityError
		if !errors.As(err, &vis) || vis.Org != "acme" {
			t.Fatalf("got %T (%v), want *VisibilityError for acme", err, err)
		}
		for _, want := range []string{"SAML SSO", "partial-results", "GitHub settings"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error %q missing %q", err.Error(), want)
			}
		}
		for _, leaked := range []string{"organizations=", "12345", "67890"} {
			if strings.Contains(err.Error(), leaked) {
				t.Errorf("error %q leaked %q", err.Error(), leaked)
			}
		}
	})

	t.Run("GraphQL 200 X-GitHub-SSO required fails and redacts authorization_request URL", func(t *testing.T) {
		ssoURL := "https://github.com/orgs/acme/sso?authorization_request=secret-req-abc"
		client, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/graphql" {
				w.Header().Set("X-GitHub-SSO", "required; url="+ssoURL)
			}
			io.WriteString(w, `{"data":{"organization":{"membersWithRole":{"edges":[{"role":"ADMIN","node":{"login":"alice","databaseId":1}}]}}}}`)
		})
		err := client.fetchMembers(context.Background(), "acme", &Live{Members: map[string]Member{}})
		var vis *VisibilityError
		if !errors.As(err, &vis) {
			t.Fatalf("got %T (%v), want *VisibilityError", err, err)
		}
		for _, want := range []string{"SAML SSO", "required", "GitHub settings"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error %q missing %q", err.Error(), want)
			}
		}
		for _, leaked := range []string{"url=", "https://", "authorization_request", "secret-req-abc"} {
			if strings.Contains(err.Error(), leaked) {
				t.Errorf("error %q leaked %q", err.Error(), leaked)
			}
		}
	})

	t.Run("REST 403 SAML SSO is not retried and redacts raw header and URL", func(t *testing.T) {
		calls := 0
		ssoURL := "https://github.com/orgs/acme/sso?authorization_request=secret-req-xyz"
		client, _ := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
			calls++
			w.Header().Set("X-GitHub-SSO", "required; url="+ssoURL)
			w.WriteHeader(http.StatusForbidden)
			io.WriteString(w, `{"message":"Resource protected by organization SAML enforcement. You must grant your OAuth token access to this organization."}`)
		})
		_, err := client.send(context.Background(), http.MethodGet, "/orgs/acme/invitations", nil, nil)
		var status *StatusError
		if !errors.As(err, &status) || calls != 1 {
			t.Fatalf("got %v after %d calls", err, calls)
		}
		if status.SSO != "required" {
			t.Fatalf("status.SSO = %q, want %q", status.SSO, "required")
		}
		if !strings.Contains(err.Error(), "GitHub settings") {
			t.Fatalf("error %q should point to GitHub settings", err.Error())
		}
		for _, leaked := range []string{"url=", "https://", "authorization_request", "secret-req-xyz"} {
			if strings.Contains(err.Error(), leaked) || strings.Contains(status.SSO, leaked) {
				t.Errorf("error/SSO leaked %q: err=%q sso=%q", leaked, err.Error(), status.SSO)
			}
		}
	})

	t.Run("GraphQL 403 SAML SSO redacts org IDs and URL", func(t *testing.T) {
		ssoHeader := "partial-results; organizations=55555; url=https://github.com/orgs/acme/sso?authorization_request=gql-secret"
		client, _ := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-GitHub-SSO", ssoHeader)
			w.WriteHeader(http.StatusForbidden)
			io.WriteString(w, `{"message":"Resource protected by organization SAML enforcement."}`)
		})
		_, err := query[struct{}](context.Background(), client, "query{}", nil)
		var status *StatusError
		if !errors.As(err, &status) {
			t.Fatalf("got %T (%v), want *StatusError", err, err)
		}
		if status.SSO != "partial-results" || !strings.Contains(err.Error(), "GitHub settings") {
			t.Fatalf("unexpected status=%+v err=%q", status, err.Error())
		}
		for _, leaked := range []string{"organizations=", "55555", "url=", "https://", "authorization_request", "gql-secret"} {
			if strings.Contains(err.Error(), leaked) || strings.Contains(status.SSO, leaked) {
				t.Errorf("error/SSO leaked %q: err=%q sso=%q", leaked, err.Error(), status.SSO)
			}
		}
	})

	t.Run("GraphQL error helper redacts X-GitHub-SSO header", func(t *testing.T) {
		headers := make(http.Header)
		headers.Set("X-GitHub-SSO", "required; organizations=99999; url=https://github.com/orgs/acme/sso?authorization_request=tok-999")
		gqlErr := graphqlError(headers, []gqlError{{Type: "FORBIDDEN", Message: "Resource protected by organization SAML enforcement."}})
		if gqlErr.SSO != "required" || !strings.Contains(gqlErr.Error(), "GitHub settings") {
			t.Fatalf("unexpected gqlErr=%+v err=%q", gqlErr, gqlErr.Error())
		}
		for _, leaked := range []string{"organizations=", "99999", "url=", "https://", "authorization_request", "tok-999"} {
			if strings.Contains(gqlErr.Error(), leaked) || strings.Contains(gqlErr.SSO, leaked) {
				t.Errorf("gqlErr leaked %q: err=%q sso=%q", leaked, gqlErr.Error(), gqlErr.SSO)
			}
		}
	})
}

func TestOrgRepoCountMismatchAndOrgType(t *testing.T) {
	for name, tc := range map[string]struct {
		orgBody  string
		reposGQL string
		want     string
	}{
		"missing private repos": {
			orgBody:  `{"type":"Organization","public_repos":2,"total_private_repos":3}`,
			reposGQL: `{"data":{"organization":{"repositories":{"nodes":[{"name":"pub1","collaborators":{"edges":[]}},{"name":"pub2","collaborators":{"edges":[]}}]}}}}`,
			want:     "at least 5 repositories (2 public, 3 private), but this token can only see 2",
		},
		"missing public repos when private omitted": {
			orgBody:  `{"type":"Organization","public_repos":3}`,
			reposGQL: `{"data":{"organization":{"repositories":{"nodes":[{"name":"pub1","collaborators":{"edges":[]}}]}}}}`,
			want:     "at least 3 public repositories, but this token can only see 1",
		},
		"owned_private_repos when public omitted": {
			orgBody:  `{"type":"Organization","owned_private_repos":2}`,
			reposGQL: `{"data":{"organization":{"repositories":{"nodes":[{"name":"priv1","collaborators":{"edges":[]}}]}}}}`,
			want:     "at least 2 private repositories, but this token can only see 1",
		},
		"user account instead of org": {
			orgBody:  `{"type":"User"}`,
			reposGQL: `{"data":{"organization":{"repositories":{"nodes":[]}}}}`,
			want:     "is a GitHub User, not an organisation",
		},
	} {
		t.Run(name, func(t *testing.T) {
			fake := defaultFakeOrg()
			fake.orgBody = tc.orgBody
			fake.reposGQL = tc.reposGQL
			client, _ := testClient(t, fake.handler(t))
			_, err := client.Fetch(context.Background(), "acme", false)
			var vis *VisibilityError
			if !errors.As(err, &vis) {
				t.Fatalf("got %T (%v), want *VisibilityError", err, err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %q, want substring %q", err.Error(), tc.want)
			}
		})
	}
}

func TestCrossDatasetVisibilityInconsistencies(t *testing.T) {
	for name, tc := range map[string]struct {
		includeRoles bool
		edit         func(*fakeOrgServer)
		want         string
	}{
		"team references invisible repository": {
			edit: func(f *fakeOrgServer) {
				f.teamsGQL = `{"data":{"organization":{"teams":{"nodes":[{"databaseId":10,"slug":"core","name":"Core","privacy":"VISIBLE","notificationSetting":"NOTIFICATIONS_ENABLED","members":{"edges":[]},"repositories":{"edges":[{"permission":"WRITE","node":{"name":"hidden-repo"}}]}}]}}}}`
			},
			want: "team core has access to repository hidden-repo",
		},
		"team references invisible parent team": {
			edit: func(f *fakeOrgServer) {
				f.teamsGQL = `{"data":{"organization":{"teams":{"nodes":[{"databaseId":10,"slug":"child","name":"Child","privacy":"VISIBLE","notificationSetting":"NOTIFICATIONS_ENABLED","parentTeam":{"slug":"secret-parent"},"members":{"edges":[]},"repositories":{"edges":[]}}]}}}}`
			},
			want: "team child references parent team secret-parent",
		},
		"team references invisible member": {
			edit: func(f *fakeOrgServer) {
				f.teamsGQL = `{"data":{"organization":{"teams":{"nodes":[{"databaseId":10,"slug":"core","name":"Core","privacy":"VISIBLE","notificationSetting":"NOTIFICATIONS_ENABLED","members":{"edges":[{"role":"MEMBER","node":{"login":"ghost","databaseId":99}}]},"repositories":{"edges":[]}}]}}}}`
			},
			want: "team core includes member ghost",
		},
		"org role references invisible team": {
			includeRoles: true,
			edit: func(f *fakeOrgServer) {
				f.orgHeaders.Set("X-OAuth-Scopes", "admin:org, repo")
				f.rolesBody = `{"roles":[{"id":7,"name":"security"}]}`
				f.roleTeams["/orgs/acme/organization-roles/7/teams"] = `[{"slug":"secret-team","assignment":"direct"}]`
			},
			want: "organisation role assignment references team secret-team",
		},
		"org role references invisible user": {
			includeRoles: true,
			edit: func(f *fakeOrgServer) {
				f.orgHeaders.Set("X-OAuth-Scopes", "admin:org, repo")
				f.rolesBody = `{"roles":[{"id":7,"name":"security"}]}`
				f.roleUsers["/orgs/acme/organization-roles/7/users"] = `[{"login":"hidden-user","assignment":"direct"}]`
			},
			want: "organisation role assignment references user hidden-user",
		},
	} {
		t.Run(name, func(t *testing.T) {
			fake := defaultFakeOrg()
			tc.edit(fake)
			client, _ := testClient(t, fake.handler(t))
			_, err := client.Fetch(context.Background(), "acme", tc.includeRoles)
			var vis *VisibilityError
			if !errors.As(err, &vis) {
				t.Fatalf("got %T (%v), want *VisibilityError", err, err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %q, want substring %q", err.Error(), tc.want)
			}
		})
	}
}

func TestGraphQLNullAndRedactedDataFails(t *testing.T) {
	for name, tc := range map[string]struct {
		run  func(*Client) error
		body string
		want string
	}{
		"members null organization": {
			run: func(c *Client) error {
				return c.fetchMembers(context.Background(), "acme", &Live{Members: map[string]Member{}})
			},
			body: `{"data":{"organization":null}}`,
			want: "null organization",
		},
		"members missing connection": {
			run: func(c *Client) error {
				return c.fetchMembers(context.Background(), "acme", &Live{Members: map[string]Member{}})
			},
			body: `{"data":{"organization":{}}}`,
			want: "missing or null membersWithRole",
		},
		"members explicit null connection": {
			run: func(c *Client) error {
				return c.fetchMembers(context.Background(), "acme", &Live{Members: map[string]Member{}})
			},
			body: `{"data":{"organization":{"membersWithRole":null}}}`,
			want: "missing or null membersWithRole",
		},
		"members missing edges": {
			run: func(c *Client) error {
				return c.fetchMembers(context.Background(), "acme", &Live{Members: map[string]Member{}})
			},
			body: `{"data":{"organization":{"membersWithRole":{}}}}`,
			want: "missing or null membersWithRole",
		},
		"members null edges": {
			run: func(c *Client) error {
				return c.fetchMembers(context.Background(), "acme", &Live{Members: map[string]Member{}})
			},
			body: `{"data":{"organization":{"membersWithRole":{"edges":null}}}}`,
			want: "missing or null membersWithRole",
		},
		"members null node": {
			run: func(c *Client) error {
				return c.fetchMembers(context.Background(), "acme", &Live{Members: map[string]Member{}})
			},
			body: `{"data":{"organization":{"membersWithRole":{"edges":[{"role":"ADMIN","node":null}]}}}}`,
			want: "null or redacted organisation member",
		},
		"members null role": {
			run: func(c *Client) error {
				return c.fetchMembers(context.Background(), "acme", &Live{Members: map[string]Member{}})
			},
			body: `{"data":{"organization":{"membersWithRole":{"edges":[{"role":null,"node":{"login":"alice","databaseId":1}}]}}}}`,
			want: "cannot read organisation member role for alice",
		},
		"members empty list": {
			run: func(c *Client) error {
				return c.fetchMembers(context.Background(), "acme", &Live{Members: map[string]Member{}})
			},
			body: `{"data":{"organization":{"membersWithRole":{"edges":[]}}}}`,
			want: "no visible members",
		},
		"members without admin": {
			run: func(c *Client) error {
				return c.fetchMembers(context.Background(), "acme", &Live{Members: map[string]Member{}})
			},
			body: `{"data":{"organization":{"membersWithRole":{"edges":[{"role":"MEMBER","node":{"login":"bob","databaseId":2}}]}}}}`,
			want: "no visible owners",
		},
		"members missing cursor": {
			run: func(c *Client) error {
				return c.fetchMembers(context.Background(), "acme", &Live{Members: map[string]Member{}})
			},
			body: `{"data":{"organization":{"membersWithRole":{"pageInfo":{"hasNextPage":true,"endCursor":""},"edges":[{"role":"ADMIN","node":{"login":"alice","databaseId":1}}]}}}}`,
			want: "another page without a cursor",
		},
		"teams missing connection": {
			run: func(c *Client) error {
				return c.fetchTeams(context.Background(), "acme", &Live{Teams: map[string]*Team{}})
			},
			body: `{"data":{"organization":{}}}`,
			want: "missing or null teams",
		},
		"teams explicit null": {
			run: func(c *Client) error {
				return c.fetchTeams(context.Background(), "acme", &Live{Teams: map[string]*Team{}})
			},
			body: `{"data":{"organization":{"teams":null}}}`,
			want: "missing or null teams",
		},
		"teams missing nodes": {
			run: func(c *Client) error {
				return c.fetchTeams(context.Background(), "acme", &Live{Teams: map[string]*Team{}})
			},
			body: `{"data":{"organization":{"teams":{}}}}`,
			want: "missing or null teams",
		},
		"teams null nodes": {
			run: func(c *Client) error {
				return c.fetchTeams(context.Background(), "acme", &Live{Teams: map[string]*Team{}})
			},
			body: `{"data":{"organization":{"teams":{"nodes":null}}}}`,
			want: "missing or null teams",
		},
		"teams null node": {
			run: func(c *Client) error {
				return c.fetchTeams(context.Background(), "acme", &Live{Teams: map[string]*Team{}})
			},
			body: `{"data":{"organization":{"teams":{"nodes":[null]}}}}`,
			want: "null or redacted team",
		},
		"team missing nested connections": {
			run: func(c *Client) error {
				return c.fetchTeams(context.Background(), "acme", &Live{Teams: map[string]*Team{}})
			},
			body: `{"data":{"organization":{"teams":{"nodes":[{"slug":"dev"}]}}}}`,
			want: "team dev: GraphQL returned missing or null members",
		},
		"team null members": {
			run: func(c *Client) error {
				return c.fetchTeams(context.Background(), "acme", &Live{Teams: map[string]*Team{}})
			},
			body: `{"data":{"organization":{"teams":{"nodes":[{"slug":"core","members":null,"repositories":{"edges":[]}}]}}}}`,
			want: "team core: GraphQL returned missing or null members",
		},
		"team missing members edges": {
			run: func(c *Client) error {
				return c.fetchTeams(context.Background(), "acme", &Live{Teams: map[string]*Team{}})
			},
			body: `{"data":{"organization":{"teams":{"nodes":[{"slug":"core","members":{},"repositories":{"edges":[]}}]}}}}`,
			want: "team core: GraphQL returned missing or null members",
		},
		"team null members edges": {
			run: func(c *Client) error {
				return c.fetchTeams(context.Background(), "acme", &Live{Teams: map[string]*Team{}})
			},
			body: `{"data":{"organization":{"teams":{"nodes":[{"slug":"core","members":{"edges":null},"repositories":{"edges":[]}}]}}}}`,
			want: "team core: GraphQL returned missing or null members",
		},
		"team missing repositories": {
			run: func(c *Client) error {
				return c.fetchTeams(context.Background(), "acme", &Live{Teams: map[string]*Team{}})
			},
			body: `{"data":{"organization":{"teams":{"nodes":[{"slug":"core","members":{"edges":[]}}]}}}}`,
			want: "team core: GraphQL returned missing or null repositories",
		},
		"team null repositories edges": {
			run: func(c *Client) error {
				return c.fetchTeams(context.Background(), "acme", &Live{Teams: map[string]*Team{}})
			},
			body: `{"data":{"organization":{"teams":{"nodes":[{"slug":"core","members":{"edges":[]},"repositories":{"edges":null}}]}}}}`,
			want: "team core: GraphQL returned missing or null repositories",
		},
		"team missing member role": {
			run: func(c *Client) error {
				return c.fetchTeams(context.Background(), "acme", &Live{Teams: map[string]*Team{}})
			},
			body: `{"data":{"organization":{"teams":{"nodes":[{"slug":"core","members":{"edges":[{"role":null,"node":{"login":"alice","databaseId":1}}]},"repositories":{"edges":[]}}]}}}}`,
			want: "cannot read team role for alice",
		},
		"team missing repo permission": {
			run: func(c *Client) error {
				return c.fetchTeams(context.Background(), "acme", &Live{Teams: map[string]*Team{}})
			},
			body: `{"data":{"organization":{"teams":{"nodes":[{"slug":"core","members":{"edges":[]},"repositories":{"edges":[{"permission":"","node":{"name":"app"}}]}}]}}}}`,
			want: "cannot read repository permission for app",
		},
		"repos missing connection": {
			run: func(c *Client) error {
				return c.fetchRepos(context.Background(), "acme", &Live{Repos: map[string]*Repo{}})
			},
			body: `{"data":{"organization":{}}}`,
			want: "missing or null repositories",
		},
		"repos explicit null": {
			run: func(c *Client) error {
				return c.fetchRepos(context.Background(), "acme", &Live{Repos: map[string]*Repo{}})
			},
			body: `{"data":{"organization":{"repositories":null}}}`,
			want: "missing or null repositories",
		},
		"repos missing nodes": {
			run: func(c *Client) error {
				return c.fetchRepos(context.Background(), "acme", &Live{Repos: map[string]*Repo{}})
			},
			body: `{"data":{"organization":{"repositories":{}}}}`,
			want: "missing or null repositories",
		},
		"repos null nodes": {
			run: func(c *Client) error {
				return c.fetchRepos(context.Background(), "acme", &Live{Repos: map[string]*Repo{}})
			},
			body: `{"data":{"organization":{"repositories":{"nodes":null}}}}`,
			want: "missing or null repositories",
		},
		"repos null node": {
			run: func(c *Client) error {
				return c.fetchRepos(context.Background(), "acme", &Live{Repos: map[string]*Repo{}})
			},
			body: `{"data":{"organization":{"repositories":{"nodes":[null]}}}}`,
			want: "null or redacted repository",
		},
		"repo missing collaborators": {
			run: func(c *Client) error {
				return c.fetchRepos(context.Background(), "acme", &Live{Repos: map[string]*Repo{}})
			},
			body: `{"data":{"organization":{"repositories":{"nodes":[{"name":"app"}]}}}}`,
			want: "repository app: the token cannot read collaborators",
		},
		"repo null collaborators": {
			run: func(c *Client) error {
				return c.fetchRepos(context.Background(), "acme", &Live{Repos: map[string]*Repo{}})
			},
			body: `{"data":{"organization":{"repositories":{"nodes":[{"name":"app","collaborators":null}]}}}}`,
			want: "repository app: the token cannot read collaborators",
		},
		"repo missing collaborators edges": {
			run: func(c *Client) error {
				return c.fetchRepos(context.Background(), "acme", &Live{Repos: map[string]*Repo{}})
			},
			body: `{"data":{"organization":{"repositories":{"nodes":[{"name":"app","collaborators":{}}]}}}}`,
			want: "repository app: the token cannot read collaborators",
		},
		"repo null collaborators edges": {
			run: func(c *Client) error {
				return c.fetchRepos(context.Background(), "acme", &Live{Repos: map[string]*Repo{}})
			},
			body: `{"data":{"organization":{"repositories":{"nodes":[{"name":"app","collaborators":{"edges":null}}]}}}}`,
			want: "repository app: the token cannot read collaborators",
		},
		"repo collaborators missing cursor": {
			run: func(c *Client) error {
				return c.fetchRepos(context.Background(), "acme", &Live{Repos: map[string]*Repo{}})
			},
			body: `{"data":{"organization":{"repositories":{"nodes":[{"name":"app","collaborators":{"pageInfo":{"hasNextPage":true},"edges":[]}}]}}}}`,
			want: "another page without a cursor",
		},
		"repo missing collaborator permission": {
			run: func(c *Client) error {
				return c.fetchRepos(context.Background(), "acme", &Live{Repos: map[string]*Repo{}})
			},
			body: `{"data":{"organization":{"repositories":{"nodes":[{"name":"app","collaborators":{"edges":[{"permission":"","node":{"login":"guest","databaseId":3}}]}}]}}}}`,
			want: "cannot read collaborator permission for guest",
		},
	} {
		t.Run(name, func(t *testing.T) {
			client, _ := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
				io.WriteString(w, tc.body)
			})
			err := tc.run(client)
			var vis *VisibilityError
			if !errors.As(err, &vis) {
				t.Fatalf("got %T (%v), want *VisibilityError", err, err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %q, want substring %q", err.Error(), tc.want)
			}
		})
	}
}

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
	t.Run("paginates only affected repos across pages", func(t *testing.T) {
		var paginated []string
		client, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
			var payload struct {
				Query     string
				Variables map[string]any
			}
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Fatalf("decode graphql: %v", err)
			}
			if strings.Contains(payload.Query, "repositories(first:100") {
				io.WriteString(w, `{"data":{"organization":{"repositories":{"pageInfo":{"hasNextPage":false,"endCursor":""},"nodes":[
					{"name":"small","collaborators":{"pageInfo":{"hasNextPage":false,"endCursor":""},"edges":[{"permission":"READ","permissionSources":[{"roleName":"read","source":{"__typename":"Repository"}}],"node":{"login":"ann","databaseId":1}}]}},
					{"name":"large","collaborators":{"pageInfo":{"hasNextPage":true,"endCursor":"c1"},"edges":[{"permission":"WRITE","permissionSources":[{"roleName":"write","source":{"__typename":"Repository"}}],"node":{"login":"bob","databaseId":2}}]}}
				]}}}}`)
				return
			}
			if !strings.Contains(payload.Query, "repository(name:$name)") {
				t.Fatalf("unexpected query: %s", payload.Query)
			}
			name, _ := payload.Variables["name"].(string)
			after, _ := payload.Variables["after"].(string)
			paginated = append(paginated, name+":"+after)
			switch after {
			case "c1":
				io.WriteString(w, `{"data":{"organization":{"repository":{"collaborators":{"pageInfo":{"hasNextPage":true,"endCursor":"c2"},"edges":[{"permission":"ADMIN","permissionSources":[{"roleName":"maintain","source":{"__typename":"Repository"}}],"node":{"login":"cara","databaseId":3}}]}}}}}`)
			case "c2":
				io.WriteString(w, `{"data":{"organization":{"repository":{"collaborators":{"pageInfo":{"hasNextPage":false,"endCursor":""},"edges":[{"permission":"ADMIN","permissionSources":[],"node":{"login":"dave","databaseId":4}}]}}}}}`)
			default:
				t.Fatalf("unexpected cursor %q", after)
			}
		})
		live := &Live{Repos: map[string]*Repo{}}
		if err := client.fetchRepos(context.Background(), "acme", live); err != nil {
			t.Fatalf("fetchRepos failed: %v", err)
		}
		if got := strings.Join(paginated, ","); got != "large:c1,large:c2" {
			t.Fatalf("paginated = %q, want large:c1,large:c2", got)
		}
		if got := live.Repos["small"].Direct["ann"]; got != (DirectAccess{Login: "ann", Permission: "pull"}) {
			t.Fatalf("small ann = %+v", got)
		}
		large := live.Repos["large"].Direct
		if len(large) != 3 ||
			large["bob"] != (DirectAccess{Login: "bob", Permission: "push"}) ||
			large["cara"] != (DirectAccess{Login: "cara", Permission: "maintain"}) ||
			large["dave"] != (DirectAccess{Login: "dave", Permission: "admin", Overall: true}) {
			t.Fatalf("large direct = %+v", large)
		}
	})

	t.Run("permissionSources denial on paginated page falls back and stays omitted", func(t *testing.T) {
		var pageQueries []string
		client, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
			var payload struct {
				Query     string
				Variables map[string]any
			}
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Fatalf("decode graphql: %v", err)
			}
			if strings.Contains(payload.Query, "repositories(first:100") {
				io.WriteString(w, `{"data":{"organization":{"repositories":{"pageInfo":{"hasNextPage":false,"endCursor":""},"nodes":[
					{"name":"large","collaborators":{"pageInfo":{"hasNextPage":true,"endCursor":"c1"},"edges":[{"permission":"WRITE","permissionSources":[{"roleName":"write","source":{"__typename":"Repository"}}],"node":{"login":"bob","databaseId":2}}]}}
				]}}}}`)
				return
			}
			after, _ := payload.Variables["after"].(string)
			hasSources := strings.Contains(payload.Query, "permissionSources")
			pageQueries = append(pageQueries, fmt.Sprintf("%s:%t", after, hasSources))
			if hasSources {
				io.WriteString(w, `{"errors":[{"type":"FORBIDDEN","path":["organization","repository","collaborators","edges",0,"permissionSources"],"message":"Resource not accessible by integration"}]}`)
				return
			}
			if after == "c1" {
				io.WriteString(w, `{"data":{"organization":{"repository":{"collaborators":{"pageInfo":{"hasNextPage":true,"endCursor":"c2"},"edges":[{"permission":"ADMIN","node":{"login":"cara","databaseId":3}}]}}}}}`)
				return
			}
			io.WriteString(w, `{"data":{"organization":{"repository":{"collaborators":{"pageInfo":{"hasNextPage":false,"endCursor":""},"edges":[{"permission":"READ","node":{"login":"dave","databaseId":4}}]}}}}}`)
		})
		live := &Live{Repos: map[string]*Repo{}}
		if err := client.fetchRepos(context.Background(), "acme", live); err != nil {
			t.Fatalf("fetchRepos failed: %v", err)
		}
		if got := strings.Join(pageQueries, ","); got != "c1:true,c1:false,c2:false" {
			t.Fatalf("pageQueries = %q, want c1:true,c1:false,c2:false", got)
		}
		large := live.Repos["large"].Direct
		if large["bob"] != (DirectAccess{Login: "bob", Permission: "push"}) ||
			large["cara"] != (DirectAccess{Login: "cara", Permission: "admin", Overall: true}) ||
			large["dave"] != (DirectAccess{Login: "dave", Permission: "pull", Overall: true}) {
			t.Fatalf("large direct = %+v", large)
		}
	})

	t.Run("paginated collaborator completeness and cursor guards", func(t *testing.T) {
		for name, tc := range map[string]struct {
			page2 string
			want  string
		}{
			"null repository": {
				page2: `{"data":{"organization":{"repository":null}}}`,
				want:  "missing or null collaborators while paginating",
			},
			"null collaborators": {
				page2: `{"data":{"organization":{"repository":{"collaborators":null}}}}`,
				want:  "missing or null collaborators while paginating",
			},
			"null edges": {
				page2: `{"data":{"organization":{"repository":{"collaborators":{"edges":null}}}}}`,
				want:  "missing or null collaborators while paginating",
			},
			"null collaborator node": {
				page2: `{"data":{"organization":{"repository":{"collaborators":{"pageInfo":{"hasNextPage":false},"edges":[{"permission":"READ","node":null}]}}}}}`,
				want:  "null or redacted collaborator entry",
			},
			"repeated cursor": {
				page2: `{"data":{"organization":{"repository":{"collaborators":{"pageInfo":{"hasNextPage":true,"endCursor":"c1"},"edges":[{"permission":"READ","node":{"login":"cara","databaseId":3}}]}}}}}`,
				want:  "repeated cursor",
			},
		} {
			t.Run(name, func(t *testing.T) {
				client, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
					body, _ := io.ReadAll(r.Body)
					if strings.Contains(string(body), "repositories(first:100") {
						io.WriteString(w, `{"data":{"organization":{"repositories":{"pageInfo":{"hasNextPage":false},"nodes":[{"name":"app","collaborators":{"pageInfo":{"hasNextPage":true,"endCursor":"c1"},"edges":[]}}]}}}}`)
						return
					}
					io.WriteString(w, tc.page2)
				})
				err := client.fetchRepos(context.Background(), "acme", &Live{Repos: map[string]*Repo{}})
				var vis *VisibilityError
				if !errors.As(err, &vis) || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("got %T (%v), want VisibilityError containing %q", err, err, tc.want)
				}
			})
		}
	})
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

func TestResolveRepoIncompleteVisibility(t *testing.T) {
	t.Run("repo exists in org but missing from live listing fails", func(t *testing.T) {
		client, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/repos/acme/hidden" {
				io.WriteString(w, `{"name":"hidden","owner":{"login":"acme"}}`)
				return
			}
			t.Fatalf("unexpected path %s", r.URL.Path)
		})
		live := &Live{
			Repos:           map[string]*Repo{"pub": {Name: "pub"}},
			RepoAliases:     map[string]string{},
			MissingUsers:    map[string]bool{},
			UserIDs:         map[string]int64{},
			RepoInvitations: map[string][]RepoInvitation{},
		}
		org := &config.Org{
			Name:  "acme",
			Repos: map[string]config.Repo{"hidden": {Name: "hidden"}},
		}
		err := client.Resolve(context.Background(), live, org, false)
		var vis *VisibilityError
		if !errors.As(err, &vis) || !strings.Contains(err.Error(), "repository hidden exists in acme") {
			t.Fatalf("got %T (%v), want VisibilityError for hidden repo", err, err)
		}
	})

	t.Run("renamed repo present in live listing succeeds", func(t *testing.T) {
		client, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/repos/acme/old-name" {
				io.WriteString(w, `{"name":"new-name","owner":{"login":"acme"}}`)
				return
			}
			t.Fatalf("unexpected path %s", r.URL.Path)
		})
		live := &Live{
			Repos:           map[string]*Repo{"new-name": {Name: "new-name"}},
			RepoAliases:     map[string]string{},
			MissingUsers:    map[string]bool{},
			UserIDs:         map[string]int64{},
			RepoInvitations: map[string][]RepoInvitation{},
		}
		org := &config.Org{
			Name:  "acme",
			Repos: map[string]config.Repo{"old-name": {Name: "old-name"}},
		}
		if err := client.Resolve(context.Background(), live, org, false); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got := live.RepoAliases["old-name"]; got != "new-name" {
			t.Fatalf("alias = %q, want new-name", got)
		}
	})

	t.Run("missing repo 404 is tolerated for planner", func(t *testing.T) {
		client, _ := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, `{"message":"Not Found"}`)
		})
		live := &Live{
			Repos:           map[string]*Repo{},
			RepoAliases:     map[string]string{},
			MissingUsers:    map[string]bool{},
			UserIDs:         map[string]int64{},
			RepoInvitations: map[string][]RepoInvitation{},
		}
		org := &config.Org{
			Name:  "acme",
			Repos: map[string]config.Repo{"gone": {Name: "gone"}},
		}
		if err := client.Resolve(context.Background(), live, org, false); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}

func TestActionableAuthAndPermissionErrors(t *testing.T) {
	for name, tc := range map[string]struct {
		method   string
		path     string
		status   int
		headers  map[string]string
		body     string
		wantHint []string
	}{
		"401 bad credentials": {
			method:   http.MethodGet,
			path:     "/orgs/acme",
			status:   http.StatusUnauthorized,
			body:     `{"message":"Bad credentials"}`,
			wantHint: []string{"authentication failed", "GITHUB_TOKEN"},
		},
		"403 IP allow list": {
			method:   http.MethodGet,
			path:     "/orgs/acme",
			status:   http.StatusForbidden,
			body:     `{"message":"This organization has an IP allow list enabled, and your IP address is not permitted to access this resource."}`,
			wantHint: []string{"IP allow list"},
		},
		"404 unknown org": {
			method:   http.MethodGet,
			path:     "/orgs/acme",
			status:   http.StatusNotFound,
			body:     `{"message":"Not Found"}`,
			wantHint: []string{"organisation name is correct"},
		},
		"403 org invitations": {
			method:   http.MethodGet,
			path:     "/orgs/acme/invitations?per_page=100",
			status:   http.StatusForbidden,
			body:     `{"message":"Resource not accessible by integration"}`,
			wantHint: []string{"read:org", "Organisation Members: Read"},
		},
		"403 org roles with scope mismatch": {
			method: http.MethodGet,
			path:   "/orgs/acme/organization-roles",
			status: http.StatusForbidden,
			headers: map[string]string{
				"X-OAuth-Scopes":          "read:org, repo",
				"X-Accepted-OAuth-Scopes": "admin:org",
			},
			body:     `{"message":"Must have admin rights to Organization."}`,
			wantHint: []string{"token scopes [read:org, repo] do not satisfy accepted scopes [admin:org]", "admin:org", "Custom organization roles: Read"},
		},
		"403 repo invitations": {
			method:   http.MethodGet,
			path:     "/repos/acme/app/invitations?per_page=100",
			status:   http.StatusForbidden,
			body:     `{"message":"Resource not accessible by personal access token"}`,
			wantHint: []string{"repo", "Repository Administration: Read"},
		},
		"403 write team repo grant": {
			method:   http.MethodPut,
			path:     "/orgs/acme/teams/core/repos/acme/app",
			status:   http.StatusForbidden,
			body:     `{"message":"Resource not accessible by integration"}`,
			wantHint: []string{"admin:org and repo", "Organisation Members: Read and write", "Repository Administration: Read and write"},
		},
		"403 write membership": {
			method:   http.MethodDelete,
			path:     "/orgs/acme/memberships/bob",
			status:   http.StatusForbidden,
			body:     `{"message":"Resource not accessible by integration"}`,
			wantHint: []string{"admin:org", "Organisation Members: Read and write"},
		},
		"403 write collaborator": {
			method:   http.MethodPut,
			path:     "/repos/acme/app/collaborators/bob",
			status:   http.StatusForbidden,
			body:     `{"message":"Must have admin rights to Repository."}`,
			wantHint: []string{"repo", "Repository Administration: Read and write"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			client, _ := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
				calls++
				for k, v := range tc.headers {
					w.Header().Set(k, v)
				}
				w.WriteHeader(tc.status)
				io.WriteString(w, tc.body)
			})
			_, err := client.send(context.Background(), tc.method, tc.path, nil, nil)
			var status *StatusError
			if !errors.As(err, &status) || calls != 1 {
				t.Fatalf("got %T (%v) after %d calls, want *StatusError after 1 call", err, err, calls)
			}
			for _, sub := range tc.wantHint {
				if !strings.Contains(err.Error(), sub) {
					t.Errorf("error %q missing %q", err.Error(), sub)
				}
			}
		})
	}
}

func TestActionableGraphQLErrors(t *testing.T) {
	for name, tc := range map[string]struct {
		headers  map[string]string
		body     string
		wantHint []string
	}{
		"insufficient scopes": {
			headers:  map[string]string{"X-OAuth-Scopes": "repo"},
			body:     `{"errors":[{"type":"INSUFFICIENT_SCOPES","message":"Your token has not been granted the required scopes to execute this query."}]}`,
			wantHint: []string{"token scopes [repo]", "read:org and repo"},
		},
		"forbidden collaborators": {
			body:     `{"errors":[{"type":"FORBIDDEN","path":["organization","repositories",0,"collaborators"],"message":"Resource not accessible by integration"}]}`,
			wantHint: []string{"Repository Administration: Read", "Metadata: Read"},
		},
		"forbidden members": {
			body:     `{"errors":[{"type":"FORBIDDEN","path":["organization","membersWithRole"],"message":"Resource not accessible by personal access token"}]}`,
			wantHint: []string{"Organisation Members: Read", "read:org"},
		},
		"org not found": {
			body:     `{"errors":[{"type":"NOT_FOUND","message":"Could not resolve to an Organization with the login of 'acme'."}]}`,
			wantHint: []string{"organisation exists"},
		},
		"SAML enforcement": {
			body:     `{"errors":[{"type":"FORBIDDEN","message":"Resource protected by organization SAML enforcement."}]}`,
			wantHint: []string{"SAML SSO"},
		},
		"IP allow list": {
			body:     `{"errors":[{"type":"FORBIDDEN","message":"This organization has an IP allow list enabled."}]}`,
			wantHint: []string{"IP allow list"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			client, _ := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
				for k, v := range tc.headers {
					w.Header().Set(k, v)
				}
				io.WriteString(w, tc.body)
			})
			_, err := query[struct{}](context.Background(), client, "query{}", nil)
			var gqlErr *GraphQLError
			if !errors.As(err, &gqlErr) {
				t.Fatalf("got %T (%v), want *GraphQLError", err, err)
			}
			for _, sub := range tc.wantHint {
				if !strings.Contains(err.Error(), sub) {
					t.Errorf("error %q missing %q", err.Error(), sub)
				}
			}
		})
	}
}
