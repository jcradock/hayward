package github

import (
	"context"
	"encoding/json"
	"errors"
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
