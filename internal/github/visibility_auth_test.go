package github

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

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
