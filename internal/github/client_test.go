package github

import (
	"github.com/jcradock/hayward/internal/config"
	"strings"

	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type clock struct {
	time  time.Time
	slept []time.Duration
}

func testClient(t *testing.T, handler http.HandlerFunc) (*Client, *clock) {
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	fake := &clock{time: time.Unix(1_000_000, 0)}
	client := NewClient("token", 10*time.Minute, io.Discard)
	client.BaseURL = server.URL
	client.now = func() time.Time { return fake.time }
	client.sleep = func(_ context.Context, d time.Duration) error {
		fake.slept = append(fake.slept, d)
		fake.time = fake.time.Add(d)
		return nil
	}
	return client, fake
}

func TestRateLimitWaits(t *testing.T) {
	for name, test := range map[string]struct {
		path    string
		respond func(http.ResponseWriter)
		want    time.Duration
	}{
		"retry-after": {"/x", func(w http.ResponseWriter) {
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(403)
		}, 7 * time.Second},
		"primary reset": {"/x", func(w http.ResponseWriter) {
			w.Header().Set("X-RateLimit-Remaining", "0")
			w.Header().Set("X-RateLimit-Reset", "1000030")
			w.WriteHeader(429)
		}, 31 * time.Second},
		"secondary without headers": {"/x", func(w http.ResponseWriter) {
			w.WriteHeader(403)
			fmt.Fprint(w, `{"message":"You have exceeded a secondary rate limit"}`)
		}, time.Minute},
		"graphql with status 200": {"/graphql", func(w http.ResponseWriter) {
			w.Header().Set("X-RateLimit-Remaining", "0")
			w.Header().Set("X-RateLimit-Reset", "1000010")
			fmt.Fprint(w, `{"errors":[{"type":"RATE_LIMITED","message":"API rate limit exceeded"}]}`)
		}, 11 * time.Second},
		"server error": {"/graphql", func(w http.ResponseWriter) { w.WriteHeader(502) }, 2 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			client, fake := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
				if calls++; calls == 1 {
					test.respond(w)
					return
				}
				fmt.Fprint(w, `{}`)
			})
			method := "GET"
			if test.path == "/graphql" {
				method = "POST"
			}
			if _, err := client.send(context.Background(), method, test.path, nil, nil); err != nil {
				t.Fatal(err)
			}
			if calls != 2 || len(fake.slept) != 1 || fake.slept[0] != test.want {
				t.Errorf("calls = %d, slept = %v, want %v", calls, fake.slept, test.want)
			}
		})
	}
}

func TestPermissionErrorIsNotRetried(t *testing.T) {
	calls := 0
	client, _ := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.Header().Set("X-RateLimit-Remaining", "4000")
		w.WriteHeader(403)
		fmt.Fprint(w, `{"message":"Resource not accessible by integration"}`)
	})
	_, err := client.send(context.Background(), "GET", "/x", nil, nil)
	var status *StatusError
	if !errors.As(err, &status) || calls != 1 {
		t.Errorf("err = %v after %d calls", err, calls)
	}
}

func TestPostIsNotRepeatedAfterServerError(t *testing.T) {
	calls := 0
	client, _ := testClient(t, func(w http.ResponseWriter, _ *http.Request) { calls++; w.WriteHeader(502) })
	if _, err := client.send(context.Background(), "POST", "/orgs/acme/invitations", nil, nil); err == nil || calls != 1 {
		t.Errorf("err = %v after %d calls", err, calls)
	}
}

func TestWaitBeyondMaximumStops(t *testing.T) {
	client, fake := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "3000")
		w.WriteHeader(429)
	})
	_, err := client.send(context.Background(), "GET", "/x", nil, nil)
	var limit *RateLimitError
	if !errors.As(err, &limit) || len(fake.slept) != 0 {
		t.Errorf("err = %v, slept = %v", err, fake.slept)
	}
}

func TestWritesArePaced(t *testing.T) {
	client, fake := testClient(t, func(http.ResponseWriter, *http.Request) {})
	start := fake.time
	for range writesPerHour {
		if err := client.write(context.Background(), "PUT", "/x", nil); err != nil {
			t.Fatal(err)
		}
	}
	if got, want := fake.time.Sub(start), (writesPerHour-1)*writeInterval; got != want {
		t.Errorf("took %v, want %v", got, want)
	}
	var limit *RateLimitError
	if err := client.write(context.Background(), "PUT", "/x", nil); !errors.As(err, &limit) {
		t.Errorf("write over the hourly budget: %v", err)
	}
}

func TestPartialGraphQLResultFails(t *testing.T) {
	client, _ := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"data":{"organization":null},"errors":[{"message":"Resource limits exceeded"}]}`)
	})
	if err := client.fetchMembers(context.Background(), "acme", &Live{Members: map[string]Member{}}); err == nil {
		t.Error("partial result was accepted")
	}
}

func TestListFollowsPages(t *testing.T) {
	client, _ := testClient(t, nil)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("page") == "" {
			w.Header().Set("Link", fmt.Sprintf(`<http://%s/x?page=2>; rel="next"`, r.Host))
			fmt.Fprint(w, `[1]`)
			return
		}
		fmt.Fprint(w, `[2]`)
	}))
	defer server.Close()
	client.BaseURL = server.URL
	got, err := list[int](context.Background(), client, "/x")
	if err != nil || len(got) != 2 {
		t.Errorf("got %v, %v", got, err)
	}
}

func TestResolveChecksInvitations(t *testing.T) {
	for _, all := range []bool{false, true} {
		var paths []string
		client, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
			paths = append(paths, r.URL.Path)
			fmt.Fprint(w, `[{"id":1,"permissions":"write","invitee":{"login":"zed"}},{"id":2,"expired":true,"invitee":{"login":"old"}},{"id":3,"permissions":"read","invitee":null}]`)
		})
		live := &Live{
			Repos:           map[string]*Repo{"app": {Name: "app"}, "gone": {Name: "gone", Archived: true}},
			RepoInvitations: map[string][]RepoInvitation{},
		}
		if err := client.Resolve(context.Background(), live, &config.Org{Name: "acme"}, all); err != nil {
			t.Fatal(err)
		}
		got := strings.Join(paths, " ")
		if want := map[bool]string{true: "/repos/acme/app/invitations"}[all]; got != want {
			t.Errorf("all=%v requested %q, want %q", all, got, want)
		}
		if found := live.RepoInvitations["app"]; all && (len(found) != 2 || found[0].Permission != "push" || found[1].Login != "") {
			t.Errorf("invitations = %v", found)
		}
	}
}

func TestResolveExpiredCollaboratorSkipsUserLookup(t *testing.T) {
	exp, err := config.ParseDate("2027-03-01")
	if err != nil {
		t.Fatal(err)
	}
	org := &config.Org{
		Name:       "acme",
		Management: config.Management{Repositories: config.Partial},
		Repos: map[string]config.Repo{
			"app": {
				Name: "app",
				Collaborators: map[string]config.Collaborator{
					"gone": {Login: "gone", Permission: "push", Expires: exp},
				},
			},
		},
	}

	var paths []string
	client, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		switch r.URL.Path {
		case "/repos/acme/app/invitations":
			fmt.Fprint(w, `[{"id":7,"permissions":"write","invitee":{"login":"gone"}}]`)
		case "/users/gone":
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{}`)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	})

	live := &Live{
		Repos:           map[string]*Repo{"app": {Name: "app", Direct: map[string]DirectAccess{}}},
		MissingUsers:    map[string]bool{},
		UserIDs:         map[string]int64{},
		RepoInvitations: map[string][]RepoInvitation{},
	}
	if err := client.ResolveWithOptions(t.Context(), live, org, ResolveOptions{Now: time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(paths, " "); got != "/repos/acme/app/invitations" {
		t.Fatalf("expired collaborator paths = %q, want only invitations", got)
	}
	if live.MissingUsers["gone"] || len(live.RepoInvitations["app"]) != 1 {
		t.Fatalf("unexpected resolve result: missing=%v invs=%v", live.MissingUsers, live.RepoInvitations)
	}

	paths = nil
	liveBefore := &Live{
		Repos:           map[string]*Repo{"app": {Name: "app", Direct: map[string]DirectAccess{}}},
		MissingUsers:    map[string]bool{},
		UserIDs:         map[string]int64{},
		RepoInvitations: map[string][]RepoInvitation{},
	}
	if err := client.ResolveWithOptions(t.Context(), liveBefore, org, ResolveOptions{Now: time.Date(2027, 2, 28, 23, 59, 59, 0, time.UTC)}); err != nil {
		t.Fatal(err)
	}
	if !liveBefore.MissingUsers["gone"] || len(liveBefore.RepoInvitations["app"]) != 1 {
		t.Fatalf("active collaborator should resolve user and invitations: missing=%v invs=%v paths=%v", liveBefore.MissingUsers, liveBefore.RepoInvitations, paths)
	}
}

func TestDirectAccessWithoutSourcesIsOverall(t *testing.T) {
	client, _ := testClient(t, func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"data":{"organization":{"repositories":{"nodes":[{"name":"app","collaborators":{"edges":[
			{"permission":"ADMIN","permissionSources":[],"node":{"login":"ann"}},
			{"permission":"ADMIN","permissionSources":[{"roleName":"write","source":{"__typename":"Repository"}},{"roleName":"admin","source":{"__typename":"Team"}}],"node":{"login":"bob"}}
		]}}]}}}}`)
	})
	live := &Live{Repos: map[string]*Repo{}}
	if err := client.fetchRepos(context.Background(), "acme", live); err != nil {
		t.Fatal(err)
	}
	direct := live.Repos["app"].Direct
	if got, want := direct["ann"], (DirectAccess{Login: "ann", Permission: "admin", Overall: true}); got != want {
		t.Errorf("ann = %+v, want %+v", got, want)
	}
	if got, want := direct["bob"], (DirectAccess{Login: "bob", Permission: "push"}); got != want {
		t.Errorf("bob = %+v, want %+v", got, want)
	}

}

func TestPermissionSourceSelection(t *testing.T) {
	for _, tc := range []struct {
		scopes string
		retry  bool
		want   string
	}{
		{"read:org, repo", false, "-"}, {"repo, admin:org", false, "+"}, {"", false, "+"}, {"", true, "+-"},
	} {
		var queries strings.Builder
		client, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/orgs/acme":
				w.Header().Set("X-OAuth-Scopes", tc.scopes)
				io.WriteString(w, "{}")
			case "/graphql":
				body, _ := io.ReadAll(r.Body)
				if strings.Contains(string(body), "permissionSources") {
					queries.WriteString("+")
					if tc.retry {
						io.WriteString(w, `{"errors":[{"message":"permissionSources requires admin:org"}]}`)
						return
					}
				} else {
					queries.WriteString("-")
				}
				io.WriteString(w, `{"data":{"organization":{"repositories":{"nodes":[]}}}}`)
			default:
				t.Errorf("unexpected request %s", r.URL.Path)
			}
		})
		live := &Live{}
		if err := client.fetchSeats(t.Context(), "acme", live); err != nil {
			t.Fatal(err)
		}
		if err := client.fetchRepos(t.Context(), "acme", live); err != nil {
			t.Fatal(err)
		}
		if got := queries.String(); got != tc.want {
			t.Errorf("%+v: got %s", tc, got)
		}
	}
}

func TestSetMemberRoleParsesMembership(t *testing.T) {
	tests := []struct {
		name    string
		status  int
		body    string
		want    Membership
		wantErr bool
	}{
		{
			name:   "active admin response",
			status: http.StatusOK,
			body:   `{"state":"active","role":"admin","user":{"login":"ann","id":1}}`,
			want:   Membership{State: "active", Role: "admin", Login: "ann", UserID: 1},
		},
		{
			name:   "pending invitation response",
			status: http.StatusOK,
			body:   `{"state":"pending","role":"admin","user":{"login":"ann","id":1}}`,
			want:   Membership{State: "pending", Role: "admin", Login: "ann", UserID: 1},
		},
		{
			name:   "empty body returns zero membership",
			status: http.StatusOK,
			body:   "",
			want:   Membership{},
		},
		{
			name:   "missing user object leaves login and id empty",
			status: http.StatusOK,
			body:   `{"state":"active","role":"admin"}`,
			want:   Membership{State: "active", Role: "admin"},
		},
		{
			name:    "invalid json returns error",
			status:  http.StatusOK,
			body:    `not-json`,
			wantErr: true,
		},
		{
			name:    "http error status returns error",
			status:  http.StatusUnprocessableEntity,
			body:    `{"message":"2FA required"}`,
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			client, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPut || r.URL.Path != "/orgs/acme/memberships/ann" {
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
				}
				w.WriteHeader(tc.status)
				io.WriteString(w, tc.body)
			})
			got, err := client.SetMemberRole(context.Background(), "acme", "ann", "admin")
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr = %v", err, tc.wantErr)
			}
			if !tc.wantErr && got != tc.want {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestFetchDefaultRepoPermission(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want string
	}{
		{"none", `{"type":"Organization","default_repository_permission":"none","plan":{"name":"free"}}`, "none"},
		{"read", `{"type":"Organization","default_repository_permission":"read","plan":{"name":"free"}}`, "pull"},
		{"write", `{"type":"Organization","default_repository_permission":"write","plan":{"name":"free"}}`, "push"},
		{"admin", `{"type":"Organization","default_repository_permission":"admin","plan":{"name":"free"}}`, "admin"},
		{"missing", `{"type":"Organization","plan":{"name":"free"}}`, ""},
		{"null", `{"type":"Organization","default_repository_permission":null,"plan":{"name":"free"}}`, ""},
		{"unknown", `{"type":"Organization","default_repository_permission":"triage","plan":{"name":"free"}}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			client, _ := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				calls++
				if r.Method != http.MethodGet || r.URL.Path != "/orgs/acme" {
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
				}
				io.WriteString(w, tc.body)
			})
			live := &Live{}
			if err := client.fetchSeats(context.Background(), "acme", live); err != nil {
				t.Fatal(err)
			}
			if calls != 1 || live.DefaultRepoPermission != tc.want {
				t.Fatalf("calls=%d DefaultRepoPermission=%q, want 1 and %q", calls, live.DefaultRepoPermission, tc.want)
			}
		})
	}
}
