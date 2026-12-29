package main

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers"
	"github.com/getkin/kin-openapi/routers/gorillamux"
	"github.com/jcradock/hayward/internal/github"
)

var restRouter routers.Router

func TestMain(m *testing.M) {
	loader := openapi3.NewLoader()
	doc, err := loader.LoadFromFile("testdata/github/requests.json")
	if err != nil {
		panic(err)
	}
	if err := doc.Validate(loader.Context); err != nil {
		panic(err)
	}
	restRouter, err = gorillamux.NewRouter(doc)
	if err != nil {
		panic(err)
	}
	m.Run()
}

func validateREST(r *http.Request) error {
	route, params, err := restRouter.FindRoute(r)
	if err != nil {
		return err
	}
	if got, want := r.Header.Get("X-GitHub-Api-Version"), route.Spec.Info.Version; got != want {
		return fmt.Errorf("GitHub API version %q, contract version %q", got, want)
	}
	return openapi3filter.ValidateRequest(r.Context(), &openapi3filter.RequestValidationInput{
		Request: r, PathParams: params, Route: route,
		Options: &openapi3filter.Options{SkipSettingDefaults: true, RejectWhenRequestBodyNotSpecified: true},
	})
}

func checkedTransport(t *testing.T, next fakeTransport) fakeTransport {
	return func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/graphql" {
			if err := validateREST(r); err != nil {
				t.Errorf("GitHub REST contract: %s %s: %v", r.Method, r.URL, err)
				return &http.Response{StatusCode: http.StatusUnprocessableEntity, Header: make(http.Header), Body: http.NoBody}, nil
			}
		}
		return next(r)
	}
}

func TestRESTContract(t *testing.T) {
	for _, tc := range []struct {
		name, method, path, body string
		valid                    bool
	}{
		{"create root", "POST", "/orgs/acme/teams", `{"name":"Core"}`, true},
		{"null on create", "POST", "/orgs/acme/teams", `{"name":"Core","parent_team_id":null}`, false},
		{"detach", "PATCH", "/orgs/acme/teams/core", `{"parent_team_id":null}`, true},
		{"missing name", "POST", "/orgs/acme/teams", `{}`, false},
		{"invalid role", "PUT", "/orgs/acme/teams/core/memberships/ann", `{"role":"admin"}`, false},
		{"wrong method", "PUT", "/orgs/acme/teams", `{"name":"Core"}`, false},
		{"unknown endpoint", "GET", "/orgs/acme/typo", "", false},
		{"bad role ID", "GET", "/orgs/acme/organization-roles/bad/teams", "", false},
		{"bad page size", "GET", "/orgs/acme/invitations?per_page=abc", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, "https://api.github.com"+tc.path, strings.NewReader(tc.body))
			req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
			req.Header.Set("Content-Type", "application/json")
			if err := validateREST(req); (err == nil) != tc.valid {
				t.Fatalf("want valid=%v, got %v", tc.valid, err)
			}
		})
	}
}

func TestRESTContractAdditionalOperations(t *testing.T) {
	sim := newSimGitHub(t, "acme")
	sim.addMember("alice", 1, true)
	http.DefaultTransport = checkedTransport(t, func(r *http.Request) (*http.Response, error) {
		var body string
		switch r.URL.Path {
		case "/orgs/acme/organization-roles":
			body = `{"roles":[{"id":42,"name":"reader"}]}`
		case "/orgs/acme/organization-roles/42/teams", "/orgs/acme/organization-roles/42/users":
			body = "[]"
		default:
			if r.Method == http.MethodGet || r.URL.Path == "/graphql" {
				return sim.roundTrip(r)
			}
			body = "{}"
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	client := func() *github.Client { return github.NewClient(sim.token, 0, io.Discard) }
	ctx := t.Context()
	_, fetchErr := client().Fetch(ctx, "acme", true)
	_, memberErr := client().SetMemberRole(ctx, "acme", "bob", "member")
	for _, err := range []error{
		fetchErr, memberErr,
		client().RemoveMember(ctx, "acme", "bob"),
		client().AddTeamRole(ctx, "acme", "core", 42),
		client().RemoveTeamRole(ctx, "acme", "core", 42),
		client().AddUserRole(ctx, "acme", "bob", 42),
		client().RemoveUserRole(ctx, "acme", "bob", 42),
		client().CancelRepoInvitation(ctx, "acme", "widgets", 1),
		client().DeleteTeam(ctx, "acme", "core"),
	} {
		if err != nil {
			t.Error(err)
		}
	}
}
