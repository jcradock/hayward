package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"
)

// Exercise the actual CLI with an isolated transport. Report unexpected calls
// even if a future client swallows the error or retries with less access.
func TestLeastPrivilegeCLI(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("GITHUB_TOKEN", "fake-token")
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	var mode string
	var drift bool
	var paginated bool
	http.DefaultTransport = checkedTransport(t, func(r *http.Request) (*http.Response, error) {
		deny := func(reason string) (*http.Response, error) {
			t.Errorf("%s permission regression: %s (%s %s). Keep default reads within read:org + repo and gate writes behind hayward apply.", mode, reason, r.Method, r.URL.Path)
			return &http.Response{StatusCode: 403, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("{}"))}, nil
		}
		if mode == "validate" {
			return deny("offline validation contacted GitHub")
		}
		if r.URL.Scheme != "https" || r.URL.Host != "api.github.com" {
			return deny("unexpected destination")
		}
		var body string
		switch r.Method + " " + r.URL.Path {
		case "GET /orgs/acme":
			body = `{"plan":{"name":"free"}}`
		case "GET /orgs/acme/invitations", "GET /repos/acme/app/invitations":
			body = "[]"
		case "POST /graphql":
			var payload struct{ Query string }
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				return deny("invalid GraphQL payload")
			}
			if err := checkReadQuery(payload.Query); err != nil {
				return deny(err.Error())
			}
			if strings.Contains(payload.Query, "repository(name:$name)") {
				paginated = true
				body = `{"data":{"organization":{"repository":{"collaborators":{"pageInfo":{"hasNextPage":false,"endCursor":""},"edges":[]}}}}}`
			} else {
				members := `{"role":"ADMIN","node":{"login":"alice","databaseId":1}}`
				if drift {
					members += `,{"role":"MEMBER","node":{"login":"unexpected","databaseId":2}}`
				}
				repoCollab := `"edges":[]`
				if mode == "preview with drift" {
					repoCollab = `"pageInfo":{"hasNextPage":true,"endCursor":"c1"},"edges":[]`
				}
				body = fmt.Sprintf(`{"data":{"organization":{
 "membersWithRole":{"edges":[%s]},
 "teams":{"nodes":[]},
 "repositories":{"nodes":[{"name":"app","collaborators":{%s}}]}
 }}}`, members, repoCollab)
			}
		default:
			return deny("unreviewed endpoint or write")
		}
		headers := make(http.Header)
		headers.Set("X-OAuth-Scopes", "read:org, repo")
		return &http.Response{StatusCode: 200, Header: headers, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	mode = "import"
	var importOut strings.Builder
	if err := run(t.Context(), []string{"import", "--org", "acme"}, &importOut); err != nil {
		t.Fatal(err)
	}
	export, err := os.ReadFile("hayward.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(export), "alice:") || !strings.Contains(string(export), "app:") {
		t.Fatalf("incomplete import: %s", string(export))
	}
	mode = "validate"
	if err := run(t.Context(), []string{"validate"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	mode = "strict preview"
	if err := run(t.Context(), []string{"plan", "--strict", "--check-invitations"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	mode = "preview with drift"
	drift = true
	var preview strings.Builder
	if err := run(t.Context(), []string{"plan"}, &preview); err != nil || !strings.Contains(preview.String(), "remove unexpected") || !paginated {
		t.Fatalf("expected a proposed removal and paginated repo read, got err=%v paginated=%v out=%s", err, paginated, preview.String())
	}
	mode = "audit"
	var audit strings.Builder
	if err := run(t.Context(), []string{"audit", "--user", "alice", "--no-color"}, &audit); err != nil || !strings.Contains(audit.String(), "acme: audit alice") {
		t.Fatalf("expected read-only audit output, got %v, %s", err, audit.String())
	}
}

// This is a review list for Hayward's fixed GraphQL queries, not a general
// GraphQL parser. New identifiers require checking the scopes they need.
func checkReadQuery(query string) error {
	const reviewed = `query org String after organization login membersWithRole first
 pageInfo hasNextPage endCursor edges role node databaseId teams nodes slug name
 description privacy notificationSetting parentTeam members membership IMMEDIATE
 repositories repository permission isArchived collaborators affiliation DIRECT`
	names := regexp.MustCompile(`[_A-Za-z][_0-9A-Za-z]*`).FindAllString(query, -1)
	if len(names) == 0 || names[0] != "query" {
		return fmt.Errorf("expected a GraphQL query")
	}
	allowed := strings.Fields(reviewed)
	for _, name := range names {
		if !slices.Contains(allowed, name) {
			return fmt.Errorf("unreviewed GraphQL identifier %q", name)
		}
	}
	return nil
}

func TestLeastPrivilegeWorkflows(t *testing.T) {
	// Only the dependency updater needs PR writes; the release workflow
	// separates release uploads from provenance attestations.
	paths, err := filepath.Glob(filepath.Join("..", "..", ".github", "workflows", "*"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("cannot find workflows: %v", err)
	}
	for _, path := range paths {
		if !strings.HasSuffix(path, ".yml") && !strings.HasSuffix(path, ".yaml") {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var workflow struct {
			Permissions map[string]string
			Jobs        map[string]struct{ Permissions map[string]string }
		}
		if err := yaml.Unmarshal(data, &workflow); err != nil {
			t.Errorf("%s: use explicit permission maps: %v", path, err)
			continue
		}
		if workflow.Permissions == nil || len(workflow.Permissions) != 0 {
			t.Errorf("%s: set workflow permissions to {} and grant only what each job needs", path)
		}
		for job, spec := range workflow.Jobs {
			for scope, level := range spec.Permissions {
				if level == "none" || scope == "contents" && level == "read" {
					continue
				}
				if filepath.Base(path) == "update-go-version.yml" && (job == "update" || job == "tools") && (scope == "contents" || scope == "pull-requests") && level == "write" {
					continue
				}
				if filepath.Base(path) == "release.yml" && job == "release" && scope == "contents" && level == "write" {
					continue
				}
				if filepath.Base(path) == "release.yml" && job == "attest" && (scope == "id-token" || scope == "attestations") && level == "write" {
					continue
				}
				t.Errorf("%s job %s: unexpected token permission %s: %s. Review why this job needs additional access.", path, job, scope, level)
			}
		}
	}
}

func TestLeastPrivilegeReleaseWorkflow(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var workflow struct {
		On map[string]struct {
			Branches       []string `yaml:"branches"`
			BranchesIgnore []string `yaml:"branches-ignore"`
			Tags           []string `yaml:"tags"`
			TagsIgnore     []string `yaml:"tags-ignore"`
		} `yaml:"on"`
		Jobs map[string]struct {
			If          string            `yaml:"if"`
			Permissions map[string]string `yaml:"permissions"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(data, &workflow); err != nil {
		t.Fatalf("parse release workflow: %v", err)
	}
	for event := range workflow.On {
		if event != "push" && event != "workflow_dispatch" {
			t.Errorf("release.yml trigger %q is not allowed; restrict release automation to version tag pushes and read-only workflow_dispatch", event)
		}
	}
	push, ok := workflow.On["push"]
	if !ok {
		t.Fatal("release.yml must trigger on version tag pushes")
	}
	if len(push.Branches) > 0 || len(push.BranchesIgnore) > 0 || len(push.TagsIgnore) > 0 {
		t.Errorf("release.yml push trigger must only filter version tags")
	}
	if len(push.Tags) == 0 {
		t.Errorf("release.yml push trigger must restrict tags to version tags")
	}
	for _, pattern := range push.Tags {
		if !strings.HasPrefix(pattern, "v") {
			t.Errorf("release.yml tag pattern %q must start with 'v'", pattern)
		}
	}
	requiredGuards := []string{
		"github.event_name == 'push'",
		"startsWith(github.ref, 'refs/tags/v')",
		"github.event.created == true",
		"github.event.deleted == false",
	}
	if _, ok := workflow.Jobs["release"]; !ok {
		t.Fatal("release.yml must define a release job")
	}
	if _, ok := workflow.Jobs["snapshot"]; !ok {
		t.Fatal("release.yml must define a read-only snapshot job")
	}
	for job, spec := range workflow.Jobs {
		hasWrite := false
		for _, level := range spec.Permissions {
			if level == "write" {
				hasWrite = true
				break
			}
		}
		if hasWrite {
			if strings.Contains(spec.If, "workflow_dispatch") {
				t.Errorf("release.yml job %s has write permissions and must not run on workflow_dispatch", job)
			}
			if job == "release" && strings.Contains(spec.If, "||") {
				t.Errorf("release.yml release job condition must not contain '||' bypasses (got %q)", spec.If)
			}
			for _, guard := range requiredGuards {
				if !strings.Contains(spec.If, guard) {
					t.Errorf("release.yml privileged job %s must gate on %q (got %q)", job, guard, spec.If)
				}
			}
			continue
		}
		if job == "snapshot" && strings.TrimSpace(spec.If) != "github.event_name == 'workflow_dispatch'" {
			t.Errorf("release.yml snapshot job must run only on workflow_dispatch (got %q)", spec.If)
		}
	}
}

func TestLeastPrivilegeAction(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "action.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var action struct {
		Inputs map[string]struct{ Default string }
	}
	if err := yaml.Unmarshal(data, &action); err != nil {
		t.Fatal(err)
	}
	if action.Inputs["apply"].Default != "false" {
		t.Error("action.yml must default to a preview. Set inputs.apply.default to 'false'.")
	}
	if action.Inputs["verify"].Default != "true" {
		t.Error("action.yml must default verify to 'true' for applies.")
	}
}
