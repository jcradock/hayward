package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jcradock/hayward/internal/access"
)

func TestCLIBaseConfigIncludesSnapshotAndSemantics(t *testing.T) {
	sim := newSimGitHub(t, "acme")
	sim.oauthScopes = "admin:org, repo"
	sim.addMember("alice", 1, true)
	sim.addMember("bob", 2, false)
	sim.addMember("eve", 3, false)
	sim.addExternalUser("guest", 4)
	sim.addTeam("core", "Core", "", true, "notifications_enabled")
	sim.addTeam("ops", "Ops", "", true, "notifications_enabled")
	sim.addRepo("app", false)
	sim.setTeamGrant("core", "app", "push")
	sim.setTeamGrant("ops", "app", "pull")
	sim.repos["app"].invitations = []simRepoInvitation{{id: 50, login: "guest", permission: "pull"}}

	writeTree := func(dir, teamsYAML, repoYAML string) string {
		if err := os.MkdirAll(filepath.Join(dir, "repos"), 0700); err != nil {
			t.Fatal(err)
		}
		mainPath := filepath.Join(dir, "hayward.yaml")
		mainYAML := "version: 1\norganization: acme\ninclude:\n  - teams.yaml\n  - repos/*.yaml\nmembers:\n  alice: {role: admin}\n  bob: {}\n"
		if err := os.WriteFile(mainPath, []byte(mainYAML), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "teams.yaml"), []byte(teamsYAML), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "repos", "app.yaml"), []byte(repoYAML), 0600); err != nil {
			t.Fatal(err)
		}
		return mainPath
	}

	basePath := writeTree(
		"base",
		"teams:\n  core:\n    name: Core\n",
		"repositories:\n  app:\n    teams: {core: read}\n",
	)
	headPath := writeTree(
		"proposed",
		"teams:\n  core:\n    name: Core\n    members: [bob]\n  ops:\n    name: Ops\n",
		"repositories:\n  app:\n    teams: {core: admin, ops: read}\n",
	)

	plainJSON := runCLI(t, "plan", "--config", headPath, "--json")
	plainRep := decodeJSONCLIReport(t, plainJSON)
	plainReqs, _, _, _, _, _ := sim.snapshotLogs()

	sim.resetLog()
	compJSON := runCLI(t, "plan", "--config", headPath, "--base-config", basePath, "--json")
	compRep := decodeJSONCLIReport(t, compJSON)
	reqs, attempts, writes, _, _, _ := sim.snapshotLogs()
	if len(attempts) != 0 || len(writes) != 0 {
		t.Fatalf("plan --base-config attempted writes: attempts=%v writes=%v", attempts, writes)
	}
	if !slices.Equal(reqs, plainReqs) {
		t.Fatalf("expected single live snapshot fetch matching plain plan, got %v want %v", reqs, plainReqs)
	}

	if compRep.ReviewID != plainRep.ReviewID {
		t.Fatalf("review_id changed with --base-config: got %s want %s", compRep.ReviewID, plainRep.ReviewID)
	}
	if compRep.Summary != plainRep.Summary || len(compRep.Changes) != len(plainRep.Changes) {
		t.Fatalf("full plan summary differed: got %+v want %+v", compRep.Summary, plainRep.Summary)
	}
	if compRep.BaseComparison == nil {
		t.Fatal("expected base_comparison in JSON report")
	}
	bc := compRep.BaseComparison
	if bc.BaseConfig != basePath || bc.Summary.Introduced != 1 || bc.Summary.Changed != 1 || bc.Summary.Cancelled != 1 || bc.Summary.PreExisting != 1 {
		t.Fatalf("unexpected base_comparison summary: %+v", bc)
	}
	if bc.Introduced[0].Op != "set_team_member" || bc.Changed[0].Before.Permission != "pull" || bc.Changed[0].After.Permission != "admin" || bc.Cancelled[0].Op != "delete_team" || bc.PreExisting[0].Op != "remove_member" {
		t.Fatalf("unexpected base_comparison buckets: %+v", bc)
	}
	if bc.EffectiveAccess.Summary.Introduced != 1 || bc.EffectiveAccess.Summary.AdminExposures != 1 {
		t.Fatalf("unexpected effective access comparison: %+v", bc.EffectiveAccess.Summary)
	}

	textOut := runCLI(t, "plan", "--config", headPath, "--base-config", basePath, "--no-color")
	for _, want := range []string{
		"acme (comparing against " + basePath + ")",
		"PROPOSED CONFIG CHANGES (2:",
		"+ add bob to team core",
		"~ give team core admin on app (was push) [risky: grants repository admin]",
		"replaces base plan: give team core pull on app (was push)",
		"CANCELLED FROM BASE PLAN (1)",
		"~ delete team ops",
		"PRE-EXISTING DRIFT (1:",
		"- remove eve from the organisation [risky: removes organisation member]",
		"EFFECTIVE ACCESS (PROPOSED CONFIG)",
		"SUMMARY",
		"Dry run. Run hayward apply to make changes.",
	} {
		if !strings.Contains(textOut, want) {
			t.Errorf("text output missing %q:\n%s", want, textOut)
		}
	}

	strictJSON, err := runCLIErr(t, "plan", "--config", headPath, "--base-config", basePath, "--strict", "--json")
	if !strings.Contains(err.Error(), "GitHub does not match the configuration") {
		t.Fatalf("unexpected strict error: %v", err)
	}
	strictRep := decodeJSONCLIReport(t, strictJSON)
	if strictRep.OK || !strictRep.Strict || strictRep.BaseComparison == nil {
		t.Fatalf("strict report lost error or base_comparison: %+v", strictRep)
	}

	limitJSON, err := runCLIErr(t, "plan", "--config", headPath, "--base-config", basePath, "--max-changes", "2", "--json")
	if !strings.Contains(err.Error(), "--max-changes=2") {
		t.Fatalf("expected full-plan limit error, got %v", err)
	}
	limitRep := decodeJSONCLIReport(t, limitJSON)
	if limitRep.OK || !limitRep.Limits.Exceeded || limitRep.BaseComparison == nil {
		t.Fatalf("limit report lost exceeded or base_comparison: %+v", limitRep)
	}

	adminLimitJSON, err := runCLIErr(t, "plan", "--config", headPath, "--base-config", basePath, "--max-admin-exposures", "0", "--json")
	if !strings.Contains(err.Error(), "--max-admin-exposures=0") {
		t.Fatalf("expected admin limit error, got %v", err)
	}
	adminLimitRep := decodeJSONCLIReport(t, adminLimitJSON)
	if adminLimitRep.OK || !adminLimitRep.Limits.Exceeded || adminLimitRep.BaseComparison == nil {
		t.Fatalf("admin limit report unexpected: %+v", adminLimitRep)
	}

	baseWithMissing := filepath.Join("base-missing", "hayward.yaml")
	if err := os.MkdirAll("base-missing", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(baseWithMissing, []byte("version: 1\norganization: acme\nmembers:\n  alice: {role: admin}\n  bob: {}\n  ghost: {}\nrepositories:\n  app:\n    collaborators: {guest: read}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	isolatedJSON := runCLI(t, "plan", "--config", headPath, "--base-config", baseWithMissing, "--json")
	isolatedRep := decodeJSONCLIReport(t, isolatedJSON)
	if isolatedRep.ReviewID != plainRep.ReviewID || len(isolatedRep.Blocked) != 0 || len(isolatedRep.Changes) != len(plainRep.Changes) {
		t.Fatalf("base resolution leaked into head plan: got review=%s blocked=%v changes=%d, want review=%s changes=%d", isolatedRep.ReviewID, isolatedRep.Blocked, len(isolatedRep.Changes), plainRep.ReviewID, len(plainRep.Changes))
	}
	if len(isolatedRep.BaseComparison.Blocked.Resolved) != 2 {
		t.Fatalf("expected resolved blockers from missing user in base, got %+v", isolatedRep.BaseComparison.Blocked)
	}
}

func TestCLIBaseConfigValidationAndMismatchedOrg(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("GITHUB_TOKEN", "")
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	http.DefaultTransport = checkedTransport(t, func(r *http.Request) (*http.Response, error) {
		return nil, fmt.Errorf("unexpected network request %s %s", r.Method, r.URL)
	})

	if err := os.WriteFile("head.yaml", []byte("version: 1\norganization: acme\nteams: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("other.yaml", []byte("version: 1\norganization: beta\nteams: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"plan", "--config", "head.yaml", "--base-config", "other.yaml"}, `base config organisation "beta" does not match configuration organisation "acme"`},
		{[]string{"plan", "--config", "head.yaml", "--base-config", "other.yaml", "--json"}, `does not match configuration organisation`},
		{[]string{"plan", "--config", "head.yaml", "--base-config="}, "--base-config cannot be empty"},
		{[]string{"plan", "--config", "head.yaml", "--base-config", "missing.yaml"}, "base config:"},
		{[]string{"apply", "--config", "head.yaml", "--base-config", "other.yaml"}, "not defined: -base-config"},
		{[]string{"validate", "--config", "head.yaml", "--base-config", "other.yaml"}, "not defined: -base-config"},
	} {
		var out strings.Builder
		err := run(context.Background(), tc.args, &out)
		if err == nil || !strings.Contains(err.Error(), tc.want) || out.Len() != 0 {
			t.Fatalf("%v: err=%v want %q, out=%q", tc.args, err, tc.want, out.String())
		}
	}

	var help strings.Builder
	if err := run(context.Background(), []string{"plan", "--help"}, &help); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(help.String(), "-base-config") {
		t.Fatalf("plan --help missing -base-config:\n%s", help.String())
	}
}

func TestCLIBaseConfigRolesOnlyInBase(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("GITHUB_TOKEN", "fake-token")
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })

	if err := os.WriteFile("base.yaml", []byte("version: 1\norganization: acme\nteams:\n  core:\n    name: Core\n    org_roles: [security]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("head.yaml", []byte("version: 1\norganization: acme\nteams:\n  core:\n    name: Core\n"), 0600); err != nil {
		t.Fatal(err)
	}

	roleReads := 0
	http.DefaultTransport = checkedTransport(t, func(r *http.Request) (*http.Response, error) {
		body := "{}"
		switch r.Method + " " + r.URL.Path {
		case "GET /orgs/acme":
			body = `{"plan":{"name":"free"}}`
		case "GET /orgs/acme/invitations":
			body = "[]"
		case "GET /orgs/acme/organization-roles":
			roleReads++
			body = `{"roles":[{"id":7,"name":"security"}]}`
		case "GET /orgs/acme/organization-roles/7/teams", "GET /orgs/acme/organization-roles/7/users":
			body = "[]"
		case "POST /graphql":
			body = `{"data":{"organization":{
 "membersWithRole":{"edges":[{"role":"ADMIN","node":{"login":"alice","databaseId":1}}]},
 "teams":{"nodes":[{"databaseId":9,"slug":"core","name":"Core","privacy":"VISIBLE","notificationSetting":"NOTIFICATIONS_ENABLED","members":{"edges":[]},"repositories":{"edges":[]}}]},
 "repositories":{"nodes":[]}
 }}}`
		default:
			return nil, fmt.Errorf("unexpected request %s %s", r.Method, r.URL)
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})

	var out strings.Builder
	if err := run(context.Background(), []string{"plan", "--config", "head.yaml", "--base-config", "base.yaml", "--json"}, &out); err != nil {
		t.Fatalf("plan failed: %v", err)
	}
	if roleReads != 1 {
		t.Fatalf("expected 1 role read, got %d", roleReads)
	}
	rep := decodeJSONCLIReport(t, out.String())
	if !rep.OK || len(rep.Changes) != 0 || rep.BaseComparison == nil || len(rep.BaseComparison.Cancelled) != 1 || rep.BaseComparison.Cancelled[0].Op != access.AddTeamRole.String() {
		t.Fatalf("unexpected role comparison report: %+v", rep)
	}
}
