package main

import (
	"context"
	"fmt"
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

	writeFile := func(path, content string) {
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeTree := func(dir, teamsYAML, repoYAML string) string {
		mainPath := filepath.Join(dir, "hayward.yaml")
		writeFile(mainPath, "version: 1\norganization: acme\ninclude:\n  - teams.yaml\n  - repos/*.yaml\nmembers:\n  alice: {role: admin}\n  bob: {}\n")
		writeFile(filepath.Join(dir, "teams.yaml"), teamsYAML)
		writeFile(filepath.Join(dir, "repos", "app.yaml"), repoYAML)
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

	plainRep := decodeJSONCLIReport(t, runCLI(t, "plan", "--config", headPath, "--json"))
	plainReqs, _, _, _, _, _ := sim.snapshotLogs()

	sim.resetLog()
	compRep := decodeJSONCLIReport(t, runCLI(t, "plan", "--config", headPath, "--base-config", basePath, "--json"))
	reqs, attempts, writes, _, _, _ := sim.snapshotLogs()
	if len(attempts) != 0 || len(writes) != 0 {
		t.Fatalf("plan --base-config attempted writes: attempts=%v writes=%v", attempts, writes)
	}
	if !slices.Equal(reqs, plainReqs) {
		t.Fatalf("expected single live snapshot fetch matching plain plan, got %v want %v", reqs, plainReqs)
	}
	if compRep.ReviewID != plainRep.ReviewID || compRep.Summary != plainRep.Summary || len(compRep.Changes) != len(plainRep.Changes) {
		t.Fatalf("full plan differed with --base-config: got %+v want %+v", compRep, plainRep)
	}
	bc := compRep.BaseComparison
	if bc == nil || bc.BaseConfig != basePath || bc.Summary.Introduced != 1 || bc.Summary.Changed != 1 || bc.Summary.Cancelled != 1 || bc.Summary.PreExisting != 1 {
		t.Fatalf("unexpected base_comparison: %+v", bc)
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

	for _, tc := range []struct {
		extraArg   []string
		wantErr    string
		wantStrict bool
		wantLimit  bool
	}{
		{[]string{"--strict"}, "GitHub does not match the configuration", true, false},
		{[]string{"--max-changes", "2"}, "--max-changes=2", false, true},
		{[]string{"--max-admin-exposures", "0"}, "--max-admin-exposures=0", false, true},
	} {
		args := append([]string{"plan", "--config", headPath, "--base-config", basePath, "--json"}, tc.extraArg...)
		raw, err := runCLIErr(t, args...)
		if !strings.Contains(err.Error(), tc.wantErr) {
			t.Fatalf("%v: err=%v want %q", tc.extraArg, err, tc.wantErr)
		}
		rep := decodeJSONCLIReport(t, raw)
		if rep.OK || rep.Strict != tc.wantStrict || rep.Limits.Exceeded != tc.wantLimit || rep.BaseComparison == nil {
			t.Fatalf("%v: unexpected JSON report %+v", tc.extraArg, rep)
		}
	}

	baseWithMissing := filepath.Join("base-missing", "hayward.yaml")
	writeFile(baseWithMissing, "version: 1\norganization: acme\nmembers:\n  alice: {role: admin}\n  bob: {}\n  ghost: {}\nrepositories:\n  app:\n    collaborators: {guest: read}\n")
	isolatedRep := decodeJSONCLIReport(t, runCLI(t, "plan", "--config", headPath, "--base-config", baseWithMissing, "--json"))
	if isolatedRep.ReviewID != plainRep.ReviewID || len(isolatedRep.Blocked) != 0 || len(isolatedRep.Changes) != len(plainRep.Changes) {
		t.Fatalf("base resolution leaked into head plan: got review=%s blocked=%v changes=%d", isolatedRep.ReviewID, isolatedRep.Blocked, len(isolatedRep.Changes))
	}
	if len(isolatedRep.BaseComparison.Blocked.Resolved) != 2 {
		t.Fatalf("expected 2 resolved blockers from missing user in base, got %+v", isolatedRep.BaseComparison.Blocked)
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

	for name, org := range map[string]string{"head.yaml": "acme", "other.yaml": "beta"} {
		if err := os.WriteFile(name, []byte("version: 1\norganization: "+org+"\nteams: {}\n"), 0600); err != nil {
			t.Fatal(err)
		}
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
	sim := newSimGitHub(t, "acme")
	sim.addMember("alice", 1, true)
	sim.addTeam("core", "Core", "", true, "notifications_enabled")
	sim.failOnce(func(method, path string, _ []byte) bool {
		return method == http.MethodGet && path == "/orgs/acme/organization-roles"
	}, http.StatusOK, nil, `{"roles":[{"id":7,"name":"security"}]}`)
	sim.failOnce(func(method, path string, _ []byte) bool {
		return method == http.MethodGet && path == "/orgs/acme/organization-roles/7/teams"
	}, http.StatusOK, nil, `[]`)
	sim.failOnce(func(method, path string, _ []byte) bool {
		return method == http.MethodGet && path == "/orgs/acme/organization-roles/7/users"
	}, http.StatusOK, nil, `[]`)

	if err := os.WriteFile("base.yaml", []byte("version: 1\norganization: acme\nteams:\n  core:\n    name: Core\n    org_roles: [security]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("head.yaml", []byte("version: 1\norganization: acme\nteams:\n  core:\n    name: Core\n"), 0600); err != nil {
		t.Fatal(err)
	}

	rep := decodeJSONCLIReport(t, runCLI(t, "plan", "--config", "head.yaml", "--base-config", "base.yaml", "--json"))
	if !rep.OK || len(rep.Changes) != 0 || rep.BaseComparison == nil || len(rep.BaseComparison.Cancelled) != 1 || rep.BaseComparison.Cancelled[0].Op != access.AddTeamRole.String() {
		t.Fatalf("unexpected role comparison report: %+v", rep)
	}
}
