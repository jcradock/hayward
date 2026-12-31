package main

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestReadmeDemo(t *testing.T) {
	sim := newSimGitHub(t, "acme")
	sim.addMember("alice", 101, true)
	sim.addMember("bob", 102, false)
	sim.addTeam("engineering", "Engineering", "", true, "")
	sim.setTeamMember("engineering", "alice", true)
	for _, repo := range []string{"api", "billing", "deploy"} {
		sim.addRepo(repo, false)
		sim.setTeamGrant("engineering", repo, "admin")
	}

	var output bytes.Buffer
	hayward := func(args ...string) {
		t.Helper()
		fmt.Println("\fhayward", strings.Join(args, " "))
		output.Reset()
		if err := run(t.Context(), args, &output); err != nil {
			t.Fatal(err)
		}
		fmt.Print(output.String())
	}
	hayward("import", "--org", "acme")
	data, err := os.ReadFile("hayward.yaml")
	if err != nil {
		t.Fatal(err)
	}
	const team = "  engineering:\n"
	const addition = "    members: [bob]\n"
	proposed := strings.Replace(string(data), team, team+addition, 1)
	if err := os.WriteFile("proposed.yaml", []byte(proposed), 0600); err != nil {
		t.Fatal(err)
	}
	fmt.Print("\fgrep -A1 '^  engineering:' proposed.yaml\n", team, addition)
	hayward("plan", "--config", "proposed.yaml")
	if !strings.Contains(output.String(), "bob: gains admin on 3 repositories (api, billing, deploy)") {
		t.Fatal("expected admin access on all three repositories")
	}
	fmt.Print("\f")
}
