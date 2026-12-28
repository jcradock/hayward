package main

import (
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
	sim.setTeamMember("engineering", "bob", false)
	sim.addRepo("api", false)
	sim.setTeamGrant("engineering", "api", "pull")

	hayward := func(args ...string) {
		t.Helper()
		fmt.Println("\fhayward", strings.Join(args, " "))
		if err := run(t.Context(), args, os.Stdout); err != nil {
			t.Fatal(err)
		}
	}
	hayward("import", "--org", "acme")
	fmt.Println("\ftail -n 4 hayward.yaml")
	data, err := os.ReadFile("hayward.yaml")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	fmt.Println(strings.Join(lines[len(lines)-4:], "\n"))
	const before, after = "engineering: read", "engineering: write"
	fmt.Printf("\fsed -i 's/%s/%s/' hayward.yaml\n", before, after)
	if err := os.WriteFile("hayward.yaml", []byte(strings.ReplaceAll(string(data), before, after)), 0600); err != nil {
		t.Fatal(err)
	}
	hayward("validate")
	hayward("plan")
	hayward("apply", "--verify")
	fmt.Print("\f")
	if sim.effectiveTeamRepo("engineering", "api") != "push" {
		t.Fatal("expected write access on api")
	}
}
