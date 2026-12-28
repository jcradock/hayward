package access

import (
	"fmt"
	"testing"

	"github.com/jcradock/hayward/internal/config"
	"github.com/jcradock/hayward/internal/github"
)

func BenchmarkBuildSingleTeamJoin(b *testing.B) {
	live := &github.Live{
		Members: map[string]github.Member{},
		Teams:   map[string]*github.Team{},
		Repos:   map[string]*github.Repo{},
	}
	head := &config.Org{
		Name:       "acme",
		Management: config.Management{Members: config.Unmanaged, Teams: config.Authoritative, Repositories: config.Unmanaged},
		Teams:      map[string]config.Team{},
	}
	for i := range 200 {
		login := fmt.Sprintf("user%d", i)
		live.Members[login] = github.Member{Login: login, ID: int64(i + 1), Admin: i == 1}
	}
	for i := range 250 {
		name := fmt.Sprintf("repo%d", i)
		live.Repos[name] = &github.Repo{Name: name}
	}
	for i := range 50 {
		slug := fmt.Sprintf("team%d", i)
		live.Teams[slug] = &github.Team{
			Slug: slug, Name: slug, Closed: true, Notifications: "notifications_enabled",
			Repos: map[string]string{fmt.Sprintf("repo%d", i): "admin"},
		}
		head.Teams[slug] = config.Team{Name: slug}
	}
	head.Teams["team0"] = config.Team{Name: "team0", Members: []string{"user0"}}

	b.ReportAllocs()
	for b.Loop() {
		plan := Build(head, live)
		if len(plan.Changes) != 1 || plan.EffectiveAccess.Summary.AdminExposures != 1 {
			b.Fatal("expected one team join granting admin on one repository")
		}
	}
}

func TestBuildSingleTeamJoinMemory(t *testing.T) {
	const maxBytes = 192 * 1024
	result := testing.Benchmark(BenchmarkBuildSingleTeamJoin)
	if result.N == 0 {
		t.Fatal("BenchmarkBuildSingleTeamJoin failed to produce a plan")
	}
	t.Log(result.MemString())
	if got := result.AllocedBytesPerOp(); got > maxBytes {
		t.Fatalf("planning one team join allocated %d bytes per plan, limit %d", got, maxBytes)
	}
}
