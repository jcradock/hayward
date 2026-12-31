package access

import (
	"fmt"
	"testing"

	"github.com/jcradock/hayward/internal/config"
	"github.com/jcradock/hayward/internal/github"
)

func largeOrgFixture(defaultRepoPerm string) (*config.Org, *github.Live) {
	live := &github.Live{
		DefaultRepoPermission: defaultRepoPerm,
		Members:               map[string]github.Member{},
		Teams:                 map[string]*github.Team{},
		Repos:                 map[string]*github.Repo{},
		RepoInvitations:       map[string][]github.RepoInvitation{"repo0": {}},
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
	return head, live
}

func benchmarkSingleTeamJoin(b *testing.B, defaultRepoPerm string) {
	head, live := largeOrgFixture(defaultRepoPerm)
	head.Teams["team0"] = config.Team{Name: "team0", Members: []string{"user0"}}

	b.ReportAllocs()
	for b.Loop() {
		plan := Build(head, live)
		if len(plan.Changes) != 1 || plan.EffectiveAccess.Summary.AdminExposures != 1 {
			b.Fatal("expected one team join granting admin on one repository")
		}
	}
}

func BenchmarkBuildSingleTeamJoin(b *testing.B) {
	benchmarkSingleTeamJoin(b, "")
}

func TestBuildSingleTeamJoinMemory(t *testing.T) {
	const maxBytes = 192 * 1024
	for _, tc := range []struct {
		name string
		perm string
	}{
		{"unknown base permission", ""},
		{"read base permission", "pull"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := testing.Benchmark(func(b *testing.B) {
				benchmarkSingleTeamJoin(b, tc.perm)
			})
			if result.N == 0 {
				t.Fatal("benchmark failed to produce a plan")
			}
			t.Log(result.MemString())
			if got := result.AllocedBytesPerOp(); got > maxBytes {
				t.Fatalf("planning one team join allocated %d bytes per plan, limit %d", got, maxBytes)
			}
		})
	}
}

func benchmarkAuditRepo(b *testing.B, defaultRepoPerm string, opts AuditRepoOptions) {
	head, live := largeOrgFixture(defaultRepoPerm)
	live.Repos["repo0"].Direct = map[string]github.DirectAccess{"guest": {Login: "guest", ID: 999, Permission: "pull"}}
	live.Teams["team0"].Members = map[string]github.TeamMember{"user0": {Login: "user0"}, "user2": {Login: "user2"}}

	b.ReportAllocs()
	for b.Loop() {
		rep, err := AuditRepoWithOptions(head, live, "repo0", opts)
		if err != nil || len(rep.Users) != 4 || len(rep.Teams) != 1 {
			b.Fatalf("unexpected repo audit: err=%v users=%d teams=%d", err, len(rep.Users), len(rep.Teams))
		}
	}
}

func BenchmarkAuditRepo(b *testing.B) {
	benchmarkAuditRepo(b, "pull", AuditRepoOptions{CompactBaseMembers: true})
}

func TestAuditRepoMemory(t *testing.T) {
	const maxBytes = 64 * 1024
	for _, tc := range []struct {
		name string
		perm string
		opts AuditRepoOptions
	}{
		{"unknown base permission", "", AuditRepoOptions{CompactBaseMembers: true}},
		{"read base permission compact", "pull", AuditRepoOptions{CompactBaseMembers: true}},
		{"read base permission expanded", "pull", AuditRepoOptions{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := testing.Benchmark(func(b *testing.B) {
				benchmarkAuditRepo(b, tc.perm, tc.opts)
			})
			if result.N == 0 {
				t.Fatal("benchmark failed to produce an audit report")
			}
			t.Log(result.MemString())
			if got := result.AllocedBytesPerOp(); got > maxBytes {
				t.Fatalf("auditing one repository allocated %d bytes per op, limit %d", got, maxBytes)
			}
		})
	}
}
