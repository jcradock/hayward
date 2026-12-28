package config

import (
	"testing"
	"testing/fstest"
)

func load(content string, extras map[string]string) (*Org, error) {
	files := fstest.MapFS{"hayward.yaml": {Data: []byte("version: 1\norganization: acme\n" + content)}}
	for name, body := range extras {
		files[name] = &fstest.MapFile{Data: []byte(body)}
	}
	return Load(files, "hayward.yaml")
}

func TestIncludes(t *testing.T) {
	o, err := load(`
include: [parts/*.yaml]
members:
  alice: {role: admin, id: 12}
management:
  members: authoritative
repositories:
  outside: {}
`, map[string]string{"parts/a.yaml": `
defaults:
  repositories:
    teams: {core: write, ops: maintain}
repositories:
  app: {}
  lib:
    teams: {core: admin, ops: none}
    collaborators: {Guest: read}
`, "parts/b.yaml": `
teams:
  core: {name: Core, parent: ops, maintainers: [alice]}
  ops: {name: Ops}
`})
	if err != nil {
		t.Fatal(err)
	}
	if o.Management != (Management{Authoritative, Authoritative, Authoritative}) || !o.Members["alice"].Admin || o.Members["alice"].ID != 12 || o.Teams["core"].Depth != 1 {
		t.Fatalf("%+v", o)
	}
	lib := o.Repos["lib"]
	if len(o.Repos["outside"].Teams) != 0 || o.Repos["app"].Teams["core"] != "push" || lib.Teams["core"] != "admin" || len(lib.Teams) != 1 || lib.Collaborators["guest"].Permission != "pull" {
		t.Fatalf("%+v", o.Repos)
	}
}

func TestModes(t *testing.T) {
	o, err := load("management: {teams: unmanaged}\nteams: {core: {name: Core}}\nrepositories: {app: {teams: {core: read}}}", nil)
	if err != nil || o.Management != (Management{Unmanaged, Unmanaged, Authoritative}) || len(o.Teams) != 0 {
		t.Fatalf("%+v %v", o, err)
	}
	o, err = load(`
management: {teams: partial, repositories: partial}
teams: {core: {name: Core}}
defaults:
  repositories:
    teams: {ops: read}
repositories:
  strict:
    management: authoritative
    teams: {core: write, ops: none}
  frozen:
    management: unmanaged
    teams: {external: write}
    collaborators: {guest: read}
`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if o.RepoManagement(o.Repos["strict"]) != Authoritative || o.Repos["strict"].Teams["core"] != "push" || len(o.Repos["strict"].RevokedTeams) != 0 ||
		o.RepoManagement(o.Repos["frozen"]) != Unmanaged || len(o.Repos["frozen"].Teams) != 0 || len(o.Repos["frozen"].Collaborators) != 0 {
		t.Fatalf("%+v", o.Repos)
	}
	o, err = load(`
teams: {core: {name: Core}}
defaults:
  repositories:
    teams: {core: read}
repositories:
  gradual:
    management: partial
    teams: {core: none}
    collaborators: {guest: none}
  frozen:
    management: unmanaged
    teams: {external: read}
`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if o.Management.Repositories != Authoritative || o.RepoManagement(o.Repos["gradual"]) != Partial ||
		!o.Repos["gradual"].RevokedTeams["core"] || !o.Repos["gradual"].RevokedCollaborators["guest"] ||
		o.RepoManagement(o.Repos["frozen"]) != Unmanaged {
		t.Fatalf("%+v", o)
	}
	o, err = load("management: {repositories: unmanaged}\nrepositories: {app: {management: unmanaged, teams: {core: read}}}", nil)
	if err != nil || o.Management.Repositories != Unmanaged || len(o.Repos) != 0 {
		t.Fatalf("%+v %v", o, err)
	}
}

func TestRejects(t *testing.T) {
	for _, body := range []string{
		"include: [missing/*.yaml]", "include: [../test.yaml]", "include: [hayward.yaml]",
		"members: {bob: {}, BOB: {}}", "members: {bob: {role: owner}}",
		"management: {teams: authoritative}", "management: {members: authoritative}\nmembers: {bob: {}}",
		"management: {members: partial}\nmembers: {alice: {role: admin}}",
		"management: {teams: partial}", "management: {repositories: partial}",
		"management: {repositories: partial}\nrepositories: {app: {collaborators: {Bob: read, bob: none}}}",
		"management: {repositories: unmanaged}\nrepositories: {app: {management: authoritative}}",
		"management: {repositories: unmanaged}\nrepositories: {app: {management: partial}}",
		"repositories: {app: {management: typo}}",
		"repositories: {app: {management: partial, teams: {Core: read}}}",
		"repositories: {app: {management: unmanaged, teams: {core: push}}}",
		"repositories: {app: {management: unmanaged, collaborators: {Bob: read, bob: none}}}",
		"management: {teams: additive}", "management: {repositories: typo}", "teams: {a: {name: A, parent: b}, b: {name: B, parent: a}}",
		"teams: {a: {name: A, parent: b}}", "teams: {a: {name: A, members: [bob], maintainers: [Bob]}}",
		"repositories: {app: {teams: {ops: push}}}", "repositories: {app: {colaborators: {}}}",
		"repositories: {app: {archived: true}}", "unknown: true", "---\nfoo: bar",
	} {
		if _, err := load(body, nil); err == nil {
			t.Errorf("accepted %q", body)
		}
	}
	if _, err := load("include: [extra.yaml]\nrepositories: {App: {}}", map[string]string{"extra.yaml": "repositories: {app: {}}"}); err == nil {
		t.Error("accepted duplicate repository")
	}
	if _, err := load("include: [extra.yaml]\nmanagement: {repositories: unmanaged}", map[string]string{"extra.yaml": "repositories: {app: {management: authoritative}}"}); err == nil {
		t.Error("accepted authoritative override under global unmanaged repositories")
	}
}

func TestExplicitRoleOptIn(t *testing.T) {
	for body, want := range map[string]bool{
		"members: {alice: {role: admin}}":                 false,
		"members: {alice: {role: admin, org_roles: []}}":  true,
		"teams: {core: {name: Core, org_role: security}}": true,
		"teams: {core: {name: Core, org_roles: []}}":      true,
	} {
		o, err := load(body, nil)
		if err != nil || o.ManagesRoles() != want {
			t.Errorf("%s: %+v %v", body, o, err)
		}
	}
}
