package config

import (
	"encoding/json"
	"os"
	"slices"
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
}

func TestRejects(t *testing.T) {
	for _, body := range []string{
		"include: [missing/*.yaml]", "include: [../test.yaml]", "include: [hayward.yaml]",
		"members: {bob: {}, BOB: {}}", "members: {bob: {role: owner}}",
		"management: {teams: authoritative}", "management: {members: authoritative}\nmembers: {bob: {}}",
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

func TestPartialModesAndNone(t *testing.T) {
	o, err := load(`
management:
  teams: partial
  repositories: partial
include: [parts/a.yaml]
teams:
  core: {name: Core}
repositories:
  outside:
    teams: {external: read}
    collaborators: {guest: read, old-guest: none}
`, map[string]string{
		"parts/a.yaml": `
defaults:
  repositories:
    teams: {core: read, legacy: none}
repositories:
  app:
    teams: {core: none}
  lib:
    teams: {legacy: write}
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if o.Management != (Management{Unmanaged, Partial, Partial}) {
		t.Fatalf("management = %+v", o.Management)
	}
	outside := o.Repos["outside"]
	if outside.Teams["external"] != "pull" || len(outside.RevokedTeams) != 0 ||
		outside.Collaborators["guest"] != (Collaborator{"guest", "pull"}) || outside.RevokedCollaborators["old-guest"] != "old-guest" {
		t.Fatalf("outside = %+v", outside)
	}
	if len(o.Repos["app"].Teams) != 0 || !o.Repos["app"].RevokedTeams["core"] || !o.Repos["app"].RevokedTeams["legacy"] {
		t.Fatalf("app = %+v", o.Repos["app"])
	}
	if o.Repos["lib"].Teams["core"] != "pull" || o.Repos["lib"].Teams["legacy"] != "push" || len(o.Repos["lib"].RevokedTeams) != 0 {
		t.Fatalf("lib = %+v", o.Repos["lib"])
	}

	if o2, err := load("management: {teams: partial}\nteams: {}\nrepositories: {app: {teams: {external: read}}}", nil); err != nil || o2.Management != (Management{Unmanaged, Partial, Authoritative}) {
		t.Fatalf("partial teams + authoritative repos: %+v %v", o2, err)
	}
	if auth, err := load("teams: {core: {name: Core}}\nrepositories: {app: {teams: {core: write, other: none}, collaborators: {bob: none}}}", nil); err != nil || len(auth.Repos["app"].Teams) != 1 || len(auth.Repos["app"].Collaborators) != 0 {
		t.Fatalf("authoritative none: %+v %v", auth, err)
	}

	for _, body := range []string{
		"management: {members: partial}\nmembers: {alice: {role: admin}}",
		"management: {members: partial}",
		"management: {teams: partial}",
		"management: {repositories: partial}",
		"management: {teams: authoritative, repositories: partial}\nteams: {core: {name: Core}}\nrepositories: {app: {teams: {external: read}}}",
		"management: {members: authoritative, teams: partial}\nmembers: {alice: {role: admin}}\nteams: {core: {name: Core, members: [bob]}}",
		"repositories: {app: {teams: {'bad slug': none}}}",
		"repositories: {app: {collaborators: {Bob: read, bob: none}}}",
		"repositories: {app: {collaborators: {Bob: none, bob: none}}}",
	} {
		if _, err := load(body, nil); err == nil {
			t.Errorf("accepted invalid config %q", body)
		}
	}

	raw, err := os.ReadFile("../../hayward.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var schema struct {
		Properties struct {
			Management struct {
				Properties map[string]struct {
					Ref string `json:"$ref"`
				} `json:"properties"`
			} `json:"management"`
		} `json:"properties"`
		Defs struct {
			Mode struct {
				Enum []string `json:"enum"`
			} `json:"mode"`
			ScopedMode struct {
				Enum []string `json:"enum"`
			} `json:"scoped_mode"`
			Grants struct {
				AdditionalProperties struct {
					AnyOf []map[string]string `json:"anyOf"`
				} `json:"additionalProperties"`
			} `json:"grants"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	if schema.Properties.Management.Properties["members"].Ref != "#/$defs/mode" ||
		schema.Properties.Management.Properties["teams"].Ref != "#/$defs/scoped_mode" ||
		schema.Properties.Management.Properties["repositories"].Ref != "#/$defs/scoped_mode" ||
		slices.Contains(schema.Defs.Mode.Enum, "partial") ||
		!slices.Contains(schema.Defs.ScopedMode.Enum, "partial") ||
		!slices.ContainsFunc(schema.Defs.Grants.AdditionalProperties.AnyOf, func(m map[string]string) bool { return m["const"] == "none" }) {
		t.Fatalf("unexpected schema definitions: %+v", schema)
	}
}
