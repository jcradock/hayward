package config

import (
	"encoding/json"
	"os"
	"testing"
	"testing/fstest"
	"time"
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
  core: {id: 21, name: Core, parent: ops, maintainers: [alice]}
  ops: {name: Ops}
`})
	if err != nil {
		t.Fatal(err)
	}
	if o.Management != (Management{Authoritative, Authoritative, Authoritative}) || !o.Members["alice"].Admin || o.Members["alice"].ID != 12 || o.Teams["core"].Depth != 1 || o.Teams["core"].ID != 21 {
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
		"management: {members: partial}\nmembers: {alice: {role: admin}}",
		"management: {teams: partial}", "management: {repositories: partial}",
		"management: {repositories: partial}\nrepositories: {app: {collaborators: {Bob: read, bob: none}}}",
		"management: {repositories: unmanaged}\nrepositories: {app: {management: authoritative}}",
		"repositories: {app: {management: typo}}",
		"management: {teams: additive}", "management: {repositories: typo}", "teams: {a: {name: A, parent: b}, b: {name: B, parent: a}}",
		"management: {teams: partial}\nteams: {a: {name: A, parent: b, privacy: secret}}",
		"teams: {a: {name: A, parent: b}}", "teams: {a: {name: A, members: [bob], maintainers: [Bob]}}",
		"teams: {a: {id: -1, name: A}}", "teams: {a: {id: 5, name: A}, b: {id: 5, name: B}}",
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
	if _, err := load("include: [extra.yaml]\nteams: {a: {id: 7, name: A}}", map[string]string{"extra.yaml": "teams: {b: {id: 7, name: B}}"}); err == nil {
		t.Error("accepted duplicate team id across includes")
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

func TestTeamMemberManagement(t *testing.T) {
	o, err := load(`
management: {teams: partial}
teams:
  sso-eng: {name: SSO Eng, management: {members: unmanaged}, parent: external-parent, org_roles: [security]}
  merged-unmanaged: {<<: {management: {<<: [{members: unmanaged}, {members: null}]}}, name: Merged Unmanaged}
  overridden-unmanaged: {<<: {management: null}, name: Overridden Unmanaged, management: {<<: {members: null}, members: unmanaged}}
  core: {name: Core, management: {members: authoritative}, members: [alice]}
  empty-mgmt: {name: Empty Mgmt, management: {<<: {}}}
  ops: {name: Ops}
`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !o.ManagesRoles() {
		t.Fatal("expected org_roles on unmanaged-roster team to enable role management")
	}
	for _, slug := range []string{"sso-eng", "merged-unmanaged", "overridden-unmanaged"} {
		if got := o.TeamMemberManagement(o.Teams[slug]); got != Unmanaged {
			t.Fatalf("%s mode = %q, want unmanaged", slug, got)
		}
	}
	for _, slug := range []string{"core", "empty-mgmt", "ops"} {
		if got := o.TeamMemberManagement(o.Teams[slug]); got != Authoritative {
			t.Fatalf("%s mode = %q, want authoritative", slug, got)
		}
	}
	if o, err := load("management: {teams: unmanaged}\nteams: {sso-eng: {name: SSO Eng, management: {members: unmanaged}}}", nil); err != nil || len(o.Teams) != 0 {
		t.Fatalf("expected unmanaged teams with unmanaged members to succeed: %+v %v", o, err)
	}

	for _, body := range []string{
		`teams: {eng: {name: Eng, management: {members: ""}}}`,
		"teams: {eng: {name: Eng, management: {members: null}}}",
		"teams:\n  eng:\n    name: Eng\n    management:\n      members:\n",
		"teams: {eng: {name: Eng, management: {members: ~}}}",
		"teams: {eng: {name: Eng, management: null}}",
		"teams:\n  eng:\n    name: Eng\n    management:\n",
		"teams: {eng: {name: Eng, management: {<<: {members: null}}}}",
		`teams: {eng: {name: Eng, management: {<<: [{members: ""}, {members: unmanaged}]}}}`,
		"teams: {eng: {<<: {management: null}, name: Eng}}",
		"teams: {eng: {<<: {members: null}, name: Eng, management: {members: unmanaged}}}",
		"teams: {eng: {name: Eng, management: {members: unmanaged}, members: [alice]}}",
		"teams: {eng: {name: Eng, management: {members: unmanaged}, maintainers: [alice]}}",
		"teams: {eng: {name: Eng, management: {members: unmanaged}, members: []}}",
		"teams: {eng: {name: Eng, management: {members: unmanaged}, maintainers: []}}",
		"teams: {eng: {name: Eng, management: {members: unmanaged}, members: null}}",
		"teams:\n  eng:\n    name: Eng\n    management: {members: unmanaged}\n    maintainers:\n",
		"management: {teams: unmanaged}\nteams: {eng: {name: Eng, management: {members: unmanaged}, members: [alice]}}",
		"management: {teams: unmanaged}\nteams: {eng: {name: Eng, management: {members: authoritative}}}",
		"teams: {eng: {name: Eng, management: {members: partial}}}",
		"teams: {eng: {name: Eng, management: {members: typo}}}",
		"teams: {eng: {name: Eng, management: {unknown: unmanaged}}}",
	} {
		if _, err := load(body, nil); err == nil {
			t.Errorf("accepted %q", body)
		}
	}
}

func TestTemporaryCollaborators(t *testing.T) {
	o, err := load(`
repositories:
  app:
    collaborators:
      alice: read
      bob: {permission: write, expires: 2027-03-01}
      carol: {permission: admin, expires: "2028-02-29"}
      dave: {permission: triage, expires: 2020-01-01}
      eve: {<<: {permission: maintain}, expires: 0001-01-01}
      frank: none
  ignored:
    management: unmanaged
    collaborators:
      bob: {permission: write, expires: 2027-03-01}
`, nil)
	if err != nil {
		t.Fatal(err)
	}
	app := o.Repos["app"]
	if app.Collaborators["alice"].Permission != "pull" || app.Collaborators["alice"].Expires.IsSet() {
		t.Fatalf("unexpected scalar grant: %+v", app.Collaborators["alice"])
	}
	bob := app.Collaborators["bob"]
	if bob.Permission != "push" || !bob.Expires.IsSet() || bob.Expires.String() != "2027-03-01" {
		t.Fatalf("unexpected temporary grant: %+v", bob)
	}
	if bob.ExpiredAt(time.Date(2027, 2, 28, 23, 59, 59, 999999999, time.UTC)) {
		t.Fatal("grant expired before 00:00:00Z")
	}
	if !bob.ExpiredAt(time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatal("grant not expired at 00:00:00Z")
	}
	plusTwo := time.FixedZone("UTC+2", 2*3600)
	if bob.ExpiredAt(time.Date(2027, 3, 1, 1, 59, 59, 0, plusTwo)) {
		t.Fatal("grant expired before UTC midnight for positive offset")
	}
	if !bob.ExpiredAt(time.Date(2027, 3, 1, 2, 0, 0, 0, plusTwo)) {
		t.Fatal("grant not expired at UTC midnight for positive offset")
	}
	if app.Collaborators["carol"].Expires.String() != "2028-02-29" {
		t.Fatalf("leap day failed: %+v", app.Collaborators["carol"])
	}
	if !app.Collaborators["eve"].Expires.IsSet() || !app.Collaborators["eve"].ExpiredAt(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("0001-01-01 should remain set and expired: %+v", app.Collaborators["eve"])
	}
	if !app.RevokedCollaborators["frank"] {
		t.Fatalf("expected frank revocation: %+v", app.RevokedCollaborators)
	}
	if len(o.Repos["ignored"].Collaborators) != 0 {
		t.Fatalf("expected unmanaged repo collaborators to be cleared: %+v", o.Repos["ignored"])
	}

	for _, body := range []string{
		"repositories: {app: {collaborators: {bob: {}}}}",
		"repositories: {app: {collaborators: {bob: {permission: write}}}}",
		"repositories: {app: {collaborators: {bob: {expires: 2027-03-01}}}}",
		"repositories: {app: {collaborators: {bob: {permission: none, expires: 2027-03-01}}}}",
		"repositories: {app: {collaborators: {bob: {permission: push, expires: 2027-03-01}}}}",
		`repositories: {app: {collaborators: {bob: {permission: "", expires: 2027-03-01}}}}`,
		"repositories: {app: {collaborators: {bob: {permission: null, expires: 2027-03-01}}}}",
		"repositories: {app: {collaborators: {bob: {permission: write, expires: null}}}}",
		"repositories: {app: {collaborators: {bob: {permission: write, expires: ~}}}}",
		`repositories: {app: {collaborators: {bob: {permission: write, expires: ""}}}}`,
		"repositories: {app: {collaborators: {bob: {permission: write, expires: 2027-03-01, extra: true}}}}",
		"repositories: {app: {collaborators: {bob: {permission: write, expires: 2027-03-01T00:00:00Z}}}}",
		`repositories: {app: {collaborators: {bob: {permission: write, expires: "2027-03-01 00:00:00"}}}}`,
		`repositories: {app: {collaborators: {bob: {permission: write, expires: "2027-3-1"}}}}`,
		`repositories: {app: {collaborators: {bob: {permission: write, expires: " 2027-03-01"}}}}`,
		`repositories: {app: {collaborators: {bob: {permission: write, expires: "2027-03-01 "}}}}`,
		"repositories: {app: {collaborators: {bob: {permission: write, expires: 20270301}}}}",
		"repositories: {app: {collaborators: {bob: {permission: write, expires: true}}}}",
		"repositories: {app: {collaborators: {bob: {permission: write, expires: [2027-03-01]}}}}",
		"repositories: {app: {collaborators: {bob: {permission: write, expires: 2027-02-29}}}}",
		"repositories: {app: {collaborators: {bob: {permission: write, expires: 2100-02-29}}}}",
		"repositories: {app: {collaborators: {bob: {permission: write, expires: 2027-04-31}}}}",
		"repositories: {app: {collaborators: {bob: {permission: write, expires: 2027-13-01}}}}",
		"repositories: {app: {collaborators: {bob: {permission: write, expires: 2027-00-01}}}}",
		"repositories: {app: {collaborators: {bob: null}}}",
		"repositories:\n  app:\n    collaborators:\n      bob:\n",
		"repositories: {app: {collaborators: {bob: [write]}}}",
		"repositories: {app: {collaborators: {bob: {<<: {expires: null}, permission: write}}}}",
		"repositories: {app: {collaborators: {bob: {<<: {permission: write, expires: 2027-03-01}, expires: null}}}}",
		"repositories: {app: {collaborators: {bob: {<<: {unknown: 1}, permission: write, expires: 2027-03-01}}}}",
		"repositories: {app: {collaborators: {Bob: {permission: write, expires: 2027-03-01}, bob: read}}}",
		"repositories: {app: {collaborators: {Bob: {permission: write, expires: 2027-03-01}, bob: none}}}",
		"repositories: {app: {management: unmanaged, collaborators: {bob: {permission: write, expires: 2027-02-29}}}}",
		"teams: {core: {name: Core}}\nrepositories: {app: {teams: {core: {permission: write, expires: 2027-03-01}}}}",
		"defaults: {repositories: {teams: {core: {permission: write, expires: 2027-03-01}}}}",
	} {
		if _, err := load(body, nil); err == nil {
			t.Errorf("accepted %q", body)
		}
	}
}

func TestSchemaDefinesTemporaryCollaboratorGrants(t *testing.T) {
	data, err := os.ReadFile("../../hayward.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("invalid schema JSON: %v", err)
	}
	defs, ok := doc["$defs"].(map[string]any)
	if !ok {
		t.Fatal("missing $defs")
	}
	for _, key := range []string{"utc_date", "collaborator_grant", "collaborator_grants"} {
		if _, exists := defs[key]; !exists {
			t.Errorf("missing $defs.%s", key)
		}
	}
}
