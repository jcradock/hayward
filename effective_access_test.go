package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/jcradock/hayward/internal/access"
)

func decodeJSONCLIReport(t *testing.T, raw string) access.JSONReport {
	t.Helper()
	var rep access.JSONReport
	if err := json.Unmarshal([]byte(raw), &rep); err != nil {
		t.Fatalf("invalid JSON output: %v\n%s", err, raw)
	}
	return rep
}

func TestCLIEffectiveAccessTeamsOnlyAdminExposure(t *testing.T) {
	runScenario := func(t *testing.T, repoCount int) (string, string, access.JSONReport, access.JSONReport, []string) {
		t.Helper()
		sim := newSimGitHub(t, "acme")
		sim.addMember("alice", 1, true)
		sim.addMember("lee", 2, false)
		sim.addTeam("ops", "Ops", "", true, "notifications_enabled")
		for i := 1; i <= repoCount; i++ {
			name := fmt.Sprintf("repo-%02d", i)
			sim.addRepo(name, false)
			sim.setTeamGrant("ops", name, "admin")
		}

		cfg := "version: 1\norganization: acme\nteams:\n  ops:\n    name: Ops\n    members: [lee]\n"
		if err := os.WriteFile("hayward.yaml", []byte(cfg), 0600); err != nil {
			t.Fatal(err)
		}

		compactText := runCLI(t, "--no-color")
		fullText := runCLI(t, "--no-color", "--all")
		previewJSON := runCLI(t, "--json")
		preview := decodeJSONCLIReport(t, previewJSON)

		if _, writes, _, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
			t.Fatalf("preview made writes: %v", writes)
		}

		sim.resetLog()
		applyJSON := runCLI(t, "--json", "--apply")
		applied := decodeJSONCLIReport(t, applyJSON)
		_, _, appliedWrites, roleReads, _, _ := sim.snapshotLogs()
		if roleReads != 0 {
			t.Fatalf("unexpected org role reads: %d", roleReads)
		}
		return compactText, fullText, preview, applied, appliedWrites
	}

	_, _, preview0, _, _ := runScenario(t, 0)
	compact12, full12, preview12, applied12, writes12 := runScenario(t, 12)

	if preview0.EffectiveAccess.Summary.Total != 0 || preview0.EffectiveAccess.Summary.AdminExposures != 0 {
		t.Fatalf("0-repo preview expected no effective access impact: %+v", preview0.EffectiveAccess.Summary)
	}

	s := preview12.EffectiveAccess.Summary
	if s.People != 1 || s.Repositories != 12 || s.Total != 12 || s.Gains != 12 ||
		s.AdminExposures != 12 || s.KnownAdminPaths != 12 || s.DefiniteAdminEscalations != 0 {
		t.Fatalf("unexpected 12-repo preview effective_access summary: %+v", s)
	}
	if preview12.Summary.TotalChanges != 1 || preview12.Summary.Additions != 1 || preview12.Summary.Risky != 0 {
		t.Fatalf("existing change summary semantics changed: %+v", preview12.Summary)
	}
	if len(preview12.EffectiveAccess.Changes) != 12 {
		t.Fatalf("expected 12 JSON effective_access entries, got %d", len(preview12.EffectiveAccess.Changes))
	}
	if !applied12.OK || applied12.Apply == nil || applied12.Apply.Applied != 1 {
		t.Fatalf("unexpected apply report: %+v", applied12)
	}
	if applied12.EffectiveAccess.Summary != preview12.EffectiveAccess.Summary || len(applied12.EffectiveAccess.Changes) != 12 {
		t.Fatalf("apply JSON effective_access mismatch: got %+v, want %+v", applied12.EffectiveAccess.Summary, preview12.EffectiveAccess.Summary)
	}
	if len(writes12) != 1 {
		t.Fatalf("expected exactly 1 write, got %v", writes12)
	}

	for _, want := range []string{
		"EFFECTIVE ACCESS (1 person, 12 repositories; 12 known admin paths)",
		"lee: gains admin on 12 repositories (repo-01, repo-02, repo-03, +9 more) via team:ops [known admin path]",
		"Run with --all to list all affected people and repositories.",
		"Effective access: 1 person, 12 repositories (12 known admin paths)",
		"Review the 12 known admin paths in EFFECTIVE ACCESS before applying.",
	} {
		if !strings.Contains(compact12, want) {
			t.Errorf("compact CLI output missing %q:\n%s", want, compact12)
		}
	}
	for i := 1; i <= 12; i++ {
		if !strings.Contains(full12, fmt.Sprintf("repo-%02d", i)) {
			t.Errorf("--all CLI output missing repo-%02d:\n%s", i, full12)
		}
	}
}

func TestCLIEffectiveAccessNestedTeamsConversionAndEscalation(t *testing.T) {
	sim := newSimGitHub(t, "acme")
	sim.oauthScopes = "admin:org, repo"
	sim.addMember("alice", 1, true)
	sim.addMember("lee", 2, false)
	sim.addMember("sam", 3, false)
	sim.addExternalUser("guest", 4)

	sim.addTeam("eng-a", "Eng A", "", true, "notifications_enabled")
	sim.addTeam("eng-b", "Eng B", "", true, "notifications_enabled")
	sim.addTeam("child", "Child", "eng-a", true, "notifications_enabled")
	sim.addTeam("ops", "Ops", "", true, "notifications_enabled")

	sim.setTeamMember("child", "sam", false)
	sim.setTeamMember("ops", "lee", false)

	sim.addRepo("app", false)
	sim.addRepo("infra", false)
	sim.addRepo("other", false)
	sim.addRepo("shared", false)

	sim.setTeamGrant("eng-a", "app", "push")
	sim.setTeamGrant("eng-a", "shared", "maintain")
	sim.setTeamGrant("eng-b", "infra", "admin")
	sim.setTeamGrant("eng-b", "shared", "maintain")
	sim.setTeamGrant("ops", "app", "push")
	sim.setTeamGrant("ops", "other", "admin")
	sim.setCollaborator("app", "guest", "pull")

	cfg := `version: 1
organization: acme
members:
  alice: {role: admin, id: 1}
  sam: {id: 3}
teams:
  eng-a: {name: Eng A}
  eng-b: {name: Eng B}
  child:
    name: Child
    parent: eng-b
    members: [sam]
  ops:
    name: Ops
repositories:
  app:
    teams:
      eng-a: write
      ops: write
    collaborators:
      guest: admin
      lee: read
  infra:
    teams:
      eng-b: admin
  shared:
    teams:
      eng-a: maintain
      eng-b: maintain
`
	if err := os.WriteFile("hayward.yaml", []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}

	previewOut := runCLI(t, "--no-color", "--all")
	previewJSON := runCLI(t, "--json")
	rep := decodeJSONCLIReport(t, previewJSON)

	if rep.EffectiveAccess.Summary.DefiniteAdminEscalations != 1 || rep.EffectiveAccess.Summary.KnownAdminPaths != 1 {
		t.Fatalf("unexpected admin escalation counts: %+v\nchanges=%+v", rep.EffectiveAccess.Summary, rep.EffectiveAccess.Changes)
	}

	for _, want := range []string{
		"guest: upgrades pull -> admin on app via direct [definite admin escalation]",
		"sam: gains admin on infra via team:child (inherited from eng-b) [known admin path]",
		"sam: uncertain push -> team:child (at most push) on app (was team:child (inherited from eng-a)) [possible masked team grant]",
		"lee: downgrades push -> pull on app via direct (was team:ops)",
		"lee: retains admin on other via direct (retained on conversion) (was team:ops)",
		"sam: retains maintain on shared via team:child (inherited from eng-b) (was team:child (inherited from eng-a))",
	} {
		if !strings.Contains(previewOut, want) {
			t.Errorf("missing %q in:\n%s", want, previewOut)
		}
	}

	applyJSON := runCLI(t, "--json", "--apply")
	applied := decodeJSONCLIReport(t, applyJSON)
	if !applied.OK || applied.Apply == nil || applied.Apply.Failed != 0 {
		t.Fatalf("expected clean apply, got %+v", applied)
	}

	rerunJSON := runCLI(t, "--json", "--strict")
	rerun := decodeJSONCLIReport(t, rerunJSON)
	if !rerun.OK || rerun.EffectiveAccess.Summary.Total != 0 {
		t.Fatalf("expected clean rerun with zero effective access changes, got %+v", rerun)
	}
}

func TestCLIEffectiveAccessJoinWhileDetachingMaskedAdmin(t *testing.T) {
	for _, tc := range []struct {
		name    string
		pending bool
		wantTag string
	}{
		{"active member", false, "[possible masked admin path]"},
		{"invited member", true, "[pending possible masked admin path]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sim := newSimGitHub(t, "acme")
			sim.addMember("alice", 1, true)
			if tc.pending {
				sim.addExternalUser("lee", 2)
			} else {
				sim.addMember("lee", 2, false)
			}
			sim.addRepo("app", false)
			sim.addTeam("parent", "Parent", "", true, "notifications_enabled")
			sim.addTeam("leaf", "Leaf", "parent", true, "notifications_enabled")
			sim.setTeamGrant("parent", "app", "admin")
			sim.setTeamGrant("leaf", "app", "admin")

			var cfg string
			if tc.pending {
				cfg = "version: 1\norganization: acme\nmembers:\n  alice: {role: admin}\n  lee: {}\nteams:\n  parent: {name: Parent}\n  leaf:\n    name: Leaf\n    members: [lee]\n"
			} else {
				cfg = "version: 1\norganization: acme\nteams:\n  parent: {name: Parent}\n  leaf:\n    name: Leaf\n    members: [lee]\n"
			}
			if err := os.WriteFile("hayward.yaml", []byte(cfg), 0600); err != nil {
				t.Fatal(err)
			}

			textOut := runCLI(t, "--no-color")
			if strings.Contains(textOut, "uncertain  ->") {
				t.Fatalf("broken empty text in preview:\n%s", textOut)
			}
			for _, want := range []string{
				"EFFECTIVE ACCESS (1 person, 1 repository; 1 possible masked admin path)",
				tc.wantTag,
				"Review the 1 possible masked admin path in EFFECTIVE ACCESS before applying.",
			} {
				if !strings.Contains(textOut, want) {
					t.Errorf("missing %q in:\n%s", want, textOut)
				}
			}

			rep := decodeJSONCLIReport(t, runCLI(t, "--json"))
			s := rep.EffectiveAccess.Summary
			if s.AdminExposures != 0 || s.PossibleAdminPaths != 1 || len(rep.EffectiveAccess.Changes) != 1 {
				t.Fatalf("unexpected JSON summary/changes: %+v", rep.EffectiveAccess)
			}
			ch := rep.EffectiveAccess.Changes[0]
			if ch.Direction != access.AccessChange || ch.After != "" || ch.AdminExposure || !ch.PossibleAdminExposure || ch.Pending != tc.pending {
				t.Fatalf("unexpected JSON entry: %+v", ch)
			}
		})
	}
}

func TestCLIReviewIDBindingAndMaxAdminExposures(t *testing.T) {
	sim := newSimGitHub(t, "acme")
	sim.addMember("alice", 1, true)
	sim.addMember("lee", 2, false)
	sim.addTeam("ops", "Ops", "", true, "notifications_enabled")
	sim.addRepo("api", false)
	sim.setTeamGrant("ops", "api", "pull")

	cfg := "version: 1\norganization: acme\nteams:\n  ops:\n    name: Ops\n    members: [lee]\n"
	if err := os.WriteFile("hayward.yaml", []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}

	if out, err := runCLIErr(t, "--expect-review-id", "sha256:abc"); !strings.Contains(err.Error(), "--expect-review-id requires --apply") || out != "" {
		t.Fatalf("unexpected flag error: err=%v out=%q", err, out)
	}
	if out, err := runCLIErr(t, "--apply", "--expect-review-id", " "); !strings.Contains(err.Error(), "--expect-review-id cannot be empty") || out != "" {
		t.Fatalf("unexpected empty review id error: err=%v out=%q", err, out)
	}
	if out, err := runCLIErr(t, "--max-admin-exposures", "-1"); !strings.Contains(err.Error(), "limits cannot be negative") || out != "" {
		t.Fatalf("unexpected negative cap error: err=%v out=%q", err, out)
	}

	preview := decodeJSONCLIReport(t, runCLI(t, "--json"))
	if !strings.HasPrefix(preview.ReviewID, "sha256:") {
		t.Fatalf("missing preview review_id: %+v", preview)
	}

	sim.setTeamGrant("ops", "api", "admin")
	sim.resetLog()
	rawMismatch, err := runCLIErr(t, "--json", "--apply", "--expect-review-id", preview.ReviewID)
	if !strings.Contains(err.Error(), "does not match expected") {
		t.Fatalf("expected review_id mismatch error, got %v\n%s", err, rawMismatch)
	}
	if _, _, writes, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
		t.Fatalf("mismatched review_id must stop before writes: %v", writes)
	}
	mismatchRep := decodeJSONCLIReport(t, rawMismatch)
	if mismatchRep.OK || mismatchRep.ReviewID == preview.ReviewID || mismatchRep.ExpectedReviewID != preview.ReviewID || mismatchRep.Apply == nil || mismatchRep.Apply.Attempted {
		t.Fatalf("unexpected mismatch report: %+v", mismatchRep)
	}

	sim.resetLog()
	rawCap, err := runCLIErr(t, "--json", "--apply", "--max-admin-exposures", "0")
	if !strings.Contains(err.Error(), "--max-admin-exposures=0") {
		t.Fatalf("expected max-admin-exposures failure, got %v\n%s", err, rawCap)
	}
	if _, _, writes, _, _, _ := sim.snapshotLogs(); len(writes) != 0 {
		t.Fatalf("max-admin-exposures=0 must stop before writes: %v", writes)
	}
	capRep := decodeJSONCLIReport(t, rawCap)
	if capRep.OK || !capRep.Limits.Exceeded || capRep.Limits.AdminExposures != 1 || capRep.Limits.MaxAdminExposures == nil || *capRep.Limits.MaxAdminExposures != 0 {
		t.Fatalf("unexpected cap report: %+v", capRep.Limits)
	}

	sim.setTeamGrant("ops", "api", "pull")
	sim.resetLog()
	applied := decodeJSONCLIReport(t, runCLI(t, "--json", "--apply", "--expect-review-id", preview.ReviewID, "--max-admin-exposures", "0"))
	if !applied.OK || applied.ReviewID != preview.ReviewID || applied.Apply == nil || !applied.Apply.Attempted || applied.Apply.Applied != 1 {
		t.Fatalf("expected matching review_id apply to succeed: %+v", applied)
	}
}
