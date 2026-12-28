package access

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/jcradock/hayward/internal/config"
	"github.com/jcradock/hayward/internal/github"
)

type AuditOptions struct {
	RolesChecked           bool
	AllInvitationsChecked  bool
	CheckedRepoInvitations map[string]bool
}

type AuditTeam struct {
	Slug     string `json:"slug"`
	Role     string `json:"role"`
	Parent   string `json:"parent,omitempty"`
	Declared bool   `json:"declared"`
}

type AuditSource struct {
	Kind       string   `json:"kind"`
	Permission string   `json:"permission"`
	Team       string   `json:"team,omitempty"`
	GrantTeam  string   `json:"grant_team,omitempty"`
	Path       []string `json:"path,omitempty"`
	Label      string   `json:"label"`
}

type AuditRepoAccess struct {
	Repo          string        `json:"repo"`
	Declared      bool          `json:"declared"`
	Archived      bool          `json:"archived"`
	Permission    string        `json:"permission"`
	Sources       []AuditSource `json:"sources"`
	Uncertainties []string      `json:"uncertainties"`
}

type AuditOrgInvitation struct {
	ID        int64  `json:"id"`
	Role      string `json:"role"`
	CreatedAt string `json:"created_at,omitempty"`
}

type AuditRepoInvitation struct {
	Repo       string `json:"repo"`
	Declared   bool   `json:"declared"`
	ID         int64  `json:"id"`
	Permission string `json:"permission"`
	CreatedAt  string `json:"created_at,omitempty"`
}

type AuditSummary struct {
	Repositories           int  `json:"repositories"`
	DeclaredRepositories   int  `json:"declared_repositories"`
	UndeclaredRepositories int  `json:"undeclared_repositories"`
	AdminRepositories      int  `json:"admin_repositories"`
	Teams                  int  `json:"teams"`
	OrgRoles               int  `json:"org_roles"`
	PendingOrgInvitation   bool `json:"pending_org_invitation"`
	PendingRepoInvitations int  `json:"pending_repo_invitations"`
	UncheckedRepoCount     int  `json:"unchecked_repo_count"`
	EmailOnlyOrgInvites    int  `json:"email_only_org_invitations"`
	EmailOnlyRepoInvites   int  `json:"email_only_repo_invitations"`
	HasObservedAccess      bool `json:"has_observed_access"`
	HasPendingInvitations  bool `json:"has_pending_invitations"`
}

type UserAudit struct {
	SchemaVersion          int                   `json:"schema_version"`
	Mode                   string                `json:"mode"`
	Organization           string                `json:"organization"`
	OK                     bool                  `json:"ok"`
	User                   string                `json:"user"`
	ActiveMember           bool                  `json:"active_member"`
	OrgRole                string                `json:"org_role"`
	DeclaredInConfig       bool                  `json:"declared_in_config"`
	Summary                AuditSummary          `json:"summary"`
	Teams                  []AuditTeam           `json:"teams"`
	OrgRoles               []string              `json:"org_roles"`
	PendingOrgInvitation   *AuditOrgInvitation   `json:"pending_org_invitation,omitempty"`
	Repositories           []AuditRepoAccess     `json:"repositories"`
	PendingRepoInvitations []AuditRepoInvitation `json:"pending_repo_invitations"`
	Unknowns               []string              `json:"unknowns"`
	Notes                  []string              `json:"notes"`
}

type auditRoute struct {
	perm    string
	source  AuditSource
	overall bool
}

func AuditUser(head *config.Org, live *github.Live, login string, opts AuditOptions) UserAudit {
	orgName := ""
	if head != nil {
		orgName = head.Name
	}
	uk := config.Key(login)
	declaredRepos := map[string]bool{}
	if head != nil {
		for key := range head.Repos {
			if live != nil {
				if alias := live.RepoAliases[key]; alias != "" {
					declaredRepos[alias] = true
					continue
				}
			}
			declaredRepos[key] = true
		}
	}

	canonical := ""
	activeMember := false
	orgRole := "none"
	var member github.Member
	if live != nil {
		if m, ok := live.Members[uk]; ok {
			member = m
			activeMember = true
			canonical = m.Login
			if m.Admin {
				orgRole = "admin"
			} else {
				orgRole = "member"
			}
		}
	}

	var pendingOrg *AuditOrgInvitation
	emailOnlyOrg := 0
	if live != nil {
		for _, inv := range live.Invitations {
			if inv.Login == "" {
				emailOnlyOrg++
				continue
			}
			if config.Key(inv.Login) == uk {
				if canonical == "" {
					canonical = inv.Login
				}
				entry := &AuditOrgInvitation{
					ID:   inv.ID,
					Role: inv.Role,
				}
				if !inv.CreatedAt.IsZero() {
					entry.CreatedAt = inv.CreatedAt.UTC().Format(time.RFC3339)
				}
				pendingOrg = entry
			}
		}
	}

	teams := []AuditTeam{}
	var userTeamSlugs []string
	if live != nil {
		for _, slug := range slices.Sorted(maps.Keys(live.Teams)) {
			team := live.Teams[slug]
			if team == nil {
				continue
			}
			tm, ok := team.Members[uk]
			if !ok {
				continue
			}
			if canonical == "" && tm.Login != "" {
				canonical = tm.Login
			}
			teamRole := "member"
			if tm.Maintainer {
				teamRole = "maintainer"
			}
			declared := false
			if head != nil {
				_, declared = head.Teams[slug]
			}
			teams = append(teams, AuditTeam{
				Slug:     slug,
				Role:     teamRole,
				Parent:   team.Parent,
				Declared: declared,
			})
			userTeamSlugs = append(userTeamSlugs, slug)
		}
	}

	orgRoleSet := map[string]bool{}
	if live != nil {
		for u, names := range live.UserRoles {
			if config.Key(u) != uk {
				continue
			}
			for _, name := range names {
				orgRoleSet[name] = true
			}
		}
		for _, slug := range userTeamSlugs {
			seen := map[string]bool{}
			for cur := slug; cur != "" && !seen[cur]; {
				seen[cur] = true
				for _, name := range live.TeamRoles[cur] {
					orgRoleSet[name] = true
				}
				team := live.Teams[cur]
				if team == nil {
					break
				}
				cur = team.Parent
			}
		}
	}
	orgRoles := slices.Sorted(maps.Keys(orgRoleSet))
	if orgRoles == nil {
		orgRoles = []string{}
	}

	repos := []AuditRepoAccess{}
	anyOverall := false
	anyCustom := false
	anyMasked := false
	if live != nil {
		for _, rk := range slices.Sorted(maps.Keys(live.Repos)) {
			repo := live.Repos[rk]
			if repo == nil {
				continue
			}
			var routes []auditRoute
			hasMasked := false
			if activeMember && member.Admin {
				routes = append(routes, auditRoute{
					perm:   "admin",
					source: AuditSource{Kind: "org_owner", Permission: "admin", Label: "org owner"},
				})
			}
			if d, ok := repo.Direct[uk]; ok && d.Permission != "" {
				if canonical == "" && d.Login != "" {
					canonical = d.Login
				}
				src := AuditSource{Kind: "direct", Permission: d.Permission, Label: "direct"}
				if d.Overall {
					src = AuditSource{Kind: "direct_overall", Permission: d.Permission, Label: "direct (at most " + d.Permission + ")"}
				}
				routes = append(routes, auditRoute{perm: d.Permission, source: src, overall: d.Overall})
			}
			for _, slug := range userTeamSlugs {
				team := live.Teams[slug]
				if team == nil {
					continue
				}
				if perm := team.Repos[rk]; perm != "" {
					inh := liveInherited(live, slug, rk)
					if perm != inh {
						routes = append(routes, auditRoute{
							perm:   perm,
							source: AuditSource{Kind: "team", Permission: perm, Team: slug, Label: "team:" + slug},
						})
					} else if inh != "" {
						hasMasked = true
					}
				}
				path := []string{slug}
				seen := map[string]bool{slug: true}
				for cur := team.Parent; cur != "" && !seen[cur]; {
					seen[cur] = true
					anc := live.Teams[cur]
					if anc == nil {
						break
					}
					path = append(path, cur)
					if ancPerm := anc.Repos[rk]; ancPerm != "" {
						ancInh := liveInherited(live, cur, rk)
						if ancPerm != ancInh {
							cs := teamChainSource("inherited_team", slug, cur, path, "")
							routes = append(routes, auditRoute{
								perm: ancPerm,
								source: AuditSource{
									Kind:       cs.Kind,
									Permission: ancPerm,
									Team:       cs.Team,
									GrantTeam:  cs.GrantTeam,
									Path:       cs.Path,
									Label:      cs.Label,
								},
							})
						} else if ancInh != "" {
							hasMasked = true
						}
					}
					cur = anc.Parent
				}
			}
			if len(routes) == 0 {
				continue
			}

			perm, hasCustom, hasOverall := combineAuditRoutes(routes)
			sources := dedupeSortAuditSources(routes)
			unc := []string{}
			if hasOverall {
				unc = append(unc, "ambiguous_direct_access")
				anyOverall = true
			}
			if hasCustom {
				unc = append(unc, "custom_role")
				anyCustom = true
			}
			if hasMasked {
				unc = append(unc, "masked_team_grant")
				anyMasked = true
			}
			slices.Sort(unc)
			repos = append(repos, AuditRepoAccess{
				Repo:          firstNonEmpty(repo.Name, rk),
				Declared:      declaredRepos[rk],
				Archived:      repo.Archived,
				Permission:    perm,
				Sources:       sources,
				Uncertainties: unc,
			})
		}
	}

	slices.SortFunc(repos, func(a, b AuditRepoAccess) int {
		aExplicit := hasExplicitAuditSource(a.Sources)
		bExplicit := hasExplicitAuditSource(b.Sources)
		if aExplicit != bExplicit {
			if aExplicit {
				return -1
			}
			return 1
		}
		return cmp.Or(
			cmp.Compare(config.Rank(b.Permission), config.Rank(a.Permission)),
			strings.Compare(config.Key(a.Repo), config.Key(b.Repo)),
			strings.Compare(a.Repo, b.Repo),
		)
	})

	pendingRepoInvs := []AuditRepoInvitation{}
	emailOnlyRepo := 0
	if live != nil {
		for _, rk := range slices.Sorted(maps.Keys(live.RepoInvitations)) {
			repoName := rk
			if r := live.Repos[rk]; r != nil && r.Name != "" {
				repoName = r.Name
			}
			for _, inv := range live.RepoInvitations[rk] {
				if inv.Login == "" {
					emailOnlyRepo++
					continue
				}
				if config.Key(inv.Login) != uk {
					continue
				}
				if canonical == "" {
					canonical = inv.Login
				}
				entry := AuditRepoInvitation{
					Repo:       repoName,
					Declared:   declaredRepos[rk],
					ID:         inv.ID,
					Permission: inv.Permission,
				}
				if !inv.CreatedAt.IsZero() {
					entry.CreatedAt = inv.CreatedAt.UTC().Format(time.RFC3339)
				}
				pendingRepoInvs = append(pendingRepoInvs, entry)
			}
		}
	}
	slices.SortFunc(pendingRepoInvs, func(a, b AuditRepoInvitation) int {
		return cmp.Or(
			strings.Compare(config.Key(a.Repo), config.Key(b.Repo)),
			strings.Compare(a.Repo, b.Repo),
			cmp.Compare(a.ID, b.ID),
		)
	})

	uncheckedRepos := 0
	if !opts.AllInvitationsChecked && live != nil {
		for rk, repo := range live.Repos {
			if repo == nil || repo.Archived {
				continue
			}
			if opts.CheckedRepoInvitations[rk] || live.CheckedRepoInvitations[rk] {
				continue
			}
			uncheckedRepos++
		}
	}

	if canonical == "" && head != nil {
		if m, ok := head.Members[uk]; ok && m.Login != "" {
			canonical = m.Login
		}
	}
	if canonical == "" {
		canonical = login
	}

	declaredInConfig := userDeclaredInConfig(head, uk, member.ID)

	summary := AuditSummary{
		Repositories:           len(repos),
		Teams:                  len(teams),
		OrgRoles:               len(orgRoles),
		PendingOrgInvitation:   pendingOrg != nil,
		PendingRepoInvitations: len(pendingRepoInvs),
		UncheckedRepoCount:     uncheckedRepos,
		EmailOnlyOrgInvites:    emailOnlyOrg,
		EmailOnlyRepoInvites:   emailOnlyRepo,
		HasObservedAccess:      activeMember || len(teams) > 0 || len(orgRoles) > 0 || len(repos) > 0,
		HasPendingInvitations:  pendingOrg != nil || len(pendingRepoInvs) > 0,
	}
	for _, r := range repos {
		if r.Declared {
			summary.DeclaredRepositories++
		} else {
			summary.UndeclaredRepositories++
		}
		if r.Permission == "admin" {
			summary.AdminRepositories++
		}
	}

	unknownSet := map[string]bool{
		"repo_visibility": true,
	}
	notes := []string{}

	if head != nil && !activeMember {
		if m, ok := head.Members[uk]; ok && m.ID != 0 && live != nil {
			for _, liveMember := range live.Members {
				if liveMember.ID == m.ID {
					notes = append(notes, fmt.Sprintf("Configured member %s matches live account %s (id %d).", m.Login, liveMember.Login, m.ID))
					break
				}
			}
		}
	}
	if activeMember {
		unknownSet["org_base_permission"] = true
		notes = append(notes, "Active organisation members may also have repository access through organisation base permissions, which Hayward does not read.")
	}
	if !opts.RolesChecked {
		unknownSet["org_roles_not_read"] = true
		if activeMember {
			notes = append(notes, "Organisation role assignments were not read (enabled only when org_roles or org_role is configured).")
		}
	} else if len(orgRoles) > 0 {
		unknownSet["org_role_definitions"] = true
		notes = append(notes, fmt.Sprintf("Organisation role definitions are not read, so repository permissions from organisation roles (%s) are not expanded.", strings.Join(orgRoles, ", ")))
	}
	if uncheckedRepos > 0 {
		unknownSet["unchecked_repo_invitations"] = true
		notes = append(notes, fmt.Sprintf("Pending repository invitations were not checked on %s; pass --check-invitations or run hayward audit --user %s.", plural(uncheckedRepos, "active repository", "active repositories"), canonical))
	}
	if emailOnlyOrg > 0 || emailOnlyRepo > 0 {
		unknownSet["email_only_invitations"] = true
		var parts []string
		if emailOnlyOrg > 0 {
			parts = append(parts, plural(emailOnlyOrg, "email-only organisation invitation", "email-only organisation invitations"))
		}
		if emailOnlyRepo > 0 {
			parts = append(parts, plural(emailOnlyRepo, "email-only repository invitation", "email-only repository invitations"))
		}
		notes = append(notes, fmt.Sprintf("Observed %s without a GitHub login; these could not be matched to or excluded from %s.", strings.Join(parts, " and "), canonical))
	}
	if anyOverall {
		unknownSet["ambiguous_direct_access"] = true
		notes = append(notes, "Some repositories only reported overall collaborator permissions (permissionSources unavailable), so exact direct access levels could not be verified.")
	}
	if anyCustom {
		unknownSet["custom_role"] = true
		notes = append(notes, "Custom repository roles cannot be ranked against standard roles.")
	}
	if anyMasked {
		unknownSet["masked_team_grant"] = true
		notes = append(notes, "Inherited team grants can mask an equal or lower direct grant on a child team.")
	}
	notes = append(notes, "Repository visibility is not read; public repositories remain readable regardless of account grants.")
	notes = append(notes, "Observed from visible organisation members, teams, repositories, and checked invitations; hidden private repositories, secret teams invisible to this token, deploy keys, GitHub Apps, and enterprise owners are not observed.")

	unknowns := slices.Sorted(maps.Keys(unknownSet))
	return UserAudit{
		SchemaVersion:          JSONSchemaVersion,
		Mode:                   "audit",
		Organization:           orgName,
		OK:                     true,
		User:                   canonical,
		ActiveMember:           activeMember,
		OrgRole:                orgRole,
		DeclaredInConfig:       declaredInConfig,
		Summary:                summary,
		Teams:                  teams,
		OrgRoles:               orgRoles,
		PendingOrgInvitation:   pendingOrg,
		Repositories:           repos,
		PendingRepoInvitations: pendingRepoInvs,
		Unknowns:               unknowns,
		Notes:                  notes,
	}
}

func userDeclaredInConfig(head *config.Org, uk string, memberID int64) bool {
	if head == nil {
		return false
	}
	if _, ok := head.Members[uk]; ok {
		return true
	}
	if memberID != 0 {
		for _, m := range head.Members {
			if m.ID == memberID {
				return true
			}
		}
	}
	for _, team := range head.Teams {
		for _, login := range slices.Concat(team.Members, team.Maintainers) {
			if config.Key(login) == uk {
				return true
			}
		}
	}
	for _, repo := range head.Repos {
		if _, ok := repo.Collaborators[uk]; ok {
			return true
		}
	}
	return false
}

func combineAuditRoutes(routes []auditRoute) (perm string, hasCustom, hasOverall bool) {
	hasAdmin := false
	allSame := true
	firstPerm := routes[0].perm
	for _, r := range routes {
		allSame = allSame && r.perm == firstPerm
		hasCustom = hasCustom || config.Rank(r.perm) < 0
		hasAdmin = hasAdmin || r.perm == "admin"
		hasOverall = hasOverall || r.overall
	}
	if !hasCustom {
		best := ""
		for _, r := range routes {
			best = maxPerm(best, r.perm)
		}
		return best, false, hasOverall
	}
	if allSame {
		return firstPerm, true, hasOverall
	}
	if hasAdmin {
		return "admin", true, hasOverall
	}
	perms := map[string]bool{}
	for _, r := range routes {
		perms[r.perm] = true
	}
	return strings.Join(slices.Sorted(maps.Keys(perms)), "+"), true, hasOverall
}

func dedupeSortAuditSources(routes []auditRoute) []AuditSource {
	kindOrder := map[string]int{
		"org_owner": 0, "direct": 1, "direct_overall": 2,
		"team": 3, "inherited_team": 4,
	}
	sources := make([]AuditSource, len(routes))
	for i, r := range routes {
		sources[i] = r.source
	}
	slices.SortFunc(sources, func(a, b AuditSource) int {
		return cmp.Or(
			cmp.Compare(kindOrder[a.Kind], kindOrder[b.Kind]),
			strings.Compare(a.Label, b.Label),
			strings.Compare(a.Permission, b.Permission),
		)
	})
	out := sources[:0]
	for _, s := range sources {
		if len(out) > 0 && out[len(out)-1].Kind == s.Kind && out[len(out)-1].Label == s.Label && out[len(out)-1].Permission == s.Permission {
			continue
		}
		out = append(out, s)
	}
	return slices.Clone(out)
}

func hasExplicitAuditSource(sources []AuditSource) bool {
	for _, s := range sources {
		if s.Kind != "org_owner" {
			return true
		}
	}
	return false
}

func WriteUserAuditJSON(w io.Writer, audit UserAudit) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(audit)
}

const maxCompactAuditRepos = 10

func RenderUserAudit(w io.Writer, audit UserAudit, opts RenderOptions) {
	c := opts.Color
	fmt.Fprintln(w, paint(c, ansiBold, fmt.Sprintf("%s: audit %s", audit.Organization, audit.User)))

	fmt.Fprintf(w, "\n%s\n", paint(c, ansiBold, "STATUS"))
	roleLine := audit.OrgRole
	if !audit.ActiveMember {
		roleLine = "none (not an active member)"
	} else if audit.OrgRole == "admin" {
		roleLine = "admin (org owner)"
	}
	fmt.Fprintf(w, "  Organisation role: %s\n", roleLine)
	declaredText := "no"
	if audit.DeclaredInConfig {
		declaredText = "yes"
	}
	fmt.Fprintf(w, "  Declared in config: %s\n", declaredText)

	if len(audit.OrgRoles) > 0 {
		fmt.Fprintf(w, "  Organisation roles: %s\n", strings.Join(audit.OrgRoles, ", "))
	}

	if len(audit.Teams) > 0 {
		fmt.Fprintf(w, "\n%s\n", paint(c, ansiBold, fmt.Sprintf("TEAMS (%d)", len(audit.Teams))))
		for _, team := range audit.Teams {
			details := []string{team.Role}
			if team.Parent != "" {
				details = append(details, "parent: "+team.Parent)
			}
			if team.Declared {
				details = append(details, "declared")
			} else {
				details = append(details, "undeclared")
			}
			fmt.Fprintf(w, "  %s (%s)\n", team.Slug, strings.Join(details, ", "))
		}
	}

	repoHeader := "REPOSITORIES (0)"
	if len(audit.Repositories) > 0 {
		detail := fmt.Sprintf("%d: %d declared, %d undeclared", audit.Summary.Repositories, audit.Summary.DeclaredRepositories, audit.Summary.UndeclaredRepositories)
		if audit.Summary.AdminRepositories > 0 {
			detail += fmt.Sprintf("; %d admin", audit.Summary.AdminRepositories)
		}
		repoHeader = fmt.Sprintf("REPOSITORIES (%s)", detail)
	}
	fmt.Fprintf(w, "\n%s\n", paint(c, ansiBold, repoHeader))
	if len(audit.Repositories) == 0 {
		fmt.Fprintf(w, "  %s\n", paint(c, ansiDim, "No observed repository access."))
	} else {
		limit := len(audit.Repositories)
		truncated := false
		if !opts.All && limit > maxCompactAuditRepos {
			limit = maxCompactAuditRepos
			truncated = true
		}
		for _, repo := range audit.Repositories[:limit] {
			fmt.Fprintf(w, "  %s\n", formatAuditRepoLine(repo, c))
		}
		if truncated {
			fmt.Fprintf(w, "  %s\n", paint(c, ansiDim, fmt.Sprintf("... %s omitted. Run with --all to list all repositories.", plural(len(audit.Repositories)-limit, "more repository", "more repositories"))))
		}
	}

	pendingCount := len(audit.PendingRepoInvitations)
	if audit.PendingOrgInvitation != nil {
		pendingCount++
	}
	if pendingCount > 0 {
		fmt.Fprintf(w, "\n%s\n", paint(c, ansiBold, fmt.Sprintf("PENDING INVITATIONS (%d)", pendingCount)))
		if inv := audit.PendingOrgInvitation; inv != nil {
			fmt.Fprintf(w, "  %s organisation: %s%s\n", paint(c, ansiYellow, "~"), formatOrgInviteRole(inv.Role), formatInviteDate(inv.CreatedAt))
		}
		for _, inv := range audit.PendingRepoInvitations {
			scope := "undeclared"
			if inv.Declared {
				scope = "declared"
			}
			fmt.Fprintf(w, "  %s %s (%s): %s%s\n", paint(c, ansiYellow, "~"), inv.Repo, scope, inv.Permission, formatInviteDate(inv.CreatedAt))
		}
	}

	if len(audit.Notes) > 0 {
		fmt.Fprintf(w, "\n%s\n", paint(c, ansiBold, "NOTES"))
		for _, note := range audit.Notes {
			fmt.Fprintf(w, "  %s %s\n", paint(c, ansiDim, "Note:"), paint(c, ansiDim, note))
		}
	}
}

func formatAuditRepoLine(repo AuditRepoAccess, color bool) string {
	tags := []string{"undeclared"}
	if repo.Declared {
		tags[0] = "declared"
	}
	if repo.Archived {
		tags = append(tags, "archived")
	}
	permText := repo.Permission
	if len(repo.Sources) == 1 && repo.Sources[0].Kind == "direct_overall" {
		permText = "at most " + repo.Permission
	}
	permColor := ""
	if repo.Permission == "admin" {
		permColor = ansiBoldRed
	}
	sourcesText := formatAuditSources(repo.Sources, repo.Permission)
	line := fmt.Sprintf("%s (%s): %s via %s", repo.Repo, strings.Join(tags, ", "), paint(color, permColor, permText), sourcesText)
	if len(repo.Uncertainties) > 0 {
		line += " " + paint(color, ansiYellow, "["+strings.Join(formatAuditUncertainties(repo.Uncertainties), ", ")+"]")
	}
	return line
}

func formatAuditSources(sources []AuditSource, overallPerm string) string {
	parts := make([]string, len(sources))
	for i, s := range sources {
		if s.Kind == "direct_overall" {
			parts[i] = s.Label
		} else if s.Permission != "" && s.Permission != overallPerm {
			parts[i] = fmt.Sprintf("%s (%s)", s.Label, s.Permission)
		} else {
			parts[i] = s.Label
		}
	}
	return strings.Join(parts, ", ")
}

func formatAuditUncertainties(codes []string) []string {
	out := make([]string, len(codes))
	for i, code := range codes {
		switch code {
		case "ambiguous_direct_access":
			out[i] = "ambiguous direct access"
		case "masked_team_grant":
			out[i] = "possible masked child grant"
		case "custom_role":
			out[i] = "custom role"
		default:
			out[i] = code
		}
	}
	return out
}

func formatOrgInviteRole(role string) string {
	if role == "direct_member" {
		return "member"
	}
	return role
}

func formatInviteDate(raw string) string {
	if raw == "" {
		return ""
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return ""
	}
	return " (sent " + t.Format("2 Jan") + ")"
}
