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

type AuditTeam struct {
	Slug     string `json:"slug"`
	Role     string `json:"role"`
	Parent   string `json:"parent,omitempty"`
	Declared bool   `json:"declared"`
}

type AuditRepoAccess struct {
	Repo          string         `json:"repo"`
	Declared      bool           `json:"declared"`
	Archived      bool           `json:"archived"`
	Permission    string         `json:"permission"`
	Sources       []AccessSource `json:"sources"`
	Uncertainties []string       `json:"uncertainties"`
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

type UserAudit struct {
	User                   string                `json:"user"`
	ActiveMember           bool                  `json:"active_member"`
	OrgRole                string                `json:"org_role"`
	BasePermission         string                `json:"base_permission,omitempty"`
	DeclaredInConfig       bool                  `json:"declared_in_config"`
	Teams                  []AuditTeam           `json:"teams"`
	OrgRoles               []string              `json:"org_roles"`
	PendingOrgInvitation   *AuditOrgInvitation   `json:"pending_org_invitation,omitempty"`
	Repositories           []AuditRepoAccess     `json:"repositories"`
	PendingRepoInvitations []AuditRepoInvitation `json:"pending_repo_invitations"`
	UncheckedRepos         int                   `json:"unchecked_repos"`
	EmailOnlyInvitations   int                   `json:"email_only_invitations"`
	Unknowns               []string              `json:"unknowns"`
	Notes                  []string              `json:"notes"`
}

type JSONAuditReport struct {
	SchemaVersion         int    `json:"schema_version"`
	Mode                  string `json:"mode"`
	Organization          string `json:"organization"`
	DefaultRepoPermission string `json:"default_repository_permission,omitempty"`
	OK                    bool   `json:"ok"`
	UserAudit
}

type auditContext struct {
	head           *config.Org
	live           *github.Live
	state          *accessState
	declaredRepos  map[string]bool
	declaredUsers  declaredUserSet
	emailOnlyOrg   int
	emailOnlyRepo  int
	uncheckedRepos int
	rolesChecked   bool
	now            time.Time
}

func newAuditContext(head *config.Org, live *github.Live, now time.Time) *auditContext {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	ctx := &auditContext{
		head:          head,
		live:          live,
		state:         newAccessState(live),
		declaredRepos: map[string]bool{},
		declaredUsers: buildDeclaredUserSet(head, now),
		rolesChecked:  head.ManagesRoles(),
		now:           now,
	}
	for key := range head.Repos {
		ctx.declaredRepos[firstNonEmpty(live.RepoAliases[key], key)] = true
	}
	for _, inv := range live.Invitations {
		if inv.Login == "" {
			ctx.emailOnlyOrg++
		}
	}
	for _, invs := range live.RepoInvitations {
		for _, inv := range invs {
			if inv.Login == "" {
				ctx.emailOnlyRepo++
			}
		}
	}
	for rk, repo := range live.Repos {
		if _, checked := live.RepoInvitations[rk]; !checked && !repo.Archived {
			ctx.uncheckedRepos++
		}
	}
	return ctx
}

func AuditUser(head *config.Org, live *github.Live, login string) JSONAuditReport {
	return AuditUserAt(head, live, login, time.Now().UTC())
}

func AuditUserAt(head *config.Org, live *github.Live, login string, now time.Time) JSONAuditReport {
	ctx := newAuditContext(head, live, now)
	key := config.Key(login)
	audit := ctx.auditUser(login)
	if ctx.state.logins[key] == "" && audit.PendingOrgInvitation == nil && len(audit.PendingRepoInvitations) == 0 {
		id := head.Members[key].ID
		if id == 0 {
			for _, repo := range head.Repos {
				if head.RepoManagement(repo) == config.Unmanaged {
					continue
				}
				if collab, ok := repo.Collaborators[key]; ok && collab.ID != 0 {
					id = collab.ID
					break
				}
			}
		}
		if id != 0 {
			if renamed := findLiveLoginByID(live, id); renamed != "" {
				audit = ctx.auditUser(renamed)
			}
		}
	}
	return JSONAuditReport{
		SchemaVersion:         JSONSchemaVersion,
		Mode:                  "audit",
		Organization:          head.Name,
		DefaultRepoPermission: displayBasePermission(live.DefaultRepoPermission),
		OK:                    true,
		UserAudit:             audit,
	}
}

func findLiveLoginByID(live *github.Live, id int64) string {
	for _, member := range live.Members {
		if member.ID == id {
			return member.Login
		}
	}
	for _, rk := range slices.Sorted(maps.Keys(live.Repos)) {
		repo := live.Repos[rk]
		for _, dk := range slices.Sorted(maps.Keys(repo.Direct)) {
			if d := repo.Direct[dk]; d.ID == id {
				return d.Login
			}
		}
	}
	for _, rk := range slices.Sorted(maps.Keys(live.RepoInvitations)) {
		for _, inv := range live.RepoInvitations[rk] {
			if inv.UserID == id && inv.Login != "" {
				return inv.Login
			}
		}
	}
	return ""
}

func (c *auditContext) auditUser(login string) UserAudit {
	uk := config.Key(login)
	canonical := c.state.logins[uk]
	member, activeMember := c.state.members[uk]
	orgRole := "none"
	if activeMember {
		orgRole = "member"
		if member.Admin {
			orgRole = "admin"
		}
	}

	var pendingOrg *AuditOrgInvitation
	pendingRepoInvs := []AuditRepoInvitation{}
	for _, inv := range c.live.Invitations {
		if inv.Login != "" && config.Key(inv.Login) == uk {
			canonical = firstNonEmpty(canonical, inv.Login)
			pendingOrg = &AuditOrgInvitation{ID: inv.ID, Role: inv.Role, CreatedAt: formatTimeRFC3339(inv.CreatedAt)}
		}
	}
	for rk, invitations := range c.live.RepoInvitations {
		if len(invitations) == 0 {
			continue
		}
		repoName := rk
		if r := c.live.Repos[rk]; r != nil && r.Name != "" {
			repoName = r.Name
		}
		for _, inv := range invitations {
			if inv.Login == "" || config.Key(inv.Login) != uk {
				continue
			}
			pendingRepoInvs = append(pendingRepoInvs, AuditRepoInvitation{
				Repo:       repoName,
				Declared:   c.declaredRepos[rk],
				ID:         inv.ID,
				Permission: inv.Permission,
				CreatedAt:  formatTimeRFC3339(inv.CreatedAt),
			})
		}
	}
	slices.SortFunc(pendingRepoInvs, func(a, b AuditRepoInvitation) int {
		return cmp.Or(strings.Compare(config.Key(a.Repo), config.Key(b.Repo)), strings.Compare(a.Repo, b.Repo), cmp.Compare(a.ID, b.ID))
	})

	teams := []AuditTeam{}
	orgRoleSet := map[string]bool{}
	for _, slug := range slices.Sorted(maps.Keys(c.state.userTeams[uk])) {
		team := c.live.Teams[slug]
		if team == nil {
			continue
		}
		tm, ok := team.Members[uk]
		if !ok {
			continue
		}
		role := "member"
		if tm.Maintainer {
			role = "maintainer"
		}
		declared := teamDeclaredInConfig(c.head, slug, team.ID)
		teams = append(teams, AuditTeam{Slug: slug, Role: role, Parent: team.Parent, Declared: declared})
		seen := map[string]bool{}
		for cur := slug; cur != "" && !seen[cur]; {
			seen[cur] = true
			for _, name := range c.live.TeamRoles[cur] {
				orgRoleSet[name] = true
			}
			if t := c.live.Teams[cur]; t != nil {
				cur = t.Parent
			} else {
				break
			}
		}
	}
	for u, names := range c.live.UserRoles {
		if config.Key(u) == uk {
			for _, name := range names {
				orgRoleSet[name] = true
			}
		}
	}
	orgRoles := nonNilSlice(slices.Sorted(maps.Keys(orgRoleSet)))

	repos := []AuditRepoAccess{}
	anyOverall, anyCustom, anyMasked := false, false, false
	for rk := range c.state.userRepos(uk, member.Admin) {
		eval, ok := evaluateAuditRoutes(c.state.routes(uk, rk, true))
		if !ok {
			continue
		}
		anyOverall = anyOverall || eval.hasOverall
		anyCustom = anyCustom || eval.hasCustom
		anyMasked = anyMasked || eval.hasMasked
		archived := c.live.Repos[rk] != nil && c.live.Repos[rk].Archived
		repos = append(repos, AuditRepoAccess{
			Repo:          firstNonEmpty(c.state.repos[rk], rk),
			Declared:      c.declaredRepos[rk],
			Archived:      archived,
			Permission:    eval.permission,
			Sources:       eval.sources,
			Uncertainties: eval.uncertainties,
		})
	}
	slices.SortFunc(repos, func(a, b AuditRepoAccess) int {
		aExplicit := hasExplicitAccessSource(a.Sources)
		bExplicit := hasExplicitAccessSource(b.Sources)
		if aExplicit != bExplicit {
			if aExplicit {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(config.Rank(b.Permission), config.Rank(a.Permission)), strings.Compare(config.Key(a.Repo), config.Key(b.Repo)), strings.Compare(a.Repo, b.Repo))
	})

	canonical = firstNonEmpty(canonical, c.head.Members[uk].Login, login)

	basePerm := ""
	unknownSet := map[string]bool{"repo_visibility": true}
	notes := []string{}
	if activeMember {
		basePerm = c.state.basePerm
		if !c.state.basePermKnown {
			unknownSet["org_base_permission"] = true
			notes = append(notes, "Active organisation members may also have repository access through organisation base permissions, which were not observed or could not be recognised.")
		}
	} else if pendingOrg != nil {
		if c.state.basePerm != "" {
			notes = append(notes, fmt.Sprintf("Accepting the pending organisation invitation grants baseline %s access to all organisation repositories.", c.state.basePerm))
		} else if !c.state.basePermKnown {
			unknownSet["org_base_permission"] = true
			notes = append(notes, "Organisation base permissions were not observed or could not be recognised, so accepting the pending organisation invitation may grant additional repository access.")
		}
	}
	if !c.rolesChecked {
		unknownSet["org_roles_not_read"] = true
		if activeMember {
			notes = append(notes, "Organisation role assignments were not read (enabled only when org_roles or org_role is configured).")
		}
	} else if len(orgRoles) > 0 {
		unknownSet["org_role_definitions"] = true
		notes = append(notes, fmt.Sprintf("Organisation role definitions are not read, so repository permissions from organisation roles (%s) are not expanded.", strings.Join(orgRoles, ", ")))
	}
	if c.uncheckedRepos > 0 {
		unknownSet["unchecked_repo_invitations"] = true
		notes = append(notes, fmt.Sprintf("Pending repository invitations were not checked on %s; pass --check-invitations or run hayward audit --user %s.", plural(c.uncheckedRepos, "active repository", "active repositories"), canonical))
	}
	if c.emailOnlyOrg > 0 || c.emailOnlyRepo > 0 {
		unknownSet["email_only_invitations"] = true
		notes = append(notes, fmt.Sprintf("Observed %s without a GitHub login; these could not be matched to or excluded from %s.", plural(c.emailOnlyOrg+c.emailOnlyRepo, "email-only invitation", "email-only invitations"), canonical))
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

	userID := member.ID
	if userID == 0 {
		for _, repo := range c.live.Repos {
			if d, ok := repo.Direct[uk]; ok && d.ID != 0 {
				userID = d.ID
				break
			}
		}
	}
	if userID == 0 {
		for _, invs := range c.live.RepoInvitations {
			for _, inv := range invs {
				if inv.UserID != 0 && config.Key(inv.Login) == uk {
					userID = inv.UserID
					break
				}
			}
			if userID != 0 {
				break
			}
		}
	}

	return UserAudit{
		User:                   canonical,
		ActiveMember:           activeMember,
		OrgRole:                orgRole,
		BasePermission:         basePerm,
		DeclaredInConfig:       c.declaredUsers.has(uk, userID),
		Teams:                  teams,
		OrgRoles:               orgRoles,
		PendingOrgInvitation:   pendingOrg,
		Repositories:           repos,
		PendingRepoInvitations: pendingRepoInvs,
		UncheckedRepos:         c.uncheckedRepos,
		EmailOnlyInvitations:   c.emailOnlyOrg + c.emailOnlyRepo,
		Unknowns:               slices.Sorted(maps.Keys(unknownSet)),
		Notes:                  notes,
	}
}

type declaredUserSet struct {
	logins map[string]bool
	ids    map[int64]bool
}

func buildDeclaredUserSet(head *config.Org, now time.Time) declaredUserSet {
	var s declaredUserSet
	if head == nil {
		return s
	}
	addLogin := func(login string) {
		if s.logins == nil {
			s.logins = map[string]bool{}
		}
		s.logins[config.Key(login)] = true
	}
	addID := func(id int64) {
		if id == 0 {
			return
		}
		if s.ids == nil {
			s.ids = map[int64]bool{}
		}
		s.ids[id] = true
	}
	for uk, m := range head.Members {
		addLogin(uk)
		addID(m.ID)
	}
	for _, team := range head.Teams {
		if head.TeamMemberManagement(team) == config.Unmanaged {
			continue
		}
		for _, l := range team.Members {
			addLogin(l)
		}
		for _, l := range team.Maintainers {
			addLogin(l)
		}
	}
	for _, repo := range head.Repos {
		if head.RepoManagement(repo) == config.Unmanaged {
			continue
		}
		for uk, collab := range repo.Collaborators {
			if collab.ExpiredAt(now) {
				continue
			}
			if collab.ID != 0 {
				addID(collab.ID)
			} else {
				addLogin(uk)
			}
		}
	}
	return s
}

func (s declaredUserSet) has(uk string, id int64) bool {
	return s.logins[uk] || (id != 0 && s.ids[id])
}

type auditRouteEvaluation struct {
	permission    string
	sources       []AccessSource
	uncertainties []string
	hasOverall    bool
	hasCustom     bool
	hasMasked     bool
}

func evaluateAuditRoutes(routes []routeGrant) (auditRouteEvaluation, bool) {
	count := len(routes)
	routes = slices.DeleteFunc(routes, func(r routeGrant) bool { return r.masked })
	hasMasked := len(routes) < count
	if len(routes) == 0 {
		return auditRouteEvaluation{}, false
	}
	eval := combineRoutes(routes, false)
	sources := make([]AccessSource, len(routes))
	for i, r := range routes {
		sources[i] = r.source
	}
	sources = dedupeSortSources(sources)
	unc := []string{}
	if eval.hasOverall {
		unc = append(unc, "ambiguous_direct_access")
	}
	if eval.hasCustom {
		unc = append(unc, "custom_role")
	}
	if hasMasked {
		unc = append(unc, "masked_team_grant")
	}
	slices.Sort(unc)
	return auditRouteEvaluation{
		permission:    eval.perm,
		sources:       sources,
		uncertainties: unc,
		hasOverall:    eval.hasOverall,
		hasCustom:     eval.hasCustom,
		hasMasked:     hasMasked,
	}, true
}

func hasExplicitAccessSource(sources []AccessSource) bool {
	return slices.ContainsFunc(sources, func(s AccessSource) bool {
		return s.Kind != "org_owner" && s.Kind != "org_base"
	})
}

func teamDeclaredInConfig(head *config.Org, slug string, teamID int64) bool {
	if head == nil {
		return false
	}
	if head.Teams[slug].Name != "" {
		return true
	}
	if teamID == 0 {
		return false
	}
	for _, t := range head.Teams {
		if t.ID == teamID {
			return true
		}
	}
	return false
}

func WriteAuditJSON(w io.Writer, report JSONAuditReport) error {
	return encodeAuditJSON(w, report)
}

func encodeAuditJSON(w io.Writer, report any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

const maxCompactAuditRepos = 10

func RenderUserAudit(w io.Writer, report JSONAuditReport, opts RenderOptions) {
	c := opts.Color
	fmt.Fprintln(w, paint(c, ansiBold, fmt.Sprintf("%s: audit %s", report.Organization, report.User)))

	fmt.Fprintf(w, "\n%s\n", paint(c, ansiBold, "STATUS"))
	roleLine := report.OrgRole
	if !report.ActiveMember {
		roleLine = "none (not an active member)"
	} else if report.OrgRole == "admin" {
		roleLine = "admin (org owner)"
	}
	declaredText := "no"
	if report.DeclaredInConfig {
		declaredText = "yes"
	}
	fmt.Fprintf(w, "  Organisation role: %s\n", roleLine)
	if report.ActiveMember {
		switch {
		case report.BasePermission != "":
			fmt.Fprintf(w, "  Organisation base permission: %s (all organisation repositories)\n", report.BasePermission)
		case report.DefaultRepoPermission == "none":
			fmt.Fprintf(w, "  Organisation base permission: none\n")
		default:
			fmt.Fprintf(w, "  Organisation base permission: unknown\n")
		}
	} else if report.DefaultRepoPermission != "" {
		fmt.Fprintf(w, "  Organisation base permission: %s (does not apply to non-members)\n", report.DefaultRepoPermission)
	}
	fmt.Fprintf(w, "  Declared in config: %s\n", declaredText)
	if len(report.OrgRoles) > 0 {
		fmt.Fprintf(w, "  Organisation roles: %s\n", strings.Join(report.OrgRoles, ", "))
	}

	if len(report.Teams) > 0 {
		fmt.Fprintf(w, "\n%s\n", paint(c, ansiBold, fmt.Sprintf("TEAMS (%d)", len(report.Teams))))
		for _, team := range report.Teams {
			scope := "undeclared"
			if team.Declared {
				scope = "declared"
			}
			if team.Parent != "" {
				fmt.Fprintf(w, "  %s (%s, parent: %s, %s)\n", team.Slug, team.Role, team.Parent, scope)
			} else {
				fmt.Fprintf(w, "  %s (%s, %s)\n", team.Slug, team.Role, scope)
			}
		}
	}

	fmt.Fprintf(w, "\n%s\n", paint(c, ansiBold, fmt.Sprintf("REPOSITORIES (%d)", len(report.Repositories))))
	if len(report.Repositories) == 0 {
		fmt.Fprintf(w, "  %s\n", paint(c, ansiDim, "No observed repository access."))
	} else {
		renderAuditRepos(w, report.Repositories, "  ", opts)
	}

	pendingCount := len(report.PendingRepoInvitations)
	if report.PendingOrgInvitation != nil {
		pendingCount++
	}
	if pendingCount > 0 {
		fmt.Fprintf(w, "\n%s\n", paint(c, ansiBold, fmt.Sprintf("PENDING INVITATIONS (%d)", pendingCount)))
		if inv := report.PendingOrgInvitation; inv != nil {
			fmt.Fprintf(w, "  %s organisation: %s%s\n", paint(c, ansiYellow, "~"), formatOrgInviteRole(inv.Role), formatInviteDate(inv.CreatedAt))
		}
		for _, inv := range report.PendingRepoInvitations {
			scope := "undeclared"
			if inv.Declared {
				scope = "declared"
			}
			fmt.Fprintf(w, "  %s %s (%s): %s%s\n", paint(c, ansiYellow, "~"), inv.Repo, scope, inv.Permission, formatInviteDate(inv.CreatedAt))
		}
	}

	if len(report.Notes) > 0 {
		fmt.Fprintf(w, "\n%s\n", paint(c, ansiBold, "NOTES"))
		for _, note := range report.Notes {
			fmt.Fprintf(w, "  %s %s\n", paint(c, ansiDim, "Note:"), paint(c, ansiDim, note))
		}
	}
}

func renderAuditRepos(w io.Writer, repos []AuditRepoAccess, indent string, opts RenderOptions) {
	limit := len(repos)
	if !opts.All && limit > maxCompactAuditRepos {
		limit = maxCompactAuditRepos
	}
	for _, repo := range repos[:limit] {
		tags := "undeclared"
		if repo.Declared {
			tags = "declared"
		}
		if repo.Archived {
			tags += ", archived"
		}
		permText := repo.Permission
		if len(repo.Sources) == 1 && repo.Sources[0].Kind == "direct_overall" {
			permText = "at most " + repo.Permission
		}
		permColor := ""
		if repo.Permission == "admin" {
			permColor = ansiBoldRed
		}
		line := fmt.Sprintf("%s (%s): %s via %s", repo.Repo, tags, paint(opts.Color, permColor, permText), formatAccessSources(repo.Sources))
		if len(repo.Uncertainties) > 0 {
			line += " " + paint(opts.Color, ansiYellow, "["+strings.Join(repo.Uncertainties, ", ")+"]")
		}
		fmt.Fprintf(w, "%s%s\n", indent, line)
	}
	if limit < len(repos) {
		fmt.Fprintf(w, "%s%s\n", indent, paint(opts.Color, ansiDim, fmt.Sprintf("... %s omitted. Run with --all to list all repositories.", plural(len(repos)-limit, "more repository", "more repositories"))))
	}
}

func formatTimeRFC3339(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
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
