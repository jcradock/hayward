package access

import (
	"cmp"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/jcradock/hayward/internal/config"
	"github.com/jcradock/hayward/internal/github"
)

type AuditRepoOptions struct {
	Now                time.Time
	CompactBaseMembers bool
}

type AuditRepoBaseAccess struct {
	Permission        string   `json:"permission"`
	ActiveMembers     int      `json:"active_members"`
	AdditionalMembers int      `json:"additional_members"`
	AdditionalLogins  []string `json:"additional_logins"`
}

type AuditRepoTeamAccess struct {
	Slug          string         `json:"slug"`
	Parent        string         `json:"parent,omitempty"`
	Declared      bool           `json:"declared"`
	Permission    string         `json:"permission"`
	MemberCount   int            `json:"member_count"`
	Sources       []AccessSource `json:"sources"`
	Uncertainties []string       `json:"uncertainties"`
}

type AuditRepoUserAccess struct {
	User                string         `json:"user"`
	ActiveMember        bool           `json:"active_member"`
	OutsideCollaborator bool           `json:"outside_collaborator"`
	OrgRole             string         `json:"org_role"`
	DeclaredInConfig    bool           `json:"declared_in_config"`
	Permission          string         `json:"permission"`
	Sources             []AccessSource `json:"sources"`
	Uncertainties       []string       `json:"uncertainties"`
}

type AuditRepoPendingInvitation struct {
	User       string `json:"user,omitempty"`
	EmailOnly  bool   `json:"email_only,omitempty"`
	ID         int64  `json:"id"`
	Permission string `json:"permission"`
	CreatedAt  string `json:"created_at,omitempty"`
}

type AuditRepoPendingOrgInvitation struct {
	User       string `json:"user,omitempty"`
	EmailOnly  bool   `json:"email_only,omitempty"`
	ID         int64  `json:"id"`
	Role       string `json:"role"`
	Permission string `json:"permission,omitempty"`
	CreatedAt  string `json:"created_at,omitempty"`
}

type RepoAudit struct {
	Repo                     string                          `json:"repo"`
	Declared                 bool                            `json:"declared"`
	Archived                 bool                            `json:"archived"`
	BasePermission           string                          `json:"base_permission,omitempty"`
	BaseAccess               *AuditRepoBaseAccess            `json:"base_access,omitempty"`
	OrgRoles                 []string                        `json:"org_roles"`
	Teams                    []AuditRepoTeamAccess           `json:"teams"`
	Users                    []AuditRepoUserAccess           `json:"users"`
	PendingRepoInvitations   []AuditRepoPendingInvitation    `json:"pending_repo_invitations"`
	PendingOrgInvitations    []AuditRepoPendingOrgInvitation `json:"pending_org_invitations"`
	InvitationsChecked       bool                            `json:"invitations_checked"`
	InvitationsSkippedReason string                          `json:"invitations_skipped_reason,omitempty"`
	EmailOnlyInvitations     int                             `json:"email_only_invitations"`
	Unknowns                 []string                        `json:"unknowns"`
	Notes                    []string                        `json:"notes"`
}

type JSONRepoAuditReport struct {
	SchemaVersion         int    `json:"schema_version"`
	Mode                  string `json:"mode"`
	Organization          string `json:"organization"`
	DefaultRepoPermission string `json:"default_repository_permission,omitempty"`
	OK                    bool   `json:"ok"`
	RepoAudit
}

func resolveLiveRepo(live *github.Live, name string) (string, *github.Repo) {
	if live == nil {
		return "", nil
	}
	rk := config.Key(name)
	if alias := live.RepoAliases[rk]; alias != "" {
		rk = config.Key(alias)
	}
	if repo := live.Repos[rk]; repo != nil {
		return rk, repo
	}
	for k, repo := range live.Repos {
		if repo != nil && (config.Key(k) == rk || config.Key(repo.Name) == rk) {
			return config.Key(k), repo
		}
	}
	return rk, nil
}

func repoDeclaredInConfig(head *config.Org, live *github.Live, rk string) bool {
	if head == nil {
		return false
	}
	for key := range head.Repos {
		target := config.Key(firstNonEmpty(live.RepoAliases[key], key))
		if target == rk {
			return true
		}
	}
	return false
}

func AuditRepo(head *config.Org, live *github.Live, name string) (JSONRepoAuditReport, error) {
	return AuditRepoWithOptions(head, live, name, AuditRepoOptions{})
}

func AuditRepoWithOptions(head *config.Org, live *github.Live, name string, opts AuditRepoOptions) (JSONRepoAuditReport, error) {
	if head == nil {
		head = &config.Org{}
	}
	if opts.Now.IsZero() {
		opts.Now = time.Now().UTC()
	}
	rk, repo := resolveLiveRepo(live, name)
	if repo == nil {
		return JSONRepoAuditReport{}, fmt.Errorf("repository %q was not found in %s", name, head.Name)
	}

	state, totalActiveMembers, baseOnlyLogins := newRepoAccessState(live, rk, repo, !opts.CompactBaseMembers)
	canonicalRepo := firstNonEmpty(repo.Name, rk)

	teams := []AuditRepoTeamAccess{}
	anyOverall, anyCustom, anyMasked := false, false, false
	userKeys := map[string]bool{}
	for _, slug := range slices.Sorted(maps.Keys(state.teams)) {
		eval, ok := evaluateAuditRoutes(state.teamRoutes(slug, rk, true))
		if !ok {
			continue
		}
		anyCustom = anyCustom || eval.hasCustom
		anyMasked = anyMasked || eval.hasMasked
		liveTeam := live.Teams[slug]
		parent := state.teams[slug].parent
		memberCount := 0
		var teamID int64
		if liveTeam != nil {
			memberCount = len(liveTeam.Members)
			teamID = liveTeam.ID
		}
		for uk := range state.teams[slug].members {
			userKeys[uk] = true
		}
		teams = append(teams, AuditRepoTeamAccess{
			Slug:          slug,
			Parent:        parent,
			Declared:      teamDeclaredInConfig(head, slug, teamID),
			Permission:    eval.permission,
			MemberCount:   memberCount,
			Sources:       eval.sources,
			Uncertainties: eval.uncertainties,
		})
	}
	slices.SortFunc(teams, func(a, b AuditRepoTeamAccess) int {
		return cmp.Or(
			cmp.Compare(config.Rank(b.Permission), config.Rank(a.Permission)),
			strings.Compare(config.Key(a.Slug), config.Key(b.Slug)),
			strings.Compare(a.Slug, b.Slug),
		)
	})

	directIDs := map[string]int64{}
	for uk, d := range repo.Direct {
		if d.Permission == "" {
			continue
		}
		userKey := config.Key(firstNonEmpty(d.Login, uk))
		userKeys[userKey] = true
		if d.ID != 0 {
			directIDs[userKey] = d.ID
		}
	}
	for uk, m := range state.members {
		if m.Admin {
			userKeys[uk] = true
		}
	}

	declaredUsers := buildDeclaredUserSet(head, opts.Now)
	users := make([]AuditRepoUserAccess, 0, len(userKeys))
	explicitActiveMembers := 0
	for uk := range userKeys {
		eval, ok := evaluateAuditRoutes(state.routes(uk, rk, true))
		if !ok {
			continue
		}
		anyOverall = anyOverall || eval.hasOverall
		anyCustom = anyCustom || eval.hasCustom
		anyMasked = anyMasked || eval.hasMasked
		member, activeMember := state.members[uk]
		orgRole := "none"
		if activeMember {
			explicitActiveMembers++
			orgRole = "member"
			if member.Admin {
				orgRole = "admin"
			}
		}
		userID := member.ID
		if userID == 0 {
			userID = directIDs[uk]
		}
		canonicalUser := firstNonEmpty(state.logins[uk], head.Members[uk].Login, uk)
		users = append(users, AuditRepoUserAccess{
			User:                canonicalUser,
			ActiveMember:        activeMember,
			OutsideCollaborator: !activeMember,
			OrgRole:             orgRole,
			DeclaredInConfig:    declaredUsers.has(uk, userID),
			Permission:          eval.permission,
			Sources:             eval.sources,
			Uncertainties:       eval.uncertainties,
		})
	}
	slices.SortFunc(users, func(a, b AuditRepoUserAccess) int {
		if r := cmp.Compare(config.Rank(b.Permission), config.Rank(a.Permission)); r != 0 {
			return r
		}
		aExplicit := hasExplicitAccessSource(a.Sources)
		bExplicit := hasExplicitAccessSource(b.Sources)
		if aExplicit != bExplicit {
			if aExplicit {
				return -1
			}
			return 1
		}
		return cmp.Or(strings.Compare(config.Key(a.User), config.Key(b.User)), strings.Compare(a.User, b.User))
	})

	var baseAccess *AuditRepoBaseAccess
	if state.basePerm != "" {
		additional := max(totalActiveMembers-explicitActiveMembers, 0)
		var logins []string
		if !opts.CompactBaseMembers {
			logins = nonNilSlice(baseOnlyLogins)
		}
		baseAccess = &AuditRepoBaseAccess{
			Permission:        state.basePerm,
			ActiveMembers:     totalActiveMembers,
			AdditionalMembers: additional,
			AdditionalLogins:  logins,
		}
	}

	pendingRepoInvs := []AuditRepoPendingInvitation{}
	emailOnlyRepo := 0
	invitations, invitationsChecked := live.RepoInvitations[rk]
	invitationsSkippedReason := ""
	if !invitationsChecked && repo.Archived {
		invitationsSkippedReason = "archived"
	}
	for _, inv := range invitations {
		if inv.Login == "" {
			emailOnlyRepo++
		}
		if inv.Permission != "" && config.Rank(inv.Permission) < 0 {
			anyCustom = true
		}
		pendingRepoInvs = append(pendingRepoInvs, AuditRepoPendingInvitation{
			User:       inv.Login,
			EmailOnly:  inv.Login == "",
			ID:         inv.ID,
			Permission: inv.Permission,
			CreatedAt:  formatTimeRFC3339(inv.CreatedAt),
		})
	}
	slices.SortFunc(pendingRepoInvs, func(a, b AuditRepoPendingInvitation) int {
		return cmp.Or(
			cmp.Compare(config.Rank(b.Permission), config.Rank(a.Permission)),
			compareBool(a.EmailOnly, b.EmailOnly),
			strings.Compare(config.Key(a.User), config.Key(b.User)),
			strings.Compare(a.User, b.User),
			cmp.Compare(a.ID, b.ID),
		)
	})

	pendingOrgInvs := []AuditRepoPendingOrgInvitation{}
	nonAdminOrgInvites := 0
	emailOnlyOrg := 0
	for _, inv := range live.Invitations {
		if inv.Role == "billing_manager" {
			continue
		}
		if inv.Login == "" {
			emailOnlyOrg++
		}
		if inv.Role == "admin" {
			pendingOrgInvs = append(pendingOrgInvs, AuditRepoPendingOrgInvitation{
				User:       inv.Login,
				EmailOnly:  inv.Login == "",
				ID:         inv.ID,
				Role:       inv.Role,
				Permission: "admin",
				CreatedAt:  formatTimeRFC3339(inv.CreatedAt),
			})
			continue
		}
		nonAdminOrgInvites++
		if state.basePerm != "" || !state.basePermKnown {
			pendingOrgInvs = append(pendingOrgInvs, AuditRepoPendingOrgInvitation{
				User:       inv.Login,
				EmailOnly:  inv.Login == "",
				ID:         inv.ID,
				Role:       inv.Role,
				Permission: state.basePerm,
				CreatedAt:  formatTimeRFC3339(inv.CreatedAt),
			})
		}
	}
	slices.SortFunc(pendingOrgInvs, func(a, b AuditRepoPendingOrgInvitation) int {
		return cmp.Or(
			cmp.Compare(config.Rank(b.Permission), config.Rank(a.Permission)),
			compareBool(a.EmailOnly, b.EmailOnly),
			strings.Compare(config.Key(a.User), config.Key(b.User)),
			strings.Compare(a.User, b.User),
			cmp.Compare(a.ID, b.ID),
		)
	})

	rolesChecked := head.ManagesRoles()
	orgRoleSet := map[string]bool{}
	if rolesChecked {
		for _, names := range live.TeamRoles {
			for _, roleName := range names {
				orgRoleSet[roleName] = true
			}
		}
		for _, names := range live.UserRoles {
			for _, roleName := range names {
				orgRoleSet[roleName] = true
			}
		}
	}
	orgRoles := nonNilSlice(slices.Sorted(maps.Keys(orgRoleSet)))

	unknownSet := map[string]bool{"repo_visibility": true}
	notes := []string{}
	if !state.basePermKnown {
		unknownSet["org_base_permission"] = true
		notes = append(notes, "Active organisation members may also have access to this repository through organisation base permissions, which were not observed or could not be recognised.")
	}
	if !rolesChecked {
		unknownSet["org_roles_not_read"] = true
		notes = append(notes, "Organisation role assignments were not read (enabled only when org_roles or org_role is configured).")
	} else if len(orgRoles) > 0 {
		unknownSet["org_role_definitions"] = true
		notes = append(notes, fmt.Sprintf("Organisation role definitions are not read, so repository permissions from organisation roles (%s) are not expanded.", strings.Join(orgRoles, ", ")))
	}
	if !invitationsChecked {
		unknownSet["unchecked_repo_invitations"] = true
		if repo.Archived {
			notes = append(notes, fmt.Sprintf("Pending repository invitations were skipped on %s because the repository is archived.", canonicalRepo))
		} else {
			notes = append(notes, fmt.Sprintf("Pending repository invitations were not checked on %s.", canonicalRepo))
		}
	}
	if nonAdminOrgInvites > 0 && state.basePerm != "admin" {
		unknownSet["pending_org_invitation_teams"] = true
		notes = append(notes, fmt.Sprintf("Observed %s; Hayward does not read organisation invitation team assignments, so accepting them may grant team access to %s.", plural(nonAdminOrgInvites, "non-admin pending organisation invitation", "non-admin pending organisation invitations"), canonicalRepo))
	}
	emailOnlyTotal := emailOnlyOrg + emailOnlyRepo
	if emailOnlyTotal > 0 {
		unknownSet["email_only_invitations"] = true
		notes = append(notes, fmt.Sprintf("Observed %s without a GitHub login.", plural(emailOnlyTotal, "email-only invitation", "email-only invitations")))
	}
	if anyOverall {
		unknownSet["ambiguous_direct_access"] = true
		notes = append(notes, "This repository only reported overall collaborator permissions (permissionSources unavailable), so exact direct access levels could not be verified.")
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
	notes = append(notes, "Observed from visible organisation members, teams, repository collaborators, and checked invitations; secret teams invisible to this token, deploy keys, GitHub Apps, and enterprise owners are not observed.")

	return JSONRepoAuditReport{
		SchemaVersion:         JSONSchemaVersion,
		Mode:                  "audit",
		Organization:          head.Name,
		DefaultRepoPermission: displayBasePermission(live.DefaultRepoPermission),
		OK:                    true,
		RepoAudit: RepoAudit{
			Repo:                     canonicalRepo,
			Declared:                 repoDeclaredInConfig(head, live, rk),
			Archived:                 repo.Archived,
			BasePermission:           state.basePerm,
			BaseAccess:               baseAccess,
			OrgRoles:                 orgRoles,
			Teams:                    teams,
			Users:                    users,
			PendingRepoInvitations:   pendingRepoInvs,
			PendingOrgInvitations:    pendingOrgInvs,
			InvitationsChecked:       invitationsChecked,
			InvitationsSkippedReason: invitationsSkippedReason,
			EmailOnlyInvitations:     emailOnlyTotal,
			Unknowns:                 slices.Sorted(maps.Keys(unknownSet)),
			Notes:                    notes,
		},
	}, nil
}

func compareBool(a, b bool) int {
	if a == b {
		return 0
	}
	if !a && b {
		return -1
	}
	return 1
}

func WriteRepoAuditJSON(w io.Writer, report JSONRepoAuditReport) error {
	if report.BaseAccess != nil && report.BaseAccess.AdditionalLogins == nil {
		baseCopy := *report.BaseAccess
		baseCopy.AdditionalLogins = []string{}
		report.BaseAccess = &baseCopy
	}
	return encodeAuditJSON(w, report)
}

const maxCompactAuditEntries = 10

func RenderRepoAudit(w io.Writer, report JSONRepoAuditReport, opts RenderOptions) {
	c := opts.Color
	fmt.Fprintln(w, paint(c, ansiBold, fmt.Sprintf("%s: audit %s", report.Organization, report.Repo)))

	fmt.Fprintf(w, "\n%s\n", paint(c, ansiBold, "STATUS"))
	repoTags := "undeclared"
	if report.Declared {
		repoTags = "declared"
	}
	if report.Archived {
		repoTags += ", archived"
	}
	fmt.Fprintf(w, "  Repository: %s (%s)\n", report.Repo, repoTags)
	switch {
	case report.BaseAccess != nil:
		permColor := ""
		if report.BaseAccess.Permission == "admin" {
			permColor = ansiBoldRed
		}
		permText := paint(c, permColor, report.BaseAccess.Permission)
		if report.BaseAccess.AdditionalMembers > 0 {
			fmt.Fprintf(w, "  Organisation base permission: %s (%s; %d additional beyond listed users)\n", permText, plural(report.BaseAccess.ActiveMembers, "active member", "active members"), report.BaseAccess.AdditionalMembers)
		} else {
			fmt.Fprintf(w, "  Organisation base permission: %s (all %s listed below)\n", permText, plural(report.BaseAccess.ActiveMembers, "active member", "active members"))
		}
	case report.DefaultRepoPermission == "none":
		fmt.Fprintf(w, "  Organisation base permission: none\n")
	default:
		fmt.Fprintf(w, "  Organisation base permission: unknown\n")
	}
	if len(report.OrgRoles) > 0 {
		fmt.Fprintf(w, "  Organisation roles: %s\n", strings.Join(report.OrgRoles, ", "))
	}
	if !report.InvitationsChecked {
		if report.Archived {
			fmt.Fprintf(w, "  Pending repository invitations: skipped (archived)\n")
		} else {
			fmt.Fprintf(w, "  Pending repository invitations: not checked\n")
		}
	}

	if len(report.Teams) > 0 {
		fmt.Fprintf(w, "\n%s\n", paint(c, ansiBold, fmt.Sprintf("TEAMS (%d)", len(report.Teams))))
		limit := len(report.Teams)
		if !opts.All && limit > maxCompactAuditEntries {
			limit = maxCompactAuditEntries
		}
		for _, team := range report.Teams[:limit] {
			tags := []string{}
			if team.Parent != "" {
				tags = append(tags, "parent: "+team.Parent)
			}
			if team.Declared {
				tags = append(tags, "declared")
			} else {
				tags = append(tags, "undeclared")
			}
			tags = append(tags, plural(team.MemberCount, "member", "members"))
			permColor := ""
			if team.Permission == "admin" {
				permColor = ansiBoldRed
			}
			line := fmt.Sprintf("%s (%s): %s via %s", team.Slug, strings.Join(tags, ", "), paint(c, permColor, team.Permission), formatAccessSources(team.Sources))
			if len(team.Uncertainties) > 0 {
				line += " " + paint(c, ansiYellow, "["+strings.Join(team.Uncertainties, ", ")+"]")
			}
			fmt.Fprintf(w, "  %s\n", line)
		}
		if limit < len(report.Teams) {
			fmt.Fprintf(w, "  %s\n", paint(c, ansiDim, fmt.Sprintf("... %s omitted. Run with --all to list all teams.", plural(len(report.Teams)-limit, "more team", "more teams"))))
		}
	}

	usersHeader := fmt.Sprintf("USERS (%d)", len(report.Users))
	if report.BaseAccess != nil && report.BaseAccess.AdditionalMembers > 0 {
		usersHeader = fmt.Sprintf("USERS (%d; +%d via org base permission)", len(report.Users), report.BaseAccess.AdditionalMembers)
	}
	fmt.Fprintf(w, "\n%s\n", paint(c, ansiBold, usersHeader))
	if len(report.Users) == 0 && (report.BaseAccess == nil || report.BaseAccess.AdditionalMembers == 0) {
		fmt.Fprintf(w, "  %s\n", paint(c, ansiDim, "No observed user access."))
	} else {
		limit := len(report.Users)
		if !opts.All && limit > maxCompactAuditEntries {
			limit = maxCompactAuditEntries
		}
		for _, user := range report.Users[:limit] {
			roleTag := "member"
			if user.OutsideCollaborator {
				roleTag = "outside collaborator"
			} else if user.OrgRole == "admin" {
				roleTag = "org owner"
			}
			scopeTag := "undeclared"
			if user.DeclaredInConfig {
				scopeTag = "declared"
			}
			permText := user.Permission
			if len(user.Sources) == 1 && user.Sources[0].Kind == "direct_overall" {
				permText = "at most " + user.Permission
			}
			permColor := ""
			if user.Permission == "admin" {
				permColor = ansiBoldRed
			}
			line := fmt.Sprintf("%s (%s, %s): %s via %s", user.User, roleTag, scopeTag, paint(c, permColor, permText), formatAccessSources(user.Sources))
			if len(user.Uncertainties) > 0 {
				line += " " + paint(c, ansiYellow, "["+strings.Join(user.Uncertainties, ", ")+"]")
			}
			fmt.Fprintf(w, "  %s\n", line)
		}
		if limit < len(report.Users) {
			fmt.Fprintf(w, "  %s\n", paint(c, ansiDim, fmt.Sprintf("... %s omitted. Run with --all to list all users.", plural(len(report.Users)-limit, "more user", "more users"))))
		}
		if report.BaseAccess != nil && report.BaseAccess.AdditionalMembers > 0 {
			permColor := ""
			if report.BaseAccess.Permission == "admin" {
				permColor = ansiBoldRed
			}
			baseLine := fmt.Sprintf("+ %s: %s via org base permission", plural(report.BaseAccess.AdditionalMembers, "other active organisation member", "other active organisation members"), paint(c, permColor, report.BaseAccess.Permission))
			if opts.All && len(report.BaseAccess.AdditionalLogins) > 0 {
				fmt.Fprintf(w, "  %s\n", baseLine)
				for _, login := range report.BaseAccess.AdditionalLogins {
					fmt.Fprintf(w, "    %s\n", login)
				}
			} else if !opts.All {
				fmt.Fprintf(w, "  %s. %s\n", baseLine, paint(c, ansiDim, "Run with --all to list them."))
			} else {
				fmt.Fprintf(w, "  %s\n", baseLine)
			}
		}
	}

	pendingCount := len(report.PendingRepoInvitations) + len(report.PendingOrgInvitations)
	if pendingCount > 0 {
		fmt.Fprintf(w, "\n%s\n", paint(c, ansiBold, fmt.Sprintf("PENDING INVITATIONS (%d)", pendingCount)))
		for _, inv := range report.PendingRepoInvitations {
			who := inv.User
			if inv.EmailOnly {
				who = "email-only invitation"
			}
			fmt.Fprintf(w, "  %s repository: %s: %s%s\n", paint(c, ansiYellow, "~"), who, inv.Permission, formatInviteDate(inv.CreatedAt))
		}
		for _, inv := range report.PendingOrgInvitations {
			who := inv.User
			if inv.EmailOnly {
				who = "email-only invitation"
			}
			permText := inv.Permission
			if permText == "" {
				permText = "unknown"
			}
			fmt.Fprintf(w, "  %s organisation: %s (%s): %s%s\n", paint(c, ansiYellow, "~"), who, formatOrgInviteRole(inv.Role), permText, formatInviteDate(inv.CreatedAt))
		}
	}

	if len(report.Notes) > 0 {
		fmt.Fprintf(w, "\n%s\n", paint(c, ansiBold, "NOTES"))
		for _, note := range report.Notes {
			fmt.Fprintf(w, "  %s %s\n", paint(c, ansiDim, "Note:"), paint(c, ansiDim, note))
		}
	}
}
