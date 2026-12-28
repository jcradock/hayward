package access

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/jcradock/hayward/internal/config"
	"github.com/jcradock/hayward/internal/github"
)

type Op int

const (
	CreateTeam Op = iota
	UpdateTeam
	RemoveMember
	ConvertMember
	SetMemberRole
	Invite
	SetTeamMember
	RemoveTeamMember
	AddTeamRole
	RemoveTeamRole
	AddUserRole
	RemoveUserRole
	SetTeamRepo
	RemoveTeamRepo
	SetCollaborator
	RemoveCollaborator
	CancelRepoInvitation
	DeleteTeam
)

type Change struct {
	Op           Op
	Text         string
	Removal      bool
	Team         string
	User         string
	UserID       int64
	Repo         string
	Permission   string
	Teams        []string
	InvitationID int64
	Settings     config.Team
	preserve     bool
	depth        int
	requires     []string
}

type BuildOptions struct {
	OnlyInvites bool
}

type Finding struct {
	Kind string
	Text string
}

type Plan struct {
	Org             string
	Scope           PlanScope
	Changes         []Change
	EffectiveAccess EffectiveAccess
	Waiting         []string
	Undeclared      []Finding
	Renamed         []string
	Blocked         []string
	renames         []renameRecord
	waiting         []waitingRecord
	userIDs         map[string]int64
}

func (p *Plan) Removals() int {
	count := 0
	for _, change := range p.Changes {
		if change.Removal {
			count++
		}
	}
	return count
}

func (p *Plan) AdminExposures() int {
	if p == nil {
		return 0
	}
	return p.EffectiveAccess.Summary.AdminExposures + p.EffectiveAccess.Summary.PossibleAdminPaths
}

type builder struct {
	head         *config.Org
	live         *github.Live
	plan         *Plan
	users        map[string]string
	conflicted   map[string]bool
	blockedTeams map[string]bool
	known        map[string]bool
	missing      []string
	held         map[string]bool
	leaving      map[string]bool
	converted    map[string]bool
	managedRepos map[string]config.Repo
	seats        int
	limited      bool
	onlyInvites  bool
	orderEdges   [][2]int
}

func Build(head *config.Org, live *github.Live) *Plan {
	return BuildWithOptions(head, live, BuildOptions{})
}

func BuildWithOptions(head *config.Org, live *github.Live, opts BuildOptions) *Plan {
	b := &builder{
		head: head, live: live,
		plan: &Plan{
			Org: head.Name,
			Scope: PlanScope{
				Members:      head.Management.Members,
				Teams:        head.Management.Teams,
				Repositories: head.Management.Repositories,
				OnlyInvites:  opts.OnlyInvites,
			},
		},
		users:        map[string]string{},
		known:        map[string]bool{},
		missing:      slices.Sorted(maps.Keys(live.MissingUsers)),
		held:         map[string]bool{},
		leaving:      map[string]bool{},
		converted:    map[string]bool{},
		managedRepos: map[string]config.Repo{},
		seats:        live.Seats - live.FilledSeats,
		limited:      live.Seats > 0,
		onlyInvites:  opts.OnlyInvites,
	}

	if head.Management.Members != config.Unmanaged {
		b.members()
	}
	if !b.onlyInvites {
		if head.Management.Teams != config.Unmanaged {
			b.teams()
		}
		b.roles()
		if head.Management.Repositories != config.Unmanaged {
			b.repos()
		}
		if len(b.plan.Changes) > 1 {
			b.linkDependencies()
		}
	}

	b.orderChanges()
	slices.Sort(b.plan.Waiting)
	slices.Sort(b.plan.Renamed)
	slices.Sort(b.plan.Blocked)
	slices.SortFunc(b.plan.Undeclared, func(x, y Finding) int {
		return cmp.Or(strings.Compare(x.Kind, y.Kind), strings.Compare(x.Text, y.Text))
	})
	b.plan.EffectiveAccess = projectEffectiveAccess(b.live, b.plan.Changes)
	b.recordScopeRepoModes()
	b.recordEffectiveUserIDs()
	return b.plan
}

func (b *builder) recordScopeRepoModes() {
	if b.head.Management.Repositories == config.Unmanaged || len(b.head.Repos) == 0 {
		return
	}
	for _, key := range slices.Sorted(maps.Keys(b.head.Repos)) {
		repo := b.head.Repos[key]
		if repo.Management != "" {
			b.plan.Scope.RepoModes = append(b.plan.Scope.RepoModes, RepoModeScope{
				Repo: b.repo(key),
				Mode: repo.Management,
			})
		}
	}
}

func (b *builder) recordEffectiveUserIDs() {
	if len(b.plan.EffectiveAccess.Changes) == 0 {
		return
	}
	ids := map[string]int64{}
	for _, ch := range b.plan.EffectiveAccess.Changes {
		uk := config.Key(ch.User)
		if _, ok := ids[uk]; ok {
			continue
		}
		if id := b.lookupUserID(uk, config.Key(ch.Repo)); id != 0 {
			ids[uk] = id
		}
	}
	if len(ids) > 0 {
		b.plan.userIDs = ids
	}
}

func (b *builder) lookupUserID(userKey, repoKey string) int64 {
	if m, ok := b.live.Members[userKey]; ok && m.ID != 0 {
		return m.ID
	}
	if id := b.live.UserIDs[userKey]; id != 0 {
		return id
	}
	if repoKey != "" {
		if r := b.live.Repos[repoKey]; r != nil {
			if d, ok := r.Direct[userKey]; ok && d.ID != 0 {
				return d.ID
			}
		}
	}
	return 0
}

func (b *builder) hold(login string) bool {
	key := config.Key(login)
	if len(b.missing) == 0 || b.known[key] {
		return false
	}
	if !b.held[key] {
		b.held[key] = true
		b.blocked("%s is undeclared but may be a renamed user, so nothing is removed from them until these logins are fixed: %s", login, strings.Join(b.missing, ", "))
	}
	return true
}

func (b *builder) change(c Change, format string, args ...any) {
	c.Text = fmt.Sprintf(format, args...)
	b.plan.Changes = append(b.plan.Changes, c)
}

func (b *builder) undeclared(kind, format string, args ...any) {
	b.plan.Undeclared = append(b.plan.Undeclared, Finding{kind, fmt.Sprintf(format, args...)})
}

func (b *builder) blocked(format string, args ...any) {
	b.plan.Blocked = append(b.plan.Blocked, fmt.Sprintf(format, args...))
}

func (b *builder) user(login string) string {
	if current, renamed := b.users[config.Key(login)]; renamed {
		return current
	}
	return config.Key(login)
}

func (b *builder) members() {
	byID := map[int64]string{}
	for key, member := range b.live.Members {
		if member.ID != 0 {
			byID[member.ID] = key
		}
	}
	declared := map[string]config.Member{}
	conflicted := map[string]bool{}
	b.conflicted = conflicted
	for _, key := range slices.Sorted(maps.Keys(b.head.Members)) {
		member := b.head.Members[key]
		if current, exists := byID[member.ID]; member.ID != 0 && exists && current != key {
			if _, both := b.head.Members[current]; both {
				b.blocked("user %s was renamed to %s, which is also declared", member.Login, b.live.Members[current].Login)
				conflicted[current] = true
				conflicted[key] = true
				delete(declared, current)
				b.known[current] = true
				continue
			}
			b.users[key] = current
			b.plan.Renamed = append(b.plan.Renamed, fmt.Sprintf("user %s is now %s", member.Login, b.live.Members[current].Login))
			b.plan.renames = append(b.plan.renames, renameRecord{Kind: "user", From: key, To: current})
		}
		target := b.user(member.Login)
		if conflicted[target] {
			continue
		}
		declared[target] = member
		b.known[target] = true
	}
	pending := map[string]github.Invitation{}
	protectOwners := false
	guests := map[string]bool{}
	if !b.onlyInvites {
		for _, repo := range b.head.Repos {
			for key := range repo.Collaborators {
				target := b.user(key)
				if conflicted[key] || conflicted[target] {
					continue
				}
				b.known[target] = true
				guests[target] = true
			}
		}
	}
	for _, invitation := range b.live.Invitations {
		key := config.Key(invitation.Login)
		if invitation.Login == "" {
			b.undeclared("email-only invitations", "invitation %d, sent %s", invitation.ID, invitation.CreatedAt.Format("2 Jan"))
			continue
		}
		if _, wanted := declared[key]; wanted {
			pending[key] = invitation
			continue
		}
		if b.onlyInvites {
			continue
		}
		if !b.hold(invitation.Login) {
			b.leaving[key] = true
			b.seats++
			b.change(Change{Op: RemoveMember, User: invitation.Login, Removal: true}, "cancel the invitation for %s", invitation.Login)
		}
	}
	if !b.onlyInvites {
		// Only active organisation members who remain admin or are eligible to be
		// promoted count toward surviving owners. Pending invitations, new invites,
		// missing accounts and identity mismatches are never active owners.
		liveOwners := 0
		projectedOwners := 0
		for key, member := range b.live.Members {
			if member.Admin {
				liveOwners++
			}
			if conflicted[key] {
				if member.Admin {
					projectedOwners++
				}
				continue
			}
			if want, wanted := declared[key]; wanted {
				if want.ID != 0 && want.ID != member.ID {
					if member.Admin {
						projectedOwners++
					}
					continue
				}
				if want.Admin && (member.Admin || member.ID > 0) {
					projectedOwners++
				}
				continue
			}
			if !guests[key] && len(b.missing) > 0 && !b.known[key] && member.Admin {
				projectedOwners++
			}
		}
		protectOwners = liveOwners > 0 && projectedOwners == 0
		for _, key := range slices.Sorted(maps.Keys(b.live.Members)) {
			member := b.live.Members[key]
			if conflicted[key] {
				continue
			}
			if _, wanted := declared[key]; wanted {
				continue
			}
			if guests[key] {
				if protectOwners && member.Admin {
					b.blocked("cannot convert %s to an outside collaborator: no active organisation owner would remain", member.Login)
					continue
				}
				b.converted[key] = true
				b.change(Change{Op: ConvertMember, User: member.Login, UserID: member.ID, Removal: true}, "make %s an outside collaborator instead of a member", member.Login)
				continue
			}
			if !b.hold(member.Login) {
				if protectOwners && member.Admin {
					b.blocked("cannot remove %s from the organisation: no active organisation owner would remain", member.Login)
					continue
				}
				b.leaving[key] = true
				b.seats++
				b.change(Change{Op: RemoveMember, User: member.Login, UserID: member.ID, Removal: true}, "remove %s from the organisation", member.Login)
			}
		}
	}
	for _, key := range slices.Sorted(maps.Keys(declared)) {
		member := declared[key]
		if current, active := b.live.Members[key]; active {
			if member.ID != 0 && member.ID != current.ID {
				conflicted[key] = true
				b.blocked("login %s has a different id", member.Login)
				continue
			}
			if !b.onlyInvites && current.Admin != member.Admin {
				if protectOwners && current.Admin && !member.Admin {
					b.blocked("cannot demote %s to a member: no active organisation owner would remain", current.Login)
					continue
				}
				b.change(Change{
					Op:         SetMemberRole,
					User:       current.Login,
					UserID:     current.ID,
					Permission: orgRole(member.Admin),
					Removal:    current.Admin && !member.Admin,
				}, "make %s %s (was %s)", current.Login, role(member.Admin), role(current.Admin))
			}
			continue
		}
		if invitation, waiting := pending[key]; waiting {
			if invitation.Role != inviteRole(member.Admin) {
				b.blocked("pending invitation for %s has role %s, but declared %s", member.Login, invitation.Role, orgRole(member.Admin))
				continue
			}
			b.plan.Waiting = append(b.plan.Waiting, fmt.Sprintf("%s has not accepted the invitation sent %s", member.Login, invitation.CreatedAt.Format("2 Jan")))
			b.plan.waiting = append(b.plan.waiting, waitingRecord{Kind: "org", User: key, Permission: invitation.Role})
			continue
		}
		if b.live.MissingUsers[key] {
			b.blocked("user %s does not exist on GitHub, probably renamed or deleted", member.Login)
			continue
		}
		if member.ID != 0 && member.ID != b.live.UserIDs[key] {
			conflicted[key] = true
			b.blocked("login %s now belongs to a different account than id %d", member.Login, member.ID)
			continue
		}
		if b.live.UserIDs[key] == 0 {
			b.blocked("user %s could not be resolved to a GitHub account id", member.Login)
			continue
		}
		var teams, missingTeams []string
		for _, slug := range slices.Sorted(maps.Keys(b.head.Teams)) {
			if !slices.ContainsFunc(slices.Concat(b.head.Teams[slug].Members, b.head.Teams[slug].Maintainers), func(login string) bool { return b.user(login) == key }) {
				continue
			}
			if b.onlyInvites {
				if _, exists := b.live.Teams[slug]; !exists {
					missingTeams = append(missingTeams, slug)
					continue
				}
			}
			teams = append(teams, slug)
		}
		if len(missingTeams) == 1 {
			b.blocked("cannot invite %s with --only-invites: team %s does not exist on GitHub yet (create it without --only-invites first)", member.Login, missingTeams[0])
			continue
		}
		if len(missingTeams) > 1 {
			b.blocked("cannot invite %s with --only-invites: teams %s do not exist on GitHub yet (create them without --only-invites first)", member.Login, strings.Join(missingTeams, ", "))
			continue
		}
		if !b.takeSeat() {
			b.blocked("no seat left to invite %s", member.Login)
			continue
		}
		b.change(Change{Op: Invite, User: member.Login, UserID: b.live.UserIDs[key], Permission: inviteRole(member.Admin), Teams: teams}, "invite %s as %s%s", member.Login, role(member.Admin), into(teams))
	}
}

func (b *builder) takeSeat() bool {
	if !b.limited {
		return true
	}
	if b.seats <= 0 {
		return false
	}
	b.seats--
	return true
}

func (b *builder) teams() {
	desired := b.head.Teams
	for slug, team := range desired {
		current, exists := b.live.Teams[slug]
		if team.Notifications == "" {
			team.Notifications = "notifications_enabled"
		}
		if team.Privacy == "" {
			team.Privacy = "closed"
		}
		depth, valid := b.validateTeamHierarchy(slug, team)
		if !valid {
			if b.blockedTeams == nil {
				b.blockedTeams = map[string]bool{}
			}
			b.blockedTeams[slug] = true
			continue
		}
		team.Depth = depth
		if !exists {
			b.change(Change{Op: CreateTeam, Team: slug, Settings: team}, "create team %s", slug)
			current = &github.Team{}
		} else if fields := teamDifferences(team, current); len(fields) > 0 {
			b.change(Change{
				Op:       UpdateTeam,
				Team:     slug,
				Settings: team,
				Removal:  b.losesTeamParent(current.Parent, team.Parent),
			}, "update team %s: %s", slug, strings.Join(fields, ", "))
		}
		b.teamMembers(slug, team, current)
	}
	for slug := range b.live.Teams {
		if _, wanted := desired[slug]; wanted {
			continue
		}
		if b.head.Management.Teams == config.Partial {
			b.undeclared("undeclared teams", "team %s", slug)
			continue
		}
		b.change(Change{Op: DeleteTeam, Team: slug, Removal: true}, "delete team %s", slug)
	}
}

func (b *builder) validateTeamHierarchy(slug string, team config.Team) (int, bool) {
	if b.head.Management.Teams != config.Partial {
		if _, ok := b.head.Teams[team.Parent]; team.Parent != "" && !ok {
			b.blocked("team %s: parent team %s is not declared", slug, team.Parent)
			return 0, false
		}
		return team.Depth, true
	}
	if team.Privacy == "secret" {
		valid := true
		for child, live := range b.live.Teams {
			if live.Parent == slug && b.targetParent(child) == slug {
				b.blocked("team %s: cannot be secret while child team %s has it as parent", slug, child)
				valid = false
			}
		}
		return 0, valid
	}
	depth := 0
	seen := map[string]bool{slug: true}
	for parent := team.Parent; parent != ""; parent = b.targetParent(parent) {
		if seen[parent] {
			b.blocked("team %s: parent %s creates a cycle in the team hierarchy", slug, team.Parent)
			return 0, false
		}
		seen[parent] = true
		depth++
		if _, declared := b.head.Teams[parent]; declared {
			continue
		}
		live := b.live.Teams[parent]
		if live == nil {
			b.blocked("team %s: parent team %s does not exist", slug, parent)
			return 0, false
		}
		if !live.Closed {
			b.blocked("team %s: parent team %s is secret", slug, parent)
			return 0, false
		}
	}
	return depth, true
}

func teamDifferences(want config.Team, have *github.Team) []string {
	var fields []string
	if want.Name != have.Name {
		fields = append(fields, fmt.Sprintf("name %q to %q", have.Name, want.Name))
	}
	if have.Closed != (want.Privacy != "secret") {
		fields = append(fields, "privacy to "+want.Privacy)
	}
	if want.Description != have.Description {
		fields = append(fields, "description")
	}
	if want.Notifications != have.Notifications {
		fields = append(fields, want.Notifications)
	}
	if have.Parent != want.Parent {
		if want.Parent == "" {
			fields = append(fields, "remove parent")
		} else {
			fields = append(fields, "parent to "+want.Parent)
		}
	}
	return fields
}

func (b *builder) teamMembers(slug string, team config.Team, current *github.Team) {
	wanted := map[string]bool{}
	for _, login := range slices.Concat(team.Members, team.Maintainers) {
		key := b.user(login)
		wanted[key] = true
		member, active := b.live.Members[key]
		if !active {
			if _, declared := b.head.Members[config.Key(login)]; !declared {
				b.blocked("team %s: %s is not an organisation member", slug, login)
			}
			continue
		}
		role := "member"
		if slices.Contains(team.Maintainers, login) {
			role = "maintainer"
		}
		have, exists := current.Members[key]
		if !exists {
			b.change(Change{Op: SetTeamMember, Team: slug, User: member.Login, UserID: member.ID, Permission: role}, "add %s to team %s", member.Login, slug)
		} else if have.Maintainer != (role == "maintainer") {
			b.change(Change{
				Op:         SetTeamMember,
				Team:       slug,
				User:       member.Login,
				UserID:     member.ID,
				Permission: role,
				Removal:    have.Maintainer && role != "maintainer",
			}, "make %s a %s of team %s", member.Login, role, slug)
		}
	}
	for key, member := range current.Members {
		if wanted[key] || b.leaving[key] || b.converted[key] || b.hold(member.Login) {
			continue
		}
		b.change(Change{Op: RemoveTeamMember, Team: slug, User: member.Login, UserID: b.live.Members[key].ID, Removal: true}, "remove %s from team %s", member.Login, slug)
	}
}

func (b *builder) roles() {
	for slug, team := range b.head.Teams {
		if b.blockedTeams[slug] && b.live.Teams[slug] == nil {
			continue
		}
		have := b.live.TeamRoles[slug]
		want := team.OrgRoles
		if team.OrgRole != "" {
			want = []string{team.OrgRole}
		}
		if want == nil {
			continue
		}
		for _, name := range want {
			if slices.Contains(have, name) {
				continue
			}
			if _, exists := b.live.RoleIDs[name]; !exists {
				b.blocked("team %s: organisation role %s does not exist", slug, name)
				continue
			}
			b.change(Change{Op: AddTeamRole, Team: slug, Permission: name}, "give team %s the organisation role %s", slug, name)
		}
		for _, name := range have {
			if slices.Contains(want, name) {
				continue
			}
			b.change(Change{Op: RemoveTeamRole, Team: slug, Permission: name, Removal: true}, "take the organisation role %s from team %s", name, slug)
		}
	}
	if b.head.Management.Members != config.Authoritative {
		return
	}
	desired := map[string][]string{}
	for _, m := range b.head.Members {
		key := b.user(m.Login)
		desired[key] = m.OrgRoles
		current, active := b.live.Members[key]
		for _, name := range m.OrgRoles {
			if _, exists := b.live.RoleIDs[name]; !exists {
				b.blocked("user %s: organisation role %s does not exist", m.Login, name)
				continue
			}
			if active && !slices.Contains(b.live.UserRoles[current.Login], name) {
				b.change(Change{Op: AddUserRole, User: current.Login, UserID: current.ID, Permission: name}, "give user %s the organisation role %s", current.Login, name)
			}
		}
	}
	for login, names := range b.live.UserRoles {
		if b.leaving[config.Key(login)] || b.converted[config.Key(login)] || desired[config.Key(login)] == nil {
			continue
		}
		for _, name := range names {
			if slices.Contains(desired[config.Key(login)], name) {
				continue
			}
			if !b.hold(login) {
				b.change(Change{Op: RemoveUserRole, User: login, UserID: b.live.Members[config.Key(login)].ID, Permission: name, Removal: true}, "take the organisation role %s from user %s", name, login)
			}
		}
	}
}

func (b *builder) repo(key string) string {
	if current := b.live.RepoAliases[key]; current != "" {
		return current
	}
	return key
}

func (b *builder) repos() {
	head := map[string]config.Repo{}
	for _, key := range slices.Sorted(maps.Keys(b.head.Repos)) {
		repo, current := b.head.Repos[key], b.repo(key)
		live, exists := b.live.Repos[current]
		if !exists {
			b.blocked("repository %s does not exist", repo.Name)
			continue
		}
		if previous, duplicate := head[current]; duplicate {
			b.blocked("repositories %s and %s both refer to %s", previous.Name, repo.Name, live.Name)
			continue
		}
		if current != key {
			if _, both := b.head.Repos[current]; both {
				b.blocked("repository %s was renamed to %s, which is also declared", repo.Name, live.Name)
				continue
			}
			b.plan.Renamed = append(b.plan.Renamed, fmt.Sprintf("repository %s is now %s", repo.Name, live.Name))
			b.plan.renames = append(b.plan.renames, renameRecord{Kind: "repo", From: key, To: current})
		}
		head[current] = repo
	}
	for _, key := range slices.Sorted(maps.Keys(b.live.Repos)) {
		live := b.live.Repos[key]
		repo, wanted := head[key]
		if wanted && b.head.RepoManagement(repo) == config.Unmanaged {
			continue
		}
		if wanted && !live.Archived {
			b.managedRepos[key] = repo
		}
		start := len(b.plan.Changes)
		b.repoTeams(key, live, repo, wanted)
		b.repoCollaborators(key, live, repo, wanted)
		if count := len(b.plan.Changes) - start; live.Archived && count > 0 {
			b.plan.Changes = b.plan.Changes[:start]
			b.blocked("repository %s is archived, so %d access changes cannot be made", live.Name, count)
		}
	}
}

func (b *builder) repoTeams(key string, live *github.Repo, head config.Repo, managed bool) {
	for team, want := range head.Teams {
		if _, exists := b.live.Teams[team]; !exists {
			if b.blockedTeams[team] {
				continue
			}
			if _, declared := b.head.Teams[team]; !declared {
				b.blocked("repository %s: missing team %s", live.Name, team)
				continue
			}
		}
		have, inherited := b.teamAccess(team, key)
		if have != "" {
			if have != inherited {
				if have == want {
					continue
				}
			} else {
				targetInh := b.targetInherited(team, key, live, head)
				if permCovers(targetInh, want) && (have == want || config.Rank(want) < config.Rank(have)) {
					continue
				}
			}
		}
		b.change(Change{
			Op:         SetTeamRepo,
			Team:       team,
			Repo:       live.Name,
			Permission: want,
			Removal:    isPermissionDowngrade(have, want),
			depth:      b.liveTeamDepth(team),
		}, "give team %s %s on %s%s", team, want, live.Name, wasOther(have, want))
	}
	for slug := range b.live.Teams {
		have, inherited := b.teamAccess(slug, key)
		_, wanted := head.Teams[slug]
		_, declared := b.head.Teams[slug]
		if have == "" || wanted || have == inherited {
			continue
		}
		if !declared && b.head.Management.Teams == config.Authoritative {
			continue
		}
		if b.head.RepoManagement(head) == config.Partial {
			if !managed {
				b.undeclared("team access on undeclared repositories", "%s: team %s has %s", live.Name, slug, have)
				continue
			}
			if !head.RevokedTeams[slug] {
				b.undeclared("team access", "%s: team %s has %s", live.Name, slug, have)
				continue
			}
		} else if !declared && !managed {
			continue
		} else if live.Archived {
			b.undeclared("team access", "%s: team %s has %s", live.Name, slug, have)
			continue
		}
		b.change(Change{Op: RemoveTeamRepo, Team: slug, Repo: live.Name, Removal: true}, "take %s on %s from team %s", have, live.Name, slug)
	}
}

func (b *builder) teamAccess(slug, repo string) (have, inherited string) {
	team, exists := b.live.Teams[slug]
	if !exists {
		return "", ""
	}
	return team.Repos[repo], b.liveInherited(slug, repo)
}

func (b *builder) liveInherited(slug, repo string) string {
	return liveInherited(b.live, slug, repo)
}

func liveInherited(live *github.Live, slug, repo string) string {
	team, exists := live.Teams[slug]
	if !exists || team == nil {
		return ""
	}
	best := ""
	seen := map[string]bool{slug: true}
	for cur := team.Parent; cur != "" && !seen[cur]; {
		seen[cur] = true
		parent, ok := live.Teams[cur]
		if !ok || parent == nil {
			break
		}
		best = maxPerm(best, parent.Repos[repo])
		cur = parent.Parent
	}
	return best
}

func (b *builder) liveTeamEffective(slug, repo string) string {
	have, inh := b.teamAccess(slug, repo)
	return maxPerm(have, inh)
}

func (b *builder) liveTeamDepth(slug string) int {
	team, exists := b.live.Teams[slug]
	if !exists {
		return 0
	}
	depth := 0
	seen := map[string]bool{slug: true}
	for cur := team.Parent; cur != "" && !seen[cur]; {
		seen[cur] = true
		parent, ok := b.live.Teams[cur]
		if !ok {
			break
		}
		depth++
		cur = parent.Parent
	}
	return depth
}

func (b *builder) targetParent(slug string) string {
	if b.head.Management.Teams != config.Unmanaged {
		if team, ok := b.head.Teams[slug]; ok {
			return team.Parent
		}
		if b.head.Management.Teams == config.Authoritative {
			return ""
		}
	}
	if team, ok := b.live.Teams[slug]; ok {
		return team.Parent
	}
	return ""
}

func (b *builder) targetTeamDirect(slug, repoKey string, live *github.Repo, head config.Repo) string {
	if want, wanted := head.Teams[slug]; wanted {
		if _, exists := b.live.Teams[slug]; !exists {
			if _, declared := b.head.Teams[slug]; !declared {
				return ""
			}
		}
		return want
	}
	if live.Archived || (b.head.RepoManagement(head) == config.Partial && !head.RevokedTeams[slug]) {
		have, inh := b.teamAccess(slug, repoKey)
		if have != inh {
			return have
		}
	}
	return ""
}

func (b *builder) targetInherited(slug, repoKey string, live *github.Repo, head config.Repo) string {
	best := ""
	seen := map[string]bool{slug: true}
	for cur := b.targetParent(slug); cur != "" && !seen[cur]; {
		seen[cur] = true
		best = maxPerm(best, b.targetTeamDirect(cur, repoKey, live, head))
		cur = b.targetParent(cur)
	}
	return best
}

func (b *builder) convertedTeamAccess(userKey, repoKey string) string {
	best := ""
	for slug, team := range b.live.Teams {
		if _, member := team.Members[userKey]; member {
			best = maxPerm(best, b.liveTeamEffective(slug, repoKey))
		}
	}
	return best
}

func maxPerm(a, b string) string {
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	if config.Rank(b) > config.Rank(a) {
		return b
	}
	return a
}

func permCovers(have, want string) bool {
	if have == "" {
		return false
	}
	if have == want {
		return true
	}
	haveRank, wantRank := config.Rank(have), config.Rank(want)
	return haveRank >= 0 && wantRank >= 0 && haveRank >= wantRank
}

func activePermChanged(have, retained, want string) (current string, changed bool) {
	if retained == "" {
		return have, have != want
	}
	if (config.Rank(have) < 0 || config.Rank(retained) < 0) && have != retained {
		if config.Rank(have) < 0 {
			return have, true
		}
		return retained, true
	}
	current = maxPerm(have, retained)
	return current, current != want
}

func (b *builder) resolveRepoCollaborators(repo *config.Repo) bool {
	grants := make(map[string]config.Collaborator, len(repo.Collaborators))
	revoked := make(map[string]bool, len(repo.RevokedCollaborators))
	for _, login := range slices.Sorted(maps.Keys(repo.Collaborators)) {
		grant := repo.Collaborators[login]
		if b.conflicted[login] {
			return false
		}
		target := b.user(login)
		if _, duplicate := grants[target]; duplicate {
			b.blocked("repository %s: conflicting collaborator aliases for renamed user %s", repo.Name, target)
			return false
		}
		if target != login {
			grant.Login = b.live.Members[target].Login
		}
		grants[target] = grant
	}
	for _, login := range slices.Sorted(maps.Keys(repo.RevokedCollaborators)) {
		if b.conflicted[login] {
			return false
		}
		target := b.user(login)
		if _, granted := grants[target]; granted || revoked[target] {
			b.blocked("repository %s: conflicting collaborator aliases for renamed user %s", repo.Name, target)
			return false
		}
		revoked[target] = true
	}
	repo.Collaborators, repo.RevokedCollaborators = grants, revoked
	return true
}

func (b *builder) repoCollaborators(key string, live *github.Repo, head config.Repo, managed bool) {
	invited := map[string]github.RepoInvitation{}
	for _, invitation := range b.live.RepoInvitations[key] {
		if invitation.Login == "" {
			b.undeclared("email-only invitations", "invitation %d to %s, sent %s", invitation.ID, live.Name, invitation.CreatedAt.Format("2 Jan"))
			continue
		}
		invited[config.Key(invitation.Login)] = invitation
	}
	partial := b.head.RepoManagement(head) == config.Partial
	if managed && (len(b.users) > 0 || len(b.conflicted) > 0) && !b.resolveRepoCollaborators(&head) {
		return
	}
	revoked := head.RevokedCollaborators
	for login, want := range head.Collaborators {
		have, active := live.Direct[login]
		if active && have.Overall {
			continue
		}
		retained := ""
		if b.converted[login] {
			retained = b.convertedTeamAccess(login, key)
		}
		if active {
			current, changed := activePermChanged(have.Permission, retained, want.Permission)
			if !changed {
				continue
			}
			b.change(Change{
				Op:         SetCollaborator,
				User:       want.Login,
				UserID:     b.lookupUserID(login, key),
				Repo:       live.Name,
				Permission: want.Permission,
				Removal:    isPermissionDowngrade(current, want.Permission),
			}, "give collaborator %s %s on %s%s", want.Login, want.Permission, live.Name, wasOther(current, want.Permission))
			continue
		}
		if invitation, waiting := invited[login]; waiting {
			if invitation.Permission != want.Permission {
				b.blocked("pending invitation for %s on %s has %s, but declared %s", want.Login, live.Name, invitation.Permission, want.Permission)
				continue
			}
			if !b.converted[login] || retained == "" || permCovers(want.Permission, retained) {
				b.plan.Waiting = append(b.plan.Waiting, fmt.Sprintf("%s has not accepted access to %s, sent %s", want.Login, live.Name, invitation.CreatedAt.Format("2 Jan")))
				b.plan.waiting = append(b.plan.waiting, waitingRecord{Kind: "repo", User: login, Repo: key, Permission: invitation.Permission})
				continue
			}
		}
		if !b.converted[login] && b.live.MissingUsers[login] {
			b.blocked("collaborator %s on %s does not exist on GitHub, probably renamed or deleted", want.Login, live.Name)
			continue
		}
		b.change(Change{
			Op:         SetCollaborator,
			User:       want.Login,
			UserID:     b.lookupUserID(login, key),
			Repo:       live.Name,
			Permission: want.Permission,
			Removal:    retained != "" && isPermissionDowngrade(retained, want.Permission),
		}, "give collaborator %s %s on %s%s", want.Login, want.Permission, live.Name, wasOther(retained, want.Permission))
	}
	for login, have := range live.Direct {
		_, wanted := head.Collaborators[login]
		if managed && have.Overall && (!partial || wanted || revoked[login]) {
			b.blocked("repository %s: cannot verify direct access for %s (classic tokens require admin:org)", live.Name, have.Login)
			continue
		}
		if wanted || b.leaving[login] {
			continue
		}
		text := have.Permission
		if have.Overall {
			text = "at most " + have.Permission
		} else if b.converted[login] {
			if retained := b.convertedTeamAccess(login, key); retained != "" {
				text = maxPerm(have.Permission, retained)
			}
		}
		switch {
		case !managed:
			b.undeclared("direct access on undeclared repositories", "%s: %s has %s", live.Name, have.Login, text)
		case (partial || live.Archived) && !revoked[login]:
			b.undeclared("direct access", "%s: %s has %s", live.Name, have.Login, text)
		case revoked[login] || !b.hold(have.Login):
			b.change(Change{Op: RemoveCollaborator, User: have.Login, UserID: b.lookupUserID(login, key), Repo: live.Name, Removal: true}, "take direct access to %s from %s, who has %s", live.Name, have.Login, text)
		}
	}
	for login := range b.converted {
		if _, wanted := head.Collaborators[login]; wanted {
			continue
		}
		if _, alreadyDirect := live.Direct[login]; alreadyDirect {
			continue
		}
		retained := b.convertedTeamAccess(login, key)
		if retained == "" {
			continue
		}
		memberLogin := b.live.Members[login].Login
		switch {
		case !managed:
			b.undeclared("direct access on undeclared repositories", "%s: %s would retain %s after conversion", live.Name, memberLogin, retained)
		case partial && !revoked[login]:
			b.undeclared("direct access", "%s: %s would retain %s after conversion", live.Name, memberLogin, retained)
		case revoked[login] || !b.hold(memberLogin):
			b.change(Change{Op: RemoveCollaborator, User: memberLogin, UserID: b.live.Members[login].ID, Repo: live.Name, Removal: true}, "take direct access to %s from %s, retained from team access (%s)", live.Name, memberLogin, retained)
		}
	}
	for login, invitation := range invited {
		if _, wanted := head.Collaborators[login]; wanted {
			continue
		}
		switch {
		case !managed:
			b.undeclared("invitations to undeclared repositories", "%s: %s is invited with %s", live.Name, invitation.Login, invitation.Permission)
		case partial && !revoked[login]:
			b.undeclared("repository invitations", "%s: %s is invited with %s", live.Name, invitation.Login, invitation.Permission)
		case revoked[login] || !b.hold(invitation.Login):
			b.change(Change{Op: CancelRepoInvitation, User: invitation.Login, Repo: live.Name, InvitationID: invitation.ID, Removal: true}, "cancel the invitation for %s to %s", invitation.Login, live.Name)
		}
	}
}

func changeKey(c Change) string {
	switch c.Op {
	case CreateTeam:
		return "create_team:" + c.Team
	case UpdateTeam:
		return "update_team:" + c.Team
	case RemoveMember:
		return "remove_member:" + config.Key(c.User)
	case ConvertMember:
		return "convert_member:" + config.Key(c.User)
	case SetMemberRole:
		return "set_member_role:" + config.Key(c.User)
	case Invite:
		return "invite:" + config.Key(c.User)
	case SetTeamMember:
		return "set_team_member:" + c.Team + ":" + config.Key(c.User)
	case RemoveTeamMember:
		return "remove_team_member:" + c.Team + ":" + config.Key(c.User)
	case AddTeamRole:
		return "add_team_role:" + c.Team + ":" + c.Permission
	case RemoveTeamRole:
		return "remove_team_role:" + c.Team + ":" + c.Permission
	case AddUserRole:
		return "add_user_role:" + config.Key(c.User) + ":" + c.Permission
	case RemoveUserRole:
		return "remove_user_role:" + config.Key(c.User) + ":" + c.Permission
	case SetTeamRepo:
		return "set_team_repo:" + c.Team + ":" + config.Key(c.Repo)
	case RemoveTeamRepo:
		return "remove_team_repo:" + c.Team + ":" + config.Key(c.Repo)
	case SetCollaborator:
		return "set_collaborator:" + config.Key(c.Repo) + ":" + config.Key(c.User)
	case RemoveCollaborator:
		return "remove_collaborator:" + config.Key(c.Repo) + ":" + config.Key(c.User)
	case CancelRepoInvitation:
		return fmt.Sprintf("cancel_repo_invitation:%s:%d", config.Key(c.Repo), c.InvitationID)
	case DeleteTeam:
		return "delete_team:" + c.Team
	default:
		return ""
	}
}

func addRequirement(c *Change, req string) {
	if req == "" || req == changeKey(*c) || slices.Contains(c.requires, req) {
		return
	}
	c.requires = append(c.requires, req)
}

func (b *builder) addOrderEdge(from, to int) {
	if from < 0 || to < 0 || from == to {
		return
	}
	b.orderEdges = append(b.orderEdges, [2]int{from, to})
}

func (b *builder) requireChange(prereqIdx, depIdx int) {
	if prereqIdx < 0 || depIdx < 0 || prereqIdx == depIdx {
		return
	}
	addRequirement(&b.plan.Changes[depIdx], changeKey(b.plan.Changes[prereqIdx]))
	b.addOrderEdge(prereqIdx, depIdx)
}

func (b *builder) liveAncestors(slug string) map[string]bool {
	ancs := map[string]bool{}
	seen := map[string]bool{slug: true}
	t := b.live.Teams[slug]
	if t == nil {
		return ancs
	}
	for cur := t.Parent; cur != "" && !seen[cur]; {
		seen[cur] = true
		ancs[cur] = true
		p := b.live.Teams[cur]
		if p == nil {
			break
		}
		cur = p.Parent
	}
	return ancs
}

func (b *builder) targetAncestors(slug string) []string {
	var ancs []string
	seen := map[string]bool{slug: true}
	for cur := b.targetParent(slug); cur != "" && !seen[cur]; {
		seen[cur] = true
		ancs = append(ancs, cur)
		cur = b.targetParent(cur)
	}
	return ancs
}

func (b *builder) isLiveTeamMember(slug, userKey string) bool {
	t := b.live.Teams[slug]
	if t == nil {
		return false
	}
	_, ok := t.Members[userKey]
	return ok
}

func (b *builder) linkDependencies() {
	createTeam := map[string]int{}
	setTeamRepo := map[string]int{}
	removeTeamRepo := map[string]int{}
	updateTeam := map[string]int{}
	deleteTeam := map[string]int{}
	convertMember := map[string]int{}
	removeMember := map[string]int{}
	removeTeamMember := map[string]int{}
	teamReductions := map[string][]int{}
	var ownerPromotes, ownerReductions, memberRemovals, invites []int

	for i, c := range b.plan.Changes {
		switch c.Op {
		case CreateTeam:
			createTeam[c.Team] = i
		case SetTeamRepo:
			setTeamRepo[c.Team+"\x00"+config.Key(c.Repo)] = i
			if c.Removal {
				teamReductions[c.Team] = append(teamReductions[c.Team], i)
			}
		case RemoveTeamRepo:
			removeTeamRepo[c.Team+"\x00"+config.Key(c.Repo)] = i
			teamReductions[c.Team] = append(teamReductions[c.Team], i)
		case RemoveTeamRole:
			teamReductions[c.Team] = append(teamReductions[c.Team], i)
		case UpdateTeam:
			updateTeam[c.Team] = i
		case DeleteTeam:
			deleteTeam[c.Team] = i
		case ConvertMember:
			uk := config.Key(c.User)
			convertMember[uk] = i
			if b.live.Members[uk].Admin {
				ownerReductions = append(ownerReductions, i)
			}
		case RemoveMember:
			uk := config.Key(c.User)
			removeMember[uk] = i
			memberRemovals = append(memberRemovals, i)
			if b.live.Members[uk].Admin {
				ownerReductions = append(ownerReductions, i)
			}
		case RemoveTeamMember:
			removeTeamMember[c.Team+"\x00"+config.Key(c.User)] = i
		case SetMemberRole:
			uk := config.Key(c.User)
			if c.Permission == "admin" {
				ownerPromotes = append(ownerPromotes, i)
			} else if b.live.Members[uk].Admin {
				ownerReductions = append(ownerReductions, i)
			}
		case Invite:
			invites = append(invites, i)
		}
	}

	for _, p := range ownerPromotes {
		for _, r := range ownerReductions {
			b.addOrderEdge(p, r)
		}
	}
	for _, r := range memberRemovals {
		for _, inv := range invites {
			b.addOrderEdge(r, inv)
		}
	}
	for i, c := range b.plan.Changes {
		switch c.Op {
		case CreateTeam:
			if c.Settings.Parent != "" {
				if pIdx, ok := createTeam[c.Settings.Parent]; ok {
					b.addOrderEdge(pIdx, i)
				}
			}
		case UpdateTeam:
			if c.Settings.Parent != "" {
				if pIdx, ok := createTeam[c.Settings.Parent]; ok {
					b.addOrderEdge(pIdx, i)
				}
			}
		case Invite:
			for _, slug := range c.Teams {
				if cIdx, ok := createTeam[slug]; ok {
					b.addOrderEdge(cIdx, i)
				}
			}
		default:
			if c.Team != "" {
				if cIdx, ok := createTeam[c.Team]; ok {
					b.addOrderEdge(cIdx, i)
				}
			}
		}
	}

	for i, c := range b.plan.Changes {
		if c.Op == SetCollaborator || c.Op == RemoveCollaborator {
			if convIdx, ok := convertMember[config.Key(c.User)]; ok {
				b.requireChange(convIdx, i)
			}
		}
	}

	for slug, liveTeam := range b.live.Teams {
		if liveTeam.Parent == "" {
			continue
		}
		if delIdx, deleting := deleteTeam[liveTeam.Parent]; deleting {
			if updIdx, updating := updateTeam[slug]; updating {
				b.requireChange(updIdx, delIdx)
			}
		}
	}

	for slug, idx := range updateTeam {
		parent := b.targetParent(slug)
		if parent == b.live.Teams[slug].Parent {
			continue
		}
		detachIdx := -1
		seen := map[string]bool{}
		for cur := parent; cur != "" && !seen[cur]; {
			if cur == slug {
				b.requireChange(detachIdx, idx)
				break
			}
			seen[cur] = true
			live := b.live.Teams[cur]
			if live == nil {
				break
			}
			if step, ok := updateTeam[cur]; ok && detachIdx < 0 && live.Parent != b.targetParent(cur) {
				detachIdx = step
			}
			cur = live.Parent
		}
	}

	for repoKey, headRepo := range b.managedRepos {
		liveRepo := b.live.Repos[repoKey]
		if liveRepo == nil || liveRepo.Archived {
			continue
		}
		for slug, liveTeam := range b.live.Teams {
			have := liveTeam.Repos[repoKey]
			liveInh := b.liveInherited(slug, repoKey)
			if have == "" || have != liveInh {
				continue
			}
			targetInh := b.targetInherited(slug, repoKey, liveRepo, headRepo)
			needed := headRepo.Teams[slug]
			if needed == "" {
				needed = targetInh
			}
			if needed == "" {
				continue
			}

			providerIdx := -1
			var pathReqIdxs []int
			if idx, ok := setTeamRepo[slug+"\x00"+repoKey]; ok && permCovers(b.plan.Changes[idx].Permission, needed) {
				providerIdx = idx
			} else if permCovers(targetInh, needed) {
				coveredLive := false
				seen := map[string]bool{slug: true}
				step := slug
				for anc := b.targetParent(slug); anc != "" && !seen[anc]; {
					seen[anc] = true
					if updIdx, ok := updateTeam[step]; ok {
						pathReqIdxs = append(pathReqIdxs, updIdx)
					}
					if permCovers(b.targetTeamDirect(anc, repoKey, liveRepo, headRepo), needed) {
						if idx, ok := setTeamRepo[anc+"\x00"+repoKey]; ok {
							providerIdx = idx
						} else {
							coveredLive = true
						}
						break
					}
					step = anc
					anc = b.targetParent(anc)
				}
				if providerIdx < 0 && !coveredLive {
					continue
				}
			} else {
				continue
			}

			guard := func(targetIdx int, includePath bool) {
				if providerIdx >= 0 && targetIdx != providerIdx {
					b.plan.Changes[providerIdx].preserve = true
					b.requireChange(providerIdx, targetIdx)
				}
				if includePath {
					for _, reqIdx := range pathReqIdxs {
						b.requireChange(reqIdx, targetIdx)
					}
				}
			}

			seenLive := map[string]bool{slug: true}
			step := slug
			for anc := liveTeam.Parent; anc != "" && !seenLive[anc]; {
				seenLive[anc] = true
				if b.liveTeamEffective(anc, repoKey) == "" {
					break
				}
				if providerIdx >= 0 {
					if updIdx, ok := updateTeam[step]; ok && b.losesTeamParent(b.live.Teams[step].Parent, b.targetParent(step)) {
						guard(updIdx, false)
					}
				}
				if remIdx, ok := removeTeamRepo[anc+"\x00"+repoKey]; ok {
					guard(remIdx, true)
				}
				if ancSetIdx, ok := setTeamRepo[anc+"\x00"+repoKey]; ok && !permCovers(b.plan.Changes[ancSetIdx].Permission, needed) {
					guard(ancSetIdx, !b.plan.Changes[ancSetIdx].preserve)
				}
				if delIdx, ok := deleteTeam[anc]; ok {
					guard(delIdx, true)
				}
				step = anc
				if t, ok := b.live.Teams[anc]; ok {
					anc = t.Parent
				} else {
					break
				}
			}
		}
	}

	liveChildren := map[string][]string{}
	for slug, t := range b.live.Teams {
		if t != nil && t.Parent != "" {
			liveChildren[t.Parent] = append(liveChildren[t.Parent], slug)
		}
	}

	isMemberDeparting := func(teamSlug, uk string) (int, bool) {
		if idx, ok := removeTeamMember[teamSlug+"\x00"+uk]; ok {
			return idx, true
		}
		if idx, ok := removeMember[uk]; ok {
			return idx, true
		}
		if idx, ok := convertMember[uk]; ok {
			return idx, true
		}
		return -1, false
	}

	hasSurvivingSubtreeMember := func(root string) bool {
		seen := map[string]bool{root: true}
		for queue := []string{root}; len(queue) > 0; queue = queue[1:] {
			cur := queue[0]
			t := b.live.Teams[cur]
			if t == nil {
				continue
			}
			for uk := range t.Members {
				if _, departing := isMemberDeparting(cur, uk); !departing {
					return true
				}
			}
			for _, child := range liveChildren[cur] {
				if seen[child] {
					continue
				}
				if _, del := deleteTeam[child]; del {
					continue
				}
				if _, ok := updateTeam[child]; ok && !slices.Contains(b.targetAncestors(child), root) {
					continue
				}
				seen[child] = true
				queue = append(queue, child)
			}
		}
		return false
	}

	requireTeamReductions := func(teamSlug string, targetIdx int) {
		seenLive := map[string]bool{teamSlug: true}
		for cur := teamSlug; cur != ""; {
			t := b.live.Teams[cur]
			if t == nil || t.Parent == "" {
				break
			}
			if updIdx, ok := updateTeam[cur]; ok && b.losesTeamParent(t.Parent, b.targetParent(cur)) {
				b.requireChange(updIdx, targetIdx)
				break
			}
			if delIdx, ok := deleteTeam[t.Parent]; ok {
				b.requireChange(delIdx, targetIdx)
				break
			}
			if seenLive[t.Parent] {
				break
			}
			seenLive[t.Parent] = true
			cur = t.Parent
		}
		chain := append([]string{teamSlug}, b.targetAncestors(teamSlug)...)
		for _, anc := range chain {
			for _, redIdx := range teamReductions[anc] {
				b.requireChange(redIdx, targetIdx)
			}
			if anc != teamSlug {
				if t := b.live.Teams[anc]; t != nil && t.Parent != "" {
					if updIdx, ok := updateTeam[anc]; ok && b.losesTeamParent(t.Parent, b.targetParent(anc)) {
						b.requireChange(updIdx, targetIdx)
					}
				}
			}
		}
	}

	requireDepartingBeforeExpansion := func(root string, targetIdx int) {
		seen := map[string]bool{root: true}
		for queue := []string{root}; len(queue) > 0; queue = queue[1:] {
			cur := queue[0]
			t := b.live.Teams[cur]
			if t == nil {
				continue
			}
			for uk := range t.Members {
				if depIdx, departing := isMemberDeparting(cur, uk); departing {
					b.requireChange(depIdx, targetIdx)
				}
			}
			for _, child := range liveChildren[cur] {
				if seen[child] {
					continue
				}
				if updIdx, ok := updateTeam[child]; ok && !slices.Contains(b.targetAncestors(child), root) {
					if hasSubtreeMembers(b.live, liveChildren, child) {
						b.requireChange(updIdx, targetIdx)
					}
					continue
				}
				seen[child] = true
				queue = append(queue, child)
			}
		}
	}

	for i, c := range b.plan.Changes {
		switch c.Op {
		case SetTeamMember:
			if !b.isLiveTeamMember(c.Team, config.Key(c.User)) {
				requireTeamReductions(c.Team, i)
			}
		case Invite:
			for _, slug := range c.Teams {
				requireTeamReductions(slug, i)
			}
		case UpdateTeam:
			liveTeam := b.live.Teams[c.Team]
			if liveTeam == nil {
				continue
			}
			targetParent := b.targetParent(c.Team)
			if targetParent == "" || targetParent == liveTeam.Parent {
				continue
			}
			liveAncs := b.liveAncestors(c.Team)
			var gained []string
			for _, anc := range b.targetAncestors(c.Team) {
				if !liveAncs[anc] {
					gained = append(gained, anc)
				}
			}
			if len(gained) == 0 {
				continue
			}
			requireDepartingBeforeExpansion(c.Team, i)
			if hasSurvivingSubtreeMember(c.Team) {
				for _, anc := range gained {
					for _, redIdx := range teamReductions[anc] {
						b.requireChange(redIdx, i)
					}
					if t := b.live.Teams[anc]; t != nil && t.Parent != "" {
						if updIdx, ok := updateTeam[anc]; ok && b.losesTeamParent(t.Parent, b.targetParent(anc)) {
							b.requireChange(updIdx, i)
						}
					}
				}
			}
		case SetTeamRepo:
			if !permCovers(b.liveTeamEffective(c.Team, config.Key(c.Repo)), c.Permission) {
				requireDepartingBeforeExpansion(c.Team, i)
			}
		case AddTeamRole:
			requireDepartingBeforeExpansion(c.Team, i)
		}
	}

	b.checkMaskedJoinHazards(setTeamRepo, removeTeamRepo, updateTeam, deleteTeam, liveChildren, hasSurvivingSubtreeMember)
}

func hasSubtreeMembers(live *github.Live, liveChildren map[string][]string, root string) bool {
	seen := map[string]bool{root: true}
	for queue := []string{root}; len(queue) > 0; queue = queue[1:] {
		cur := queue[0]
		if t := live.Teams[cur]; t != nil && len(t.Members) > 0 {
			return true
		}
		for _, child := range liveChildren[cur] {
			if !seen[child] {
				seen[child] = true
				queue = append(queue, child)
			}
		}
	}
	return false
}

func (b *builder) checkMaskedJoinHazards(
	setTeamRepo, removeTeamRepo map[string]int,
	updateTeam, deleteTeam map[string]int,
	liveChildren map[string][]string,
	hasSurvivingSubtreeMember func(string) bool,
) {
	type maskedHazard struct {
		child    string
		ancestor string
		repoName string
		perm     string
	}
	hazardsByTeam := map[string][]maskedHazard{}
	addMaskedDescendants := func(ancestor, repoKey, repoName string) {
		liveRepo := b.live.Repos[repoKey]
		headRepo := b.managedRepos[repoKey]
		seen := map[string]bool{ancestor: true}
		for queue := append([]string(nil), liveChildren[ancestor]...); len(queue) > 0; queue = queue[1:] {
			child := queue[0]
			if seen[child] {
				continue
			}
			seen[child] = true
			queue = append(queue, liveChildren[child]...)
			if _, deleted := deleteTeam[child]; deleted {
				continue
			}
			liveChild := b.live.Teams[child]
			if liveChild == nil {
				continue
			}
			have := liveChild.Repos[repoKey]
			liveInh := b.liveInherited(child, repoKey)
			if have == "" || have != liveInh {
				continue
			}
			if _, explicit := setTeamRepo[child+"\x00"+repoKey]; explicit {
				continue
			}
			if liveRepo != nil && permCovers(b.targetInherited(child, repoKey, liveRepo, headRepo), have) {
				continue
			}
			hazardsByTeam[child] = append(hazardsByTeam[child], maskedHazard{
				child:    child,
				ancestor: ancestor,
				repoName: repoName,
				perm:     have,
			})
		}
	}
	for _, c := range b.plan.Changes {
		switch {
		case c.Op == RemoveTeamRepo || (c.Op == SetTeamRepo && c.Removal):
			addMaskedDescendants(c.Team, config.Key(c.Repo), c.Repo)
		case c.Op == DeleteTeam:
			if t := b.live.Teams[c.Team]; t != nil {
				for _, repoKey := range slices.Sorted(maps.Keys(t.Repos)) {
					if headRepo, managed := b.managedRepos[repoKey]; managed {
						addMaskedDescendants(c.Team, repoKey, firstNonEmpty(b.live.Repos[repoKey].Name, headRepo.Name))
					}
				}
			}
		}
	}
	if len(hazardsByTeam) == 0 {
		return
	}

	findHazards := func(slug string) []maskedHazard {
		var out []maskedHazard
		for _, cur := range append([]string{slug}, b.targetAncestors(slug)...) {
			out = append(out, hazardsByTeam[cur]...)
		}
		return out
	}

	inLiveSubtree := func(userKey, root string) bool {
		seen := map[string]bool{root: true}
		for queue := []string{root}; len(queue) > 0; queue = queue[1:] {
			cur := queue[0]
			if t := b.live.Teams[cur]; t != nil {
				if _, ok := t.Members[userKey]; ok {
					return true
				}
			}
			for _, ch := range liveChildren[cur] {
				if !seen[ch] {
					seen[ch] = true
					queue = append(queue, ch)
				}
			}
		}
		return false
	}

	reported := map[string]bool{}
	emit := func(key, format string, args ...any) {
		if reported[key] {
			return
		}
		reported[key] = true
		b.blocked(format, args...)
	}

	for _, c := range b.plan.Changes {
		switch c.Op {
		case SetTeamMember:
			uk := config.Key(c.User)
			if b.isLiveTeamMember(c.Team, uk) || b.live.Members[uk].Admin {
				continue
			}
			for _, h := range findHazards(c.Team) {
				if inLiveSubtree(uk, h.child) {
					continue
				}
				emit("member:"+uk+":"+c.Team+":"+h.child+":"+h.repoName,
					"cannot add %s to team %s while reducing ancestor %s on %s: team %s may retain a hidden direct %s grant; reduce %s first, then re-run to verify and add %s",
					c.User, c.Team, h.ancestor, h.repoName, h.child, h.perm, h.ancestor, c.User)
			}
		case Invite:
			if c.Permission == "admin" {
				continue
			}
			for _, slug := range c.Teams {
				for _, h := range findHazards(slug) {
					emit("invite:"+config.Key(c.User)+":"+slug+":"+h.child+":"+h.repoName,
						"cannot invite %s to team %s while reducing ancestor %s on %s: team %s may retain a hidden direct %s grant; reduce %s first, then re-run to verify and invite %s",
						c.User, slug, h.ancestor, h.repoName, h.child, h.perm, h.ancestor, c.User)
				}
			}
		case UpdateTeam:
			liveTeam := b.live.Teams[c.Team]
			if liveTeam == nil {
				continue
			}
			targetParent := b.targetParent(c.Team)
			if targetParent == "" || targetParent == liveTeam.Parent || !hasSurvivingSubtreeMember(c.Team) {
				continue
			}
			liveAncs := b.liveAncestors(c.Team)
			for _, anc := range b.targetAncestors(c.Team) {
				if liveAncs[anc] {
					continue
				}
				for _, h := range hazardsByTeam[anc] {
					emit("reparent:"+c.Team+":"+h.child+":"+h.repoName,
						"cannot reparent team %s under %s while reducing ancestor %s on %s: team %s may retain a hidden direct %s grant; reduce %s first, then re-run to verify and reparent %s",
						c.Team, targetParent, h.ancestor, h.repoName, h.child, h.perm, h.ancestor, c.Team)
				}
			}
		}
	}
}

func compareChanges(x, y Change) int {
	if c := cmp.Compare(changeOrder(x), changeOrder(y)); c != 0 {
		return c
	}
	if x.Op == SetTeamRepo && x.preserve {
		if c := cmp.Compare(y.depth, x.depth); c != 0 {
			return c
		}
	}
	return cmp.Or(cmp.Compare(x.Settings.Depth, y.Settings.Depth), strings.Compare(x.Text, y.Text))
}

func (b *builder) orderChanges() {
	n := len(b.plan.Changes)
	if n <= 1 {
		return
	}
	if len(b.orderEdges) == 0 {
		slices.SortStableFunc(b.plan.Changes, compareChanges)
		return
	}
	adj := make([][]int, n)
	inDegree := make([]int, n)
	seenEdge := make(map[[2]int]bool, len(b.orderEdges))
	for _, e := range b.orderEdges {
		if seenEdge[e] {
			continue
		}
		seenEdge[e] = true
		adj[e[0]] = append(adj[e[0]], e[1])
		inDegree[e[1]]++
	}
	ready := make([]int, 0, n)
	for i := range n {
		if inDegree[i] == 0 {
			ready = append(ready, i)
		}
	}
	ordered := make([]Change, 0, n)
	for len(ready) > 0 {
		bestPos := 0
		for pos := 1; pos < len(ready); pos++ {
			c := compareChanges(b.plan.Changes[ready[pos]], b.plan.Changes[ready[bestPos]])
			if c < 0 || (c == 0 && ready[pos] < ready[bestPos]) {
				bestPos = pos
			}
		}
		u := ready[bestPos]
		ready[bestPos] = ready[len(ready)-1]
		ready = ready[:len(ready)-1]
		ordered = append(ordered, b.plan.Changes[u])
		for _, v := range adj[u] {
			inDegree[v]--
			if inDegree[v] == 0 {
				ready = append(ready, v)
			}
		}
	}
	if len(ordered) < n {
		remaining := make([]int, 0, n-len(ordered))
		for i := range n {
			if inDegree[i] > 0 {
				remaining = append(remaining, i)
			}
		}
		slices.SortFunc(remaining, func(i, j int) int {
			return cmp.Or(compareChanges(b.plan.Changes[i], b.plan.Changes[j]), cmp.Compare(i, j))
		})
		texts := make([]string, len(remaining))
		for k, idx := range remaining {
			texts[k] = b.plan.Changes[idx].Text
			ordered = append(ordered, b.plan.Changes[idx])
		}
		b.blocked("cannot safely sequence changes without intermediate privilege exposure or access loss: %s", strings.Join(texts, "; "))
	}
	b.plan.Changes = ordered
}

func changeOrder(c Change) int {
	switch c.Op {
	case CreateTeam:
		return 0
	case SetMemberRole:
		if c.Permission == "admin" {
			return 1
		}
		return 6
	case RemoveMember:
		return 2
	case ConvertMember:
		return 3
	case SetTeamRepo:
		if c.preserve {
			return 4
		}
		if c.Removal {
			return 15
		}
		return 14
	case UpdateTeam:
		return 5
	case Invite:
		return 7
	case SetTeamMember:
		return 8
	case RemoveTeamMember:
		return 9
	case AddTeamRole:
		return 10
	case RemoveTeamRole:
		return 11
	case AddUserRole:
		return 12
	case RemoveUserRole:
		return 13
	case RemoveTeamRepo:
		return 16
	case SetCollaborator:
		return 17
	case RemoveCollaborator:
		return 18
	case CancelRepoInvitation:
		return 19
	case DeleteTeam:
		return 20
	default:
		return 21
	}
}

func isPermissionDowngrade(have, want string) bool {
	if have == "" || have == want {
		return false
	}
	haveRank, wantRank := config.Rank(have), config.Rank(want)
	if haveRank < 0 || wantRank < 0 {
		return true
	}
	return wantRank < haveRank
}

func (b *builder) losesTeamParent(haveParent, wantParent string) bool {
	if haveParent == "" || haveParent == wantParent {
		return false
	}
	if wantParent == "" {
		return true
	}
	seen := map[string]bool{}
	for cur := wantParent; cur != "" && !seen[cur]; {
		if cur == haveParent {
			return false
		}
		seen[cur] = true
		cur = b.targetParent(cur)
	}
	return true
}

func role(admin bool) string {
	if admin {
		return "an admin"
	}
	return "a member"
}

func orgRole(admin bool) string {
	if admin {
		return "admin"
	}
	return "member"
}

func inviteRole(admin bool) string {
	if admin {
		return "admin"
	}
	return "direct_member"
}

func was(permission string) string {
	if permission == "" {
		return ""
	}
	return " (was " + permission + ")"
}

func wasOther(have, want string) string {
	if have == "" || have == want {
		return ""
	}
	return was(have)
}

func into(teams []string) string {
	if len(teams) == 0 {
		return ""
	}
	return ", joining " + strings.Join(teams, ", ")
}
