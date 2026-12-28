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
	Changes         []Change
	EffectiveAccess EffectiveAccess
	Waiting         []string
	Undeclared      []Finding
	Renamed         []string
	Blocked         []string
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

type builder struct {
	head         *config.Org
	live         *github.Live
	plan         *Plan
	users        map[string]string
	conflicted   map[string]string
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
}

func Build(head *config.Org, live *github.Live) *Plan {
	return BuildWithOptions(head, live, BuildOptions{})
}

func BuildWithOptions(head *config.Org, live *github.Live, opts BuildOptions) *Plan {
	b := &builder{
		head: head, live: live,
		plan:         &Plan{Org: head.Name},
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
		b.linkDependencies()
	}

	slices.SortStableFunc(b.plan.Changes, func(x, y Change) int {
		if c := cmp.Compare(changeOrder(x), changeOrder(y)); c != 0 {
			return c
		}
		if x.Op == SetTeamRepo && x.preserve {
			if c := cmp.Compare(y.depth, x.depth); c != 0 {
				return c
			}
		}
		return cmp.Or(cmp.Compare(x.Settings.Depth, y.Settings.Depth), strings.Compare(x.Text, y.Text))
	})
	slices.Sort(b.plan.Waiting)
	slices.Sort(b.plan.Renamed)
	slices.Sort(b.plan.Blocked)
	slices.SortFunc(b.plan.Undeclared, func(x, y Finding) int {
		return cmp.Or(strings.Compare(x.Kind, y.Kind), strings.Compare(x.Text, y.Text))
	})
	b.plan.EffectiveAccess = projectEffectiveAccess(b.live, b.plan.Changes)
	return b.plan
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

func (b *builder) userLogin(login string) string {
	if current, renamed := b.users[config.Key(login)]; renamed {
		if member, ok := b.live.Members[current]; ok && member.Login != "" {
			return member.Login
		}
		return current
	}
	return login
}

func (b *builder) markConflicted(key, target string) {
	if b.conflicted == nil {
		b.conflicted = map[string]string{}
	}
	b.conflicted[key] = target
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
	for _, key := range slices.Sorted(maps.Keys(b.head.Members)) {
		member := b.head.Members[key]
		if current, exists := byID[member.ID]; member.ID != 0 && exists && current != key {
			if _, both := b.head.Members[current]; both {
				b.blocked("user %s was renamed to %s, which is also declared", member.Login, b.live.Members[current].Login)
				conflicted[current] = true
				b.markConflicted(key, current)
				b.markConflicted(current, current)
				delete(declared, current)
				b.known[current] = true
				continue
			}
			b.users[key] = current
			b.plan.Renamed = append(b.plan.Renamed, fmt.Sprintf("user %s is now %s", member.Login, b.live.Members[current].Login))
		}
		target := b.user(member.Login)
		if conflicted[target] {
			continue
		}
		declared[target] = member
		b.known[target] = true
	}
	if len(b.users) > 0 && len(b.missing) > 0 {
		b.missing = slices.DeleteFunc(b.missing, func(k string) bool {
			_, renamed := b.users[k]
			return renamed
		})
	}
	pending := map[string]github.Invitation{}
	protectOwners := false
	guests := map[string]bool{}
	if !b.onlyInvites {
		for _, repo := range b.head.Repos {
			for key := range repo.Collaborators {
				if _, isConflicted := b.conflicted[key]; isConflicted {
					continue
				}
				target := b.user(key)
				if _, isConflicted := b.conflicted[target]; isConflicted {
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
				b.change(Change{Op: ConvertMember, User: member.Login, Removal: true}, "make %s an outside collaborator instead of a member", member.Login)
				continue
			}
			if !b.hold(member.Login) {
				if protectOwners && member.Admin {
					b.blocked("cannot remove %s from the organisation: no active organisation owner would remain", member.Login)
					continue
				}
				b.leaving[key] = true
				b.seats++
				b.change(Change{Op: RemoveMember, User: member.Login, Removal: true}, "remove %s from the organisation", member.Login)
			}
		}
	}
	for _, key := range slices.Sorted(maps.Keys(declared)) {
		member := declared[key]
		if current, active := b.live.Members[key]; active {
			if member.ID != 0 && member.ID != current.ID {
				b.markConflicted(key, key)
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
			continue
		}
		if b.live.MissingUsers[key] {
			b.blocked("user %s does not exist on GitHub, probably renamed or deleted", member.Login)
			continue
		}
		if member.ID != 0 && member.ID != b.live.UserIDs[key] {
			b.markConflicted(key, key)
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
	for _, slug := range slices.Sorted(maps.Keys(desired)) {
		team := desired[slug]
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

func parentRelation(cur, direct string) string {
	if cur == direct {
		return "parent"
	}
	return "ancestor"
}

func (b *builder) validateTeamHierarchy(slug string, team config.Team) (int, bool) {
	if team.Privacy == "secret" {
		if team.Parent != "" {
			b.blocked("team %s: secret team cannot have parent %s", slug, team.Parent)
			return 0, false
		}
		for _, childSlug := range slices.Sorted(maps.Keys(b.live.Teams)) {
			child := b.live.Teams[childSlug]
			if child != nil && child.Parent == slug && b.targetParent(childSlug) == slug {
				b.blocked("team %s: cannot be secret while child team %s has it as parent", slug, childSlug)
				return 0, false
			}
		}
		return 0, true
	}
	if team.Parent == "" {
		return 0, true
	}
	seen := map[string]bool{slug: true}
	depth := 0
	for cur := team.Parent; cur != ""; {
		if seen[cur] {
			b.blocked("team %s: parent %s creates a cycle in the team hierarchy", slug, team.Parent)
			return 0, false
		}
		seen[cur] = true
		depth++
		if declaredParent, declared := b.head.Teams[cur]; declared {
			if declaredParent.Privacy == "secret" {
				b.blocked("team %s: %s team %s is secret", slug, parentRelation(cur, team.Parent), cur)
				return 0, false
			}
			cur = declaredParent.Parent
			continue
		}
		if b.head.Management.Teams != config.Partial {
			b.blocked("team %s: %s team %s is not declared", slug, parentRelation(cur, team.Parent), cur)
			return 0, false
		}
		liveParent, exists := b.live.Teams[cur]
		if !exists || liveParent == nil {
			b.blocked("team %s: %s team %s does not exist", slug, parentRelation(cur, team.Parent), cur)
			return 0, false
		}
		if !liveParent.Closed {
			b.blocked("team %s: %s team %s is secret", slug, parentRelation(cur, team.Parent), cur)
			return 0, false
		}
		cur = liveParent.Parent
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
			b.change(Change{Op: SetTeamMember, Team: slug, User: member.Login, Permission: role}, "add %s to team %s", member.Login, slug)
		} else if have.Maintainer != (role == "maintainer") {
			b.change(Change{
				Op:         SetTeamMember,
				Team:       slug,
				User:       member.Login,
				Permission: role,
				Removal:    have.Maintainer && role != "maintainer",
			}, "make %s a %s of team %s", member.Login, role, slug)
		}
	}
	for key, member := range current.Members {
		if wanted[key] || b.leaving[key] || b.converted[key] || b.hold(member.Login) {
			continue
		}
		b.change(Change{Op: RemoveTeamMember, Team: slug, User: member.Login, Removal: true}, "remove %s from team %s", member.Login, slug)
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
				b.change(Change{Op: AddUserRole, User: current.Login, Permission: name}, "give user %s the organisation role %s", current.Login, name)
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
				b.change(Change{Op: RemoveUserRole, User: login, Permission: name, Removal: true}, "take the organisation role %s from user %s", name, login)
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
		if current != key {
			if _, both := b.head.Repos[current]; both {
				b.blocked("repository %s was renamed to %s, which is also declared", repo.Name, live.Name)
				continue
			}
			b.plan.Renamed = append(b.plan.Renamed, fmt.Sprintf("repository %s is now %s", repo.Name, live.Name))
		}
		head[current] = repo
	}
	for _, key := range slices.Sorted(maps.Keys(b.live.Repos)) {
		live := b.live.Repos[key]
		repo, wanted := head[key]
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
		if b.head.Management.Repositories == config.Partial {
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
	if live.Archived || (b.head.Management.Repositories == config.Partial && !head.RevokedTeams[slug]) {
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

func (b *builder) resolveRepoCollaborators(repoName string, head config.Repo) (map[string]config.Collaborator, map[string]bool, map[string]bool) {
	wanted := make(map[string]config.Collaborator, len(head.Collaborators))
	var revoked map[string]bool
	if len(head.RevokedCollaborators) > 0 {
		revoked = make(map[string]bool, len(head.RevokedCollaborators))
	}
	var blocked map[string]bool
	markBlocked := func(target string) {
		if blocked == nil {
			blocked = map[string]bool{}
		}
		blocked[target] = true
		delete(wanted, target)
		delete(revoked, target)
	}
	grantConflict := map[string]bool{}
	for _, login := range slices.Sorted(maps.Keys(head.Collaborators)) {
		want := head.Collaborators[login]
		if target, conflicted := b.conflicted[login]; conflicted {
			markBlocked(target)
			continue
		}
		target := b.user(login)
		if conflictTarget, conflicted := b.conflicted[target]; conflicted {
			markBlocked(conflictTarget)
			continue
		}
		if blocked[target] {
			continue
		}
		if _, dup := wanted[target]; dup {
			markBlocked(target)
			if !grantConflict[target] {
				grantConflict[target] = true
				b.blocked("repository %s: conflicting collaborator aliases for renamed user %s", repoName, b.userLogin(login))
			}
			continue
		}
		wanted[target] = config.Collaborator{Login: b.userLogin(want.Login), Permission: want.Permission}
	}
	revokeConflict := map[string]bool{}
	for _, login := range slices.Sorted(maps.Keys(head.RevokedCollaborators)) {
		if target, conflicted := b.conflicted[login]; conflicted {
			markBlocked(target)
			continue
		}
		target := b.user(login)
		if conflictTarget, conflicted := b.conflicted[target]; conflicted {
			markBlocked(conflictTarget)
			continue
		}
		if _, hasGrant := wanted[target]; hasGrant {
			markBlocked(target)
			b.blocked("repository %s: conflicting grant and revocation for renamed user %s", repoName, b.userLogin(login))
			continue
		}
		if blocked[target] {
			continue
		}
		if revoked[target] {
			markBlocked(target)
			if !revokeConflict[target] {
				revokeConflict[target] = true
				b.blocked("repository %s: conflicting collaborator aliases for renamed user %s", repoName, b.userLogin(login))
			}
			continue
		}
		revoked[target] = true
	}
	return wanted, revoked, blocked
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
	partial := b.head.Management.Repositories == config.Partial
	wanted := head.Collaborators
	revoked := head.RevokedCollaborators
	var blockedUsers map[string]bool
	if len(b.users) > 0 || len(b.conflicted) > 0 {
		wanted, revoked, blockedUsers = b.resolveRepoCollaborators(live.Name, head)
	}
	for login, want := range wanted {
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
			Repo:       live.Name,
			Permission: want.Permission,
			Removal:    retained != "" && isPermissionDowngrade(retained, want.Permission),
		}, "give collaborator %s %s on %s%s", want.Login, want.Permission, live.Name, wasOther(retained, want.Permission))
	}
	for login, have := range live.Direct {
		if blockedUsers[login] {
			continue
		}
		_, isWanted := wanted[login]
		if managed && have.Overall && (!partial || isWanted || revoked[login]) {
			b.blocked("repository %s: cannot verify direct access for %s (classic tokens require admin:org)", live.Name, have.Login)
			continue
		}
		if isWanted || b.leaving[login] {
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
			b.change(Change{Op: RemoveCollaborator, User: have.Login, Repo: live.Name, Removal: true}, "take direct access to %s from %s, who has %s", live.Name, have.Login, text)
		}
	}
	for login := range b.converted {
		if blockedUsers[login] {
			continue
		}
		if _, isWanted := wanted[login]; isWanted {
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
			b.change(Change{Op: RemoveCollaborator, User: memberLogin, Repo: live.Name, Removal: true}, "take direct access to %s from %s, retained from team access (%s)", live.Name, memberLogin, retained)
		}
	}
	for login, invitation := range invited {
		if blockedUsers[login] {
			continue
		}
		if _, isWanted := wanted[login]; isWanted {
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
	case UpdateTeam:
		return "update_team:" + c.Team
	case ConvertMember:
		return "convert_member:" + config.Key(c.User)
	case SetTeamRepo:
		return "set_team_repo:" + c.Team + ":" + config.Key(c.Repo)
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

func (b *builder) linkDependencies() {
	setTeamRepo := map[string]int{}
	removeTeamRepo := map[string]int{}
	updateTeam := map[string]int{}
	deleteTeam := map[string]int{}
	convertMember := map[string]int{}

	for i, c := range b.plan.Changes {
		switch c.Op {
		case SetTeamRepo:
			setTeamRepo[c.Team+"\x00"+config.Key(c.Repo)] = i
		case RemoveTeamRepo:
			removeTeamRepo[c.Team+"\x00"+config.Key(c.Repo)] = i
		case UpdateTeam:
			updateTeam[c.Team] = i
		case DeleteTeam:
			deleteTeam[c.Team] = i
		case ConvertMember:
			convertMember[config.Key(c.User)] = i
		}
	}

	for i, c := range b.plan.Changes {
		if c.Op == SetCollaborator || c.Op == RemoveCollaborator {
			if convIdx, ok := convertMember[config.Key(c.User)]; ok {
				addRequirement(&b.plan.Changes[i], changeKey(b.plan.Changes[convIdx]))
			}
		}
	}

	for slug, liveTeam := range b.live.Teams {
		if liveTeam.Parent == "" {
			continue
		}
		if delIdx, deleting := deleteTeam[liveTeam.Parent]; deleting {
			if updIdx, updating := updateTeam[slug]; updating {
				addRequirement(&b.plan.Changes[delIdx], changeKey(b.plan.Changes[updIdx]))
			}
		}
	}

	for slug, updIdx := range updateTeam {
		targetParent := b.targetParent(slug)
		if targetParent == "" {
			continue
		}
		var pathReqs []string
		seen := map[string]bool{}
		for cur := targetParent; cur != "" && !seen[cur]; {
			if cur == slug {
				for _, req := range pathReqs {
					addRequirement(&b.plan.Changes[updIdx], req)
				}
				break
			}
			seen[cur] = true
			if stepUpdIdx, ok := updateTeam[cur]; ok {
				pathReqs = append(pathReqs, changeKey(b.plan.Changes[stepUpdIdx]))
			}
			t := b.live.Teams[cur]
			if t == nil {
				break
			}
			cur = t.Parent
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
			var pathReqs []string
			if idx, ok := setTeamRepo[slug+"\x00"+repoKey]; ok && permCovers(b.plan.Changes[idx].Permission, needed) {
				providerIdx = idx
			} else if permCovers(targetInh, needed) {
				coveredLive := false
				seen := map[string]bool{slug: true}
				step := slug
				for anc := b.targetParent(slug); anc != "" && !seen[anc]; {
					seen[anc] = true
					if updIdx, ok := updateTeam[step]; ok {
						pathReqs = append(pathReqs, changeKey(b.plan.Changes[updIdx]))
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
					addRequirement(&b.plan.Changes[targetIdx], changeKey(b.plan.Changes[providerIdx]))
				}
				if includePath {
					for _, req := range pathReqs {
						addRequirement(&b.plan.Changes[targetIdx], req)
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
