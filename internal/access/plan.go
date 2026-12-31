package access

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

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
	FromTeam     string
	User         string
	UserID       int64
	Repo         string
	Permission   string
	Expires      string
	Teams        []string
	InvitationID int64
	Settings     config.Team
	preserve     bool
	depth        int
	requires     []string
}

type BuildOptions struct {
	OnlyInvites bool
	Now         time.Time
}

type Finding struct {
	Kind string
	Text string
}

type managedRepoRef struct {
	name string
	mode config.Mode
	repo config.Repo
}

type Plan struct {
	Org                   string
	DefaultRepoPermission string
	Scope                 PlanScope
	Changes               []Change
	EffectiveAccess       EffectiveAccess
	Warnings              []string
	Waiting               []string
	Undeclared            []Finding
	Renamed               []string
	Blocked               []string
	renames               []renameRecord
	waiting               []waitingRecord
	identities            map[string]int64
	managedRepos          map[string]managedRepoRef
}

func (p *Plan) recordManagedRepo(repoKey, name string, mode config.Mode, repo config.Repo) {
	if p.managedRepos == nil {
		p.managedRepos = map[string]managedRepoRef{}
	}
	p.managedRepos[repoKey] = managedRepoRef{name: name, mode: mode, repo: repo}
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
	return p.EffectiveAccess.Summary.AdminExposures + p.EffectiveAccess.Summary.PossibleAdminPaths
}

type builder struct {
	head              *config.Org
	live              *github.Live
	plan              *Plan
	users             map[string]string
	userRenames       map[string]bool
	memberByID        map[int64]string
	duplicateMemberID map[int64]bool
	memberByIDReady   bool
	conflicted        map[string]bool
	teamLive          map[string]string
	teamTarget        map[string]string
	blockedTeams      map[string]bool
	blockedLiveTeams  map[string]bool
	known             map[string]bool
	missing           []string
	held              map[string]bool
	leaving           map[string]bool
	converted         map[string]bool
	managedRepos      map[string]config.Repo
	seats             int
	limited           bool
	onlyInvites       bool
	now               time.Time
}

func Build(head *config.Org, live *github.Live) *Plan {
	return BuildWithOptions(head, live, BuildOptions{})
}

func BuildWithOptions(head *config.Org, live *github.Live, opts BuildOptions) *Plan {
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	b := &builder{
		head: head, live: live,
		plan: &Plan{
			Org:                   head.Name,
			DefaultRepoPermission: displayBasePermission(live.DefaultRepoPermission),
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
		now:          now,
	}

	if head.Management.Teams != config.Unmanaged {
		b.resolveTeams()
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
	b.recordRenameWarnings()
	slices.Sort(b.plan.Waiting)
	slices.Sort(b.plan.Renamed)
	b.plan.EffectiveAccess = projectEffectiveAccess(b.live, b.plan.Changes)
	b.checkMaskedJoins()
	slices.Sort(b.plan.Blocked)
	slices.SortFunc(b.plan.Undeclared, func(x, y Finding) int {
		return cmp.Or(strings.Compare(x.Kind, y.Kind), strings.Compare(x.Text, y.Text))
	})
	b.recordReviewTargets()
	return b.plan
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
		for _, inv := range b.live.RepoInvitations[repoKey] {
			if inv.UserID != 0 && config.Key(inv.Login) == userKey {
				return inv.UserID
			}
		}
	}
	return 0
}

func (b *builder) ensureMemberByID() {
	if b.memberByIDReady {
		return
	}
	b.memberByIDReady = true
	if len(b.live.Members) == 0 {
		return
	}
	b.memberByID = make(map[int64]string, len(b.live.Members))
	for key, m := range b.live.Members {
		if m.ID == 0 {
			continue
		}
		if prev, dup := b.memberByID[m.ID]; dup && prev != key {
			if b.duplicateMemberID == nil {
				b.duplicateMemberID = map[int64]bool{}
			}
			b.duplicateMemberID[m.ID] = true
		}
		b.memberByID[m.ID] = key
	}
}

func (b *builder) recordUserRename(fromLogin, toLogin, fromKey, toKey string) {
	pair := fromKey + "\x00" + toKey
	if b.userRenames[pair] {
		return
	}
	if b.userRenames == nil {
		b.userRenames = map[string]bool{}
	}
	b.userRenames[pair] = true
	b.plan.Renamed = append(b.plan.Renamed, fmt.Sprintf("user %s is now %s", fromLogin, toLogin))
	b.plan.renames = append(b.plan.renames, renameRecord{Kind: "user", From: fromKey, To: toKey})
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
