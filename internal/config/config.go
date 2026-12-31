package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v4"
)

type Mode string

const (
	Authoritative Mode = "authoritative"
	Partial       Mode = "partial"
	Unmanaged     Mode = "unmanaged"
)

type Management struct {
	Members      Mode
	Teams        Mode
	Repositories Mode
}

var Levels = []string{"pull", "triage", "moderate", "push", "maintain", "admin"}

type Org struct {
	Name       string
	Members    map[string]Member
	Management Management
	Teams      map[string]Team
	Repos      map[string]Repo
}

type Member struct {
	OrgRoles []string `yaml:"org_roles,omitempty"`
	Login    string   `yaml:"-"`
	Role     string   `yaml:"role,omitempty"`
	ID       int64    `yaml:"id,omitempty"`
	Admin    bool     `yaml:"-"`
}

type TeamManagement struct {
	Members Mode `yaml:"members,omitempty"`
}

func unwrapAlias(n *yaml.Node) *yaml.Node {
	for n != nil && n.Kind == yaml.AliasNode && n.Alias != nil {
		n = n.Alias
	}
	return n
}

func mappingField(node *yaml.Node, key string) (*yaml.Node, bool) {
	return mappingFieldSeen(node, key, nil)
}

func mappingFieldSeen(node *yaml.Node, key string, seen map[*yaml.Node]bool) (*yaml.Node, bool) {
	node = unwrapAlias(node)
	if node == nil || node.Kind != yaml.MappingNode || seen[node] {
		return nil, false
	}
	var merges []*yaml.Node
	for i := 0; i < len(node.Content); i += 2 {
		k, v := unwrapAlias(node.Content[i]), unwrapAlias(node.Content[i+1])
		if k.ShortTag() == "!!merge" {
			merges = append(merges, v)
			continue
		}
		if k.Kind == yaml.ScalarNode && k.ShortTag() == "!!str" && k.Value == key {
			return v, true
		}
	}
	if len(merges) == 0 {
		return nil, false
	}
	if seen == nil {
		seen = map[*yaml.Node]bool{}
	}
	seen[node] = true
	for _, m := range merges {
		if m.Kind == yaml.SequenceNode {
			for _, elem := range m.Content {
				if v, ok := mappingFieldSeen(elem, key, seen); ok {
					return v, true
				}
			}
			continue
		}
		if v, ok := mappingFieldSeen(m, key, seen); ok {
			return v, true
		}
	}
	return nil, false
}

func (m *TeamManagement) UnmarshalYAML(node *yaml.Node) error {
	node = unwrapAlias(node)
	if node.Kind != yaml.MappingNode {
		return errors.New("management must be a mapping")
	}
	if v, ok := mappingField(node, "members"); ok && (v.Kind != yaml.ScalarNode || v.ShortTag() != "!!str" || v.Value == "") {
		return fmt.Errorf("invalid management.members mode %q", v.Value)
	}
	type plain TeamManagement
	return node.Load((*plain)(m), yaml.WithKnownFields())
}

type Team struct {
	Management    TeamManagement `yaml:"management,omitempty"`
	OrgRoles      []string       `yaml:"org_roles,omitempty"`
	Parent        string         `yaml:"parent,omitempty"`
	Privacy       string         `yaml:"privacy,omitempty"`
	Maintainers   []string       `yaml:"maintainers,omitempty"`
	Depth         int            `yaml:"-"`
	ID            int64          `yaml:"id,omitempty"`
	Name          string         `yaml:"name"`
	Description   string         `yaml:"description,omitempty"`
	Notifications string         `yaml:"notification_setting,omitempty"`
	OrgRole       string         `yaml:"org_role,omitempty"`
	Members       []string       `yaml:"members,omitempty"`
}

func (t *Team) UnmarshalYAML(node *yaml.Node) error {
	node = unwrapAlias(node)
	if v, ok := mappingField(node, "management"); ok && v.ShortTag() == "!!null" {
		return errors.New("management must be a mapping")
	}
	_, hasMembers := mappingField(node, "members")
	_, hasMaintainers := mappingField(node, "maintainers")
	type plain Team
	if err := node.Load((*plain)(t), yaml.WithKnownFields()); err != nil {
		return err
	}
	if t.Management.Members == Unmanaged && (hasMembers || hasMaintainers) {
		return errors.New("cannot declare members or maintainers when management.members is unmanaged")
	}
	return nil
}

type Repo struct {
	Name                 string
	Management           Mode
	Teams                map[string]string
	Collaborators        map[string]Collaborator
	RevokedTeams         map[string]bool
	RevokedCollaborators map[string]bool
}

type Date struct {
	value string
	at    time.Time
}

var utcDate = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

func ParseDate(raw string) (Date, error) {
	if !utcDate.MatchString(raw) {
		return Date{}, fmt.Errorf("invalid UTC date %q (expected YYYY-MM-DD)", raw)
	}
	at, err := time.Parse("2006-01-02", raw)
	if err != nil || at.Format("2006-01-02") != raw {
		return Date{}, fmt.Errorf("invalid calendar date %q", raw)
	}
	return Date{value: raw, at: at}, nil
}

func (d Date) IsSet() bool { return d.value != "" }

func (d Date) String() string { return d.value }

func (d Date) ExpiredAt(now time.Time) bool {
	return d.IsSet() && !now.UTC().Before(d.at)
}

type Collaborator struct {
	Login      string
	ID         int64
	Permission string
	Expires    Date
}

func (c Collaborator) ExpiredAt(now time.Time) bool {
	return c.Expires.ExpiredAt(now)
}

type collaboratorGrant struct {
	Permission string
	Expires    Date
	ID         int64
}

func (g *collaboratorGrant) UnmarshalYAML(node *yaml.Node) error {
	node = unwrapAlias(node)
	if node == nil {
		return errors.New("collaborator grant cannot be empty")
	}
	switch node.Kind {
	case yaml.ScalarNode:
		if node.ShortTag() != "!!str" || (node.Value != "none" && permissions[node.Value] == "") {
			return fmt.Errorf("invalid collaborator permission %q", node.Value)
		}
		g.Permission = node.Value
		g.Expires = Date{}
		g.ID = 0
		return nil
	case yaml.MappingNode:
		var raw struct {
			Permission string    `yaml:"permission"`
			Expires    yaml.Node `yaml:"expires"`
			ID         int64     `yaml:"id"`
		}
		if err := node.Load(&raw, yaml.WithKnownFields()); err != nil {
			return err
		}
		permNode, hasPerm := mappingField(node, "permission")
		if !hasPerm || permNode.Kind != yaml.ScalarNode || permNode.ShortTag() != "!!str" || permissions[permNode.Value] == "" {
			return errors.New("collaborator grant requires a valid permission")
		}
		expNode, hasExp := mappingField(node, "expires")
		if !hasExp || expNode.Kind != yaml.ScalarNode || (expNode.ShortTag() != "!!str" && expNode.ShortTag() != "!!timestamp") {
			return errors.New("collaborator grant requires expires in YYYY-MM-DD format")
		}
		expires, err := ParseDate(expNode.Value)
		if err != nil {
			return err
		}
		if idNode, hasID := mappingField(node, "id"); hasID {
			if idNode.Kind != yaml.ScalarNode || idNode.ShortTag() != "!!int" || raw.ID <= 0 {
				return errors.New("collaborator grant id must be a positive integer")
			}
		}
		g.Permission = permNode.Value
		g.Expires = expires
		g.ID = raw.ID
		return nil
	default:
		return errors.New("collaborator grant must be a permission string or mapping")
	}
}

type grants struct {
	Management    Mode
	Teams         map[string]string
	Collaborators map[string]collaboratorGrant
}
type fragment struct {
	Members      map[string]Member
	Teams        map[string]Team
	Repositories map[string]grants
	Defaults     struct {
		Repositories struct{ Teams map[string]string }
	}
}
type manifest struct {
	Version      int
	Organization string
	Management   Management
	Include      []string
	Fragment     fragment `yaml:",inline"`
}

func Key(name string) string { return strings.ToLower(name) }

func Rank(permission string) int { return slices.Index(Levels, permission) }

func decode(root fs.FS, file string, out any) error {
	data, err := fs.ReadFile(root, file)
	if err != nil {
		return err
	}
	return decodeBytes(data, file, out)
}

func decodeBytes(data []byte, file string, out any) error {
	d := yaml.NewDecoder(bytes.NewReader(data))
	d.KnownFields(true)
	if err := d.Decode(out); err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	if err := d.Decode(new(any)); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%s: expected one YAML document", file)
	}
	return nil
}

var slugSeparators = regexp.MustCompile(`[^a-z0-9_]+`)

func slugify(name string) string {
	return strings.Trim(slugSeparators.ReplaceAllString(strings.ToLower(name), "-"), "-")
}

var identifier = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_-]*$`)
var repository = regexp.MustCompile(`^[a-zA-Z0-9_.-]+$`)
var permissions = map[string]string{"read": "pull", "triage": "triage", "write": "push", "maintain": "maintain", "admin": "admin"}

func ValidOrganization(name string) bool { return identifier.MatchString(name) }

func ValidLogin(name string) bool { return identifier.MatchString(name) }

func ValidRepository(name string) bool {
	return repository.MatchString(name) && name != "." && name != ".."
}

func Load(root fs.FS, file string) (*Org, error) {
	var m manifest
	if err := decode(root, file, &m); err != nil {
		return nil, err
	}
	return m.load(root, file)
}

// ParseStandalone validates a self-contained export before writing it.
func ParseStandalone(data []byte) (*Org, error) {
	var m manifest
	if err := decodeBytes(data, "import", &m); err != nil {
		return nil, err
	}
	if len(m.Include) != 0 {
		return nil, errors.New("standalone configuration cannot include files")
	}
	return m.load(nil, "import")
}

func (m manifest) load(root fs.FS, file string) (*Org, error) {
	if m.Version != 1 || !ValidOrganization(m.Organization) {
		return nil, errors.New("expected version: 1 and a valid organization")
	}
	o := &Org{Name: m.Organization, Management: m.Management}
	seen := map[string]bool{file: true}
	if err := o.merge(m.Fragment); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	for _, pattern := range m.Include {
		if !fs.ValidPath(pattern) {
			return nil, fmt.Errorf("invalid include %q", pattern)
		}
		files, err := fs.Glob(root, pattern)
		if err != nil || len(files) == 0 {
			return nil, fmt.Errorf("invalid or unmatched include %q", pattern)
		}
		for _, name := range files {
			if seen[name] {
				return nil, fmt.Errorf("%s included twice", name)
			}
			seen[name] = true
			var f fragment
			if err := decode(root, name, &f); err != nil {
				return nil, err
			}
			if err := o.merge(f); err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
		}
	}
	for _, section := range []struct {
		name         string
		mode         *Mode
		present      bool
		allowPartial bool
	}{
		{"members", &o.Management.Members, o.Members != nil, false},
		{"teams", &o.Management.Teams, o.Teams != nil, true},
		{"repositories", &o.Management.Repositories, o.Repos != nil, true},
	} {
		switch *section.mode {
		case "":
			*section.mode = Unmanaged
			if section.present {
				*section.mode = Authoritative
			}
		case Authoritative, Partial:
			if *section.mode == Partial && !section.allowPartial {
				return nil, fmt.Errorf("management.%s does not support partial mode", section.name)
			}
			if !section.present {
				return nil, fmt.Errorf("management.%s requires an explicit %s section", section.name, section.name)
			}
		case Unmanaged:
		default:
			return nil, fmt.Errorf("invalid management mode for %s: %q", section.name, *section.mode)
		}
	}
	if err := o.validate(); err != nil {
		return nil, err
	}
	if o.Management.Members == Unmanaged {
		o.Members = nil
	}
	if o.Management.Teams == Unmanaged {
		o.Teams = nil
	}
	if o.Management.Repositories == Unmanaged {
		o.Repos = nil
	}
	return o, nil
}

func (o *Org) RepoManagement(r Repo) Mode {
	if o.Management.Repositories == Unmanaged {
		return Unmanaged
	}
	if r.Management != "" {
		return r.Management
	}
	return o.Management.Repositories
}

func (o *Org) TeamMemberManagement(t Team) Mode {
	if o.Management.Teams == Unmanaged {
		return Unmanaged
	}
	if t.Management.Members != "" {
		return t.Management.Members
	}
	return Authoritative
}

func (o *Org) merge(f fragment) error {
	if f.Members != nil && o.Members == nil {
		o.Members = map[string]Member{}
	}
	if f.Teams != nil && o.Teams == nil {
		o.Teams = map[string]Team{}
	}
	if f.Repositories != nil && o.Repos == nil {
		o.Repos = map[string]Repo{}
	}
	for login, m := range f.Members {
		if !identifier.MatchString(login) || m.ID < 0 || !slices.Contains([]string{"", "member", "admin"}, m.Role) {
			return fmt.Errorf("invalid member %q or role %q", login, m.Role)
		}
		if _, ok := o.Members[Key(login)]; ok {
			return fmt.Errorf("duplicate member %s", login)
		}
		m.Login = login
		m.Admin = m.Role == "admin"
		o.Members[Key(login)] = m
	}
	for slug, t := range f.Teams {
		if _, ok := o.Teams[slug]; ok {
			return fmt.Errorf("duplicate team %s", slug)
		}
		if !identifier.MatchString(slug) || t.ID < 0 || t.Name == "" || !slices.Contains([]string{"", "closed", "secret"}, t.Privacy) || !slices.Contains([]string{"", "notifications_enabled", "notifications_disabled"}, t.Notifications) {
			return fmt.Errorf("invalid settings for team %s", slug)
		}
		if expected := slugify(t.Name); expected != slug {
			return fmt.Errorf("team %s: expected slug %q for name %q", slug, expected, t.Name)
		}
		switch t.Management.Members {
		case "", Authoritative, Unmanaged:
		case Partial:
			return fmt.Errorf("team %s: management.members does not support partial mode", slug)
		default:
			return fmt.Errorf("team %s: invalid management.members mode %q", slug, t.Management.Members)
		}
		if o.Management.Teams == Unmanaged && t.Management.Members == Authoritative {
			return fmt.Errorf("team %s: cannot set management.members to %s when management.teams is unmanaged", slug, t.Management.Members)
		}
		if t.Management.Members == Unmanaged && (t.Members != nil || t.Maintainers != nil) {
			return fmt.Errorf("team %s: cannot declare members or maintainers when management.members is unmanaged", slug)
		}
		o.Teams[slug] = t
	}
	defaults := f.Defaults.Repositories.Teams
	for slug, v := range defaults {
		if (v != "none" && permissions[v] == "") || !identifier.MatchString(slug) {
			return fmt.Errorf("invalid default for team %s", slug)
		}
	}
	for name, g := range f.Repositories {
		if !ValidRepository(name) {
			return fmt.Errorf("invalid repository %q", name)
		}
		if _, ok := o.Repos[Key(name)]; ok {
			return fmt.Errorf("duplicate repository %s", name)
		}
		switch g.Management {
		case "", Authoritative, Partial, Unmanaged:
		default:
			return fmt.Errorf("%s: invalid management mode %q", name, g.Management)
		}
		if o.Management.Repositories == Unmanaged && (g.Management == Authoritative || g.Management == Partial) {
			return fmt.Errorf("%s: cannot set management to %s when management.repositories is unmanaged", name, g.Management)
		}
		r := Repo{Name: name, Management: g.Management, Teams: map[string]string{}, Collaborators: map[string]Collaborator{}}
		mode := o.RepoManagement(r)
		if mode != Unmanaged {
			maps.Copy(r.Teams, defaults)
		}
		maps.Copy(r.Teams, g.Teams)
		for slug, v := range r.Teams {
			if !identifier.MatchString(slug) || (mode == Partial && slug != Key(slug)) {
				return fmt.Errorf("%s: invalid team slug %s", name, slug)
			}
			if v != "none" {
				if permissions[v] == "" {
					return fmt.Errorf("%s: invalid permission for team %s: %s", name, slug, v)
				}
				r.Teams[slug] = permissions[v]
				continue
			}
			delete(r.Teams, slug)
			if mode == Partial {
				if r.RevokedTeams == nil {
					r.RevokedTeams = map[string]bool{}
				}
				r.RevokedTeams[slug] = true
			}
		}
		var collabIDs map[int64]bool
		for login, v := range g.Collaborators {
			key := Key(login)
			if _, ok := r.Collaborators[key]; ok || r.RevokedCollaborators[key] || !identifier.MatchString(login) || (v.Permission != "none" && permissions[v.Permission] == "") || (v.Permission == "none" && (v.Expires.IsSet() || v.ID != 0)) || v.ID < 0 {
				return fmt.Errorf("%s: invalid or duplicate collaborator %s", name, login)
			}
			if v.ID != 0 {
				if collabIDs[v.ID] {
					return fmt.Errorf("%s: duplicate collaborator id %d", name, v.ID)
				}
				if collabIDs == nil {
					collabIDs = map[int64]bool{}
				}
				collabIDs[v.ID] = true
			}
			if v.Permission == "none" {
				if r.RevokedCollaborators == nil {
					r.RevokedCollaborators = map[string]bool{}
				}
				r.RevokedCollaborators[key] = true
				continue
			}
			r.Collaborators[key] = Collaborator{Login: login, ID: v.ID, Permission: permissions[v.Permission], Expires: v.Expires}
		}
		if mode == Unmanaged {
			r = Repo{Name: name, Management: Unmanaged}
		}
		o.Repos[Key(name)] = r
	}
	return nil
}

func validRoles(roles []string) bool {
	seen := map[string]bool{}
	for _, name := range roles {
		if strings.TrimSpace(name) == "" || seen[name] {
			return false
		}
		seen[name] = true
	}
	return true
}

func (o *Org) validate() error {
	admin := false
	ids := map[int64]bool{}
	for _, m := range o.Members {
		if !validRoles(m.OrgRoles) {
			return fmt.Errorf("invalid or duplicate organisation role for %s", m.Login)
		}
		admin = admin || m.Admin
		if m.ID != 0 && ids[m.ID] {
			return fmt.Errorf("duplicate member id %d", m.ID)
		}
		ids[m.ID] = true
	}
	if o.Management.Members == Authoritative && !admin {
		return errors.New("authoritative members require an admin")
	}
	var teamIDs map[int64]bool
	for slug, t := range o.Teams {
		if t.ID != 0 {
			if teamIDs[t.ID] {
				return fmt.Errorf("duplicate team id %d", t.ID)
			}
			if teamIDs == nil {
				teamIDs = map[int64]bool{}
			}
			teamIDs[t.ID] = true
		}
		if !validRoles(t.OrgRoles) || (t.OrgRole != "" && len(t.OrgRoles) > 0) {
			return fmt.Errorf("team %s: invalid or conflicting organisation roles", slug)
		}
		seen := map[string]bool{}
		for _, login := range slices.Concat(t.Members, t.Maintainers) {
			if !identifier.MatchString(login) || seen[Key(login)] {
				return fmt.Errorf("team %s: invalid or duplicate login %s", slug, login)
			}
			seen[Key(login)] = true
			if _, ok := o.Members[Key(login)]; !ok && o.Management.Members == Authoritative && o.Management.Teams != Unmanaged {
				return fmt.Errorf("team %s: undeclared member %s", slug, login)
			}
		}
		for parent := t.Parent; parent != ""; {
			p, ok := o.Teams[parent]
			if !ok && o.Management.Teams == Partial && t.Privacy != "secret" && identifier.MatchString(parent) && parent == Key(parent) {
				t.Depth++
				break
			}
			if !ok || p.Privacy == "secret" || t.Privacy == "secret" {
				return fmt.Errorf("team %s: invalid parent %s", slug, parent)
			}
			t.Depth++
			if t.Depth >= len(o.Teams) {
				return fmt.Errorf("team %s: parent cycle", slug)
			}
			parent = p.Parent
		}
		o.Teams[slug] = t
	}
	accountLogin := map[int64]string{}
	accountID := map[string]int64{}
	if o.Management.Members != Unmanaged {
		for key, m := range o.Members {
			if m.ID != 0 {
				accountLogin[m.ID] = key
				accountID[key] = m.ID
			}
		}
	}
	for _, repoKey := range slices.Sorted(maps.Keys(o.Repos)) {
		r := o.Repos[repoKey]
		for slug := range r.Teams {
			if _, ok := o.Teams[slug]; !ok && o.Management.Teams == Authoritative && o.Management.Repositories != Unmanaged {
				return fmt.Errorf("%s: undeclared team %s", r.Name, slug)
			}
		}
		if o.RepoManagement(r) == Unmanaged {
			continue
		}
		for _, userKey := range slices.Sorted(maps.Keys(r.Collaborators)) {
			c := r.Collaborators[userKey]
			if c.ID == 0 {
				continue
			}
			if prevLogin, ok := accountLogin[c.ID]; ok && prevLogin != userKey {
				return fmt.Errorf("%s: collaborator %s shares id %d with %s", r.Name, c.Login, c.ID, prevLogin)
			}
			if prevID, ok := accountID[userKey]; ok && prevID != c.ID {
				return fmt.Errorf("%s: collaborator %s has conflicting id %d (expected %d)", r.Name, c.Login, c.ID, prevID)
			}
			accountLogin[c.ID] = userKey
			accountID[userKey] = c.ID
		}
	}
	return nil
}

// An omitted role list leaves assignments alone. An explicit [] clears them.
func (o *Org) ManagesRoles() bool {
	for _, m := range o.Members {
		if m.OrgRoles != nil {
			return true
		}
	}
	for _, t := range o.Teams {
		if t.OrgRoles != nil || t.OrgRole != "" {
			return true
		}
	}
	return false
}
