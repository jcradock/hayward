package access

import "strings"

// ChangeKind categorises a planned change as an addition, modification, or removal.
type ChangeKind string

const (
	KindAddition     ChangeKind = "addition"
	KindModification ChangeKind = "modification"
	KindRemoval      ChangeKind = "removal"
)

// Classification describes a planned change's action kind and risk profile.
type Classification struct {
	Kind       ChangeKind
	Risky      bool
	RiskReason string
}

// Summary aggregates plan counts for human and machine-readable output.
type Summary struct {
	TotalChanges  int
	Additions     int
	Modifications int
	Removals      int
	Risky         int
	Blocked       int
	Renamed       int
	Waiting       int
	Undeclared    int
	InSync        bool
}

// String returns a stable snake_case identifier for an operation.
func (o Op) String() string {
	switch o {
	case CreateTeam:
		return "create_team"
	case UpdateTeam:
		return "update_team"
	case RemoveMember:
		return "remove_member"
	case ConvertMember:
		return "convert_member"
	case SetMemberRole:
		return "set_member_role"
	case Invite:
		return "invite"
	case SetTeamMember:
		return "set_team_member"
	case RemoveTeamMember:
		return "remove_team_member"
	case AddTeamRole:
		return "add_team_role"
	case RemoveTeamRole:
		return "remove_team_role"
	case AddUserRole:
		return "add_user_role"
	case RemoveUserRole:
		return "remove_user_role"
	case SetTeamRepo:
		return "set_team_repo"
	case RemoveTeamRepo:
		return "remove_team_repo"
	case SetCollaborator:
		return "set_collaborator"
	case RemoveCollaborator:
		return "remove_collaborator"
	case CancelRepoInvitation:
		return "cancel_repo_invitation"
	case DeleteTeam:
		return "delete_team"
	default:
		return "unknown"
	}
}

// Classify categorises a planned change into addition, modification, or removal
// and flags high-impact operations as risky with a concise explanation.
func Classify(c Change) Classification {
	switch c.Op {
	case CreateTeam:
		return Classification{Kind: KindAddition}
	case UpdateTeam:
		return Classification{Kind: KindModification}
	case RemoveMember:
		if strings.HasPrefix(c.Text, "cancel ") {
			return Classification{Kind: KindRemoval}
		}
		return Classification{Kind: KindRemoval, Risky: true, RiskReason: "removes organisation member"}
	case ConvertMember:
		return Classification{Kind: KindRemoval, Risky: true, RiskReason: "removes organisation membership"}
	case SetMemberRole:
		if c.Permission == "admin" {
			return Classification{Kind: KindModification, Risky: true, RiskReason: "grants organisation admin"}
		}
		return Classification{Kind: KindModification, Risky: true, RiskReason: "removes organisation admin"}
	case Invite:
		if c.Permission == "admin" {
			return Classification{Kind: KindAddition, Risky: true, RiskReason: "invites as organisation admin"}
		}
		return Classification{Kind: KindAddition}
	case SetTeamMember:
		if strings.HasPrefix(c.Text, "make ") {
			return Classification{Kind: KindModification}
		}
		return Classification{Kind: KindAddition}
	case RemoveTeamMember:
		return Classification{Kind: KindRemoval}
	case AddTeamRole:
		return Classification{Kind: KindAddition, Risky: true, RiskReason: "grants organisation role"}
	case RemoveTeamRole:
		return Classification{Kind: KindRemoval}
	case AddUserRole:
		return Classification{Kind: KindAddition, Risky: true, RiskReason: "grants organisation role"}
	case RemoveUserRole:
		return Classification{Kind: KindRemoval}
	case SetTeamRepo:
		kind := KindAddition
		if strings.Contains(c.Text, " (was ") {
			kind = KindModification
		}
		if c.Permission == "admin" {
			return Classification{Kind: kind, Risky: true, RiskReason: "grants repository admin"}
		}
		return Classification{Kind: kind}
	case RemoveTeamRepo:
		return Classification{Kind: KindRemoval}
	case SetCollaborator:
		kind := KindAddition
		if strings.Contains(c.Text, " (was ") {
			kind = KindModification
		}
		if c.Permission == "admin" {
			return Classification{Kind: kind, Risky: true, RiskReason: "grants repository admin"}
		}
		return Classification{Kind: kind}
	case RemoveCollaborator, CancelRepoInvitation:
		return Classification{Kind: KindRemoval}
	case DeleteTeam:
		return Classification{Kind: KindRemoval, Risky: true, RiskReason: "deletes team and all its access"}
	default:
		if c.Removal {
			return Classification{Kind: KindRemoval}
		}
		return Classification{Kind: KindAddition}
	}
}

// Summarize computes aggregate counts for the plan.
func (p *Plan) Summarize() Summary {
	return p.summarize(Classify)
}

func (p *Plan) summarize(classify func(Change) Classification) Summary {
	s := Summary{
		TotalChanges: len(p.Changes),
		Blocked:      len(p.Blocked),
		Renamed:      len(p.Renamed),
		Waiting:      len(p.Waiting),
		Undeclared:   len(p.Undeclared),
	}
	for _, change := range p.Changes {
		cl := classify(change)
		switch cl.Kind {
		case KindAddition:
			s.Additions++
		case KindModification:
			s.Modifications++
		case KindRemoval:
			s.Removals++
		}
		if cl.Risky {
			s.Risky++
		}
	}
	s.InSync = s.TotalChanges+s.Blocked+s.Renamed+s.Waiting+s.Undeclared == 0
	return s
}
