package model

import (
	"fmt"
	"strings"
	"time"
)

// Phase identifies one of WinNyx's four selectable assessment phases.
type Phase int

const (
	PhaseHostEnum Phase = 1
	PhasePrivEsc  Phase = 2
	PhaseADEnum   Phase = 3
	PhaseADAssess Phase = 4
)

// AllPhases returns the selectable phases in display order.
func AllPhases() []Phase {
	return []Phase{
		PhaseHostEnum,
		PhasePrivEsc,
		PhaseADEnum,
		PhaseADAssess,
	}
}

// ParsePhase parses a menu choice string into a valid Phase.
func ParsePhase(input string) (Phase, bool) {
	switch strings.TrimSpace(input) {
	case "1":
		return PhaseHostEnum, true
	case "2":
		return PhasePrivEsc, true
	case "3":
		return PhaseADEnum, true
	case "4":
		return PhaseADAssess, true
	default:
		return 0, false
	}
}

// Valid reports whether p is one of the four defined phases.
func (p Phase) Valid() bool {
	return p >= PhaseHostEnum && p <= PhaseADAssess
}

// String returns the display name of the phase.
func (p Phase) String() string {
	switch p {
	case PhaseHostEnum:
		return "Host Enumeration"
	case PhasePrivEsc:
		return "Privilege Escalation Assessment"
	case PhaseADEnum:
		return "Active Directory Enumeration"
	case PhaseADAssess:
		return "Active Directory Security Assessment"
	default:
		return fmt.Sprintf("Unknown Phase (%d)", int(p))
	}
}

// Description returns a short operational summary for interactive selection.
func (p Phase) Description() string {
	switch p {
	case PhaseHostEnum:
		return "Collect local OS, token, process, service, task, network, and security settings"
	case PhasePrivEsc:
		return "Assess local token privileges, service/task ACLs, registry, and targeted path weaknesses"
	case PhaseADEnum:
		return "Perform controlled, read-only LDAP queries for domain objects, SPNs, and trusts"
	case PhaseADAssess:
		return "Analyze AD accounts, Kerberos delegation, object ACLs, privileged groups, and GPOs"
	default:
		return ""
	}
}

// ExecutionContext captures the local host and security context of the run.
type ExecutionContext struct {
	Hostname       string `json:"hostname"`
	Username       string `json:"username"`
	Domain         string `json:"domain,omitempty"`
	IntegrityLevel string `json:"integrity_level,omitempty"`
	Elevated       bool   `json:"elevated"`
	OS             string `json:"os"`
	Arch           string `json:"arch"`
}

// CollectionError records a non-fatal failure or access restriction during collection.
type CollectionError struct {
	Collector string    `json:"collector"`
	Target    string    `json:"target,omitempty"`
	Code      string    `json:"code"`
	Message   string    `json:"message"`
	Timestamp time.Time `json:"timestamp"`
}

// CollectionSnapshot holds normalized collector outputs and errors for a single phase run.
type CollectionSnapshot struct {
	Phase               Phase             `json:"phase"`
	PhaseName           string            `json:"phase_name"`
	StartedAt           time.Time         `json:"started_at"`
	CompletedAt         time.Time         `json:"completed_at"`
	Context             ExecutionContext  `json:"context"`
	Scope               map[string]string `json:"scope,omitempty"`
	CollectorsRun       int               `json:"collectors_run"`
	CollectorsSucceeded int               `json:"collectors_succeeded"`
	CollectorsFailed    int               `json:"collectors_failed"`
	ItemCounts          map[string]int    `json:"item_counts,omitempty"`
	Host                *HostData         `json:"host,omitempty"`
	PrivEsc             *PrivEscData      `json:"privesc,omitempty"`
	Directory           *DirectoryData    `json:"directory,omitempty"`
	Errors              []CollectionError `json:"errors,omitempty"`
}
