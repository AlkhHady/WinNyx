package model

import "time"

// Severity represents the security impact classification of a finding.
type Severity string

const (
	SeverityCritical      Severity = "Critical"
	SeverityHigh          Severity = "High"
	SeverityMedium        Severity = "Medium"
	SeverityLow           Severity = "Low"
	SeverityInformational Severity = "Informational"
)

// AllSeverities returns severities ordered from highest to lowest impact.
func AllSeverities() []Severity {
	return []Severity{
		SeverityCritical,
		SeverityHigh,
		SeverityMedium,
		SeverityLow,
		SeverityInformational,
	}
}

// Rank returns a numeric sort order (lower is higher severity).
func (s Severity) Rank() int {
	switch s {
	case SeverityCritical:
		return 0
	case SeverityHigh:
		return 1
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 3
	case SeverityInformational:
		return 4
	default:
		return 5
	}
}

// Confidence indicates how strongly collected evidence supports a finding.
type Confidence string

const (
	ConfidenceHigh   Confidence = "High"
	ConfidenceMedium Confidence = "Medium"
	ConfidenceLow    Confidence = "Low"
)

// Rank returns a numeric sort order (lower is higher confidence).
func (c Confidence) Rank() int {
	switch c {
	case ConfidenceHigh:
		return 0
	case ConfidenceMedium:
		return 1
	case ConfidenceLow:
		return 2
	default:
		return 3
	}
}

// ValidationStatus distinguishes confirmed misconfigurations from potential or informational items.
type ValidationStatus string

const (
	StatusConfirmed     ValidationStatus = "Confirmed misconfiguration"
	StatusPotential     ValidationStatus = "Potential security weakness"
	StatusInformational ValidationStatus = "Informational observation"
)

// Finding represents a single deduplicated assessment result with supporting evidence.
type Finding struct {
	ID               string           `json:"id"`
	Title            string           `json:"title"`
	Category         string           `json:"category"`
	Severity         Severity         `json:"severity"`
	Confidence       Confidence       `json:"confidence"`
	Description      string           `json:"description"`
	AffectedObject   string           `json:"affected_object"`
	Evidence         []string         `json:"evidence"`
	SecurityImpact   string           `json:"security_impact"`
	Recommendation   string           `json:"recommendation"`
	ValidationStatus ValidationStatus `json:"validation_status"`
}

// BuildMetadata identifies the WinNyx build shown in the CLI banner and reports.
type BuildMetadata struct {
	ToolName  string `json:"tool_name"`
	Version   string `json:"version"`
	Author    string `json:"author"`
	GitHubURL string `json:"github_url"`
	Copyright string `json:"copyright"`
}

// ReportMetadata captures execution details for an assessment report.
type ReportMetadata struct {
	BuildMetadata
	GeneratedAt      time.Time         `json:"generated_at"`
	DurationMs       int64             `json:"duration_ms"`
	PhaseID          int               `json:"phase_id"`
	PhaseName        string            `json:"phase_name"`
	ExecutionContext ExecutionContext  `json:"execution_context"`
	Scope            map[string]string `json:"scope,omitempty"`
}

// CollectionSummary summarizes collector execution counts and gathered item totals.
type CollectionSummary struct {
	CollectorsRun       int            `json:"collectors_run"`
	CollectorsSucceeded int            `json:"collectors_succeeded"`
	CollectorsFailed    int            `json:"collectors_failed"`
	ItemCounts          map[string]int `json:"item_counts,omitempty"`
}

// FindingsSummary summarizes finding counts overall and by severity.
type FindingsSummary struct {
	Total      int              `json:"total"`
	BySeverity map[Severity]int `json:"by_severity"`
}

// SeverityGroup groups findings under a common severity heading for presentation.
type SeverityGroup struct {
	Severity Severity  `json:"severity"`
	Findings []Finding `json:"findings"`
}

// Report is the complete output schema serialized to JSON and rendered to HTML.
type Report struct {
	Metadata          ReportMetadata    `json:"metadata"`
	CollectionSummary CollectionSummary `json:"collection_summary"`
	FindingsSummary   FindingsSummary   `json:"findings_summary"`
	Findings          []Finding         `json:"findings"`
	Host              *HostData         `json:"host,omitempty"`
	PrivEsc           *PrivEscData      `json:"privesc,omitempty"`
	Directory         *DirectoryData    `json:"directory,omitempty"`
	Errors            []CollectionError `json:"errors,omitempty"`
}
