package assessment

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/AlkhHady/WinNyx/internal/model"
)

// Rule evaluates normalized snapshot data and emits findings for a specific phase.
type Rule interface {
	ID() string
	Phase() model.Phase
	Evaluate(snap *model.CollectionSnapshot) []model.Finding
}

// Engine evaluates phase-scoped rules, deduplicates findings, and builds a Report.
type Engine struct {
	rules []Rule
	byID  map[string]struct{}
}

func NewEngine() *Engine {
	return &Engine{
		byID: make(map[string]struct{}),
	}
}

type funcRule struct {
	id    string
	phase model.Phase
	fn    func(*model.CollectionSnapshot) []model.Finding
}

func (r funcRule) ID() string                                              { return r.id }
func (r funcRule) Phase() model.Phase                                      { return r.phase }
func (r funcRule) Evaluate(snap *model.CollectionSnapshot) []model.Finding { return r.fn(snap) }

func registerPhaseRules(e *Engine, phase model.Phase, rules []struct {
	id string
	fn func(*model.CollectionSnapshot) []model.Finding
}) {
	for _, r := range rules {
		e.RegisterRule(funcRule{id: r.id, phase: phase, fn: r.fn})
	}
}

// RegisterRule adds a deterministic assessment rule to the engine.
func (e *Engine) RegisterRule(r Rule) {
	if r == nil {
		panic("assessment: nil rule registration")
	}
	if !r.Phase().Valid() {
		panic(fmt.Sprintf("assessment: invalid phase %d for rule %q", r.Phase(), r.ID()))
	}
	if r.ID() == "" {
		panic("assessment: empty rule ID")
	}
	if _, exists := e.byID[r.ID()]; exists {
		panic(fmt.Sprintf("assessment: duplicate rule ID %q", r.ID()))
	}
	e.byID[r.ID()] = struct{}{}
	e.rules = append(e.rules, r)
}

// Analyze processes a CollectionSnapshot and produces a complete model.Report.
func (e *Engine) Analyze(meta model.BuildMetadata, snap *model.CollectionSnapshot) model.Report {
	if snap == nil {
		snap = &model.CollectionSnapshot{}
	}

	var rawFindings []model.Finding
	for _, r := range e.rules {
		if r.Phase() == snap.Phase {
			rawFindings = append(rawFindings, r.Evaluate(snap)...)
		}
	}

	deduped := deduplicateAndSort(rawFindings)
	bySev := make(map[model.Severity]int, len(model.AllSeverities()))
	for _, s := range model.AllSeverities() {
		bySev[s] = 0
	}
	for _, f := range deduped {
		bySev[f.Severity]++
	}

	completedAt := snap.CompletedAt
	if completedAt.IsZero() {
		completedAt = time.Now().UTC()
	}
	startedAt := snap.StartedAt
	if startedAt.IsZero() {
		startedAt = completedAt
	}
	durationMs := completedAt.Sub(startedAt).Milliseconds()
	if durationMs < 0 {
		durationMs = 0
	}

	return model.Report{
		Metadata: model.ReportMetadata{
			BuildMetadata:    meta,
			GeneratedAt:      completedAt,
			DurationMs:       durationMs,
			PhaseID:          int(snap.Phase),
			PhaseName:        snap.Phase.String(),
			ExecutionContext: snap.Context,
			Scope:            snap.Scope,
		},
		CollectionSummary: model.CollectionSummary{
			CollectorsRun:       snap.CollectorsRun,
			CollectorsSucceeded: snap.CollectorsSucceeded,
			CollectorsFailed:    snap.CollectorsFailed,
			ItemCounts:          snap.ItemCounts,
		},
		FindingsSummary: model.FindingsSummary{
			Total:      len(deduped),
			BySeverity: bySev,
		},
		Findings:  deduped,
		Host:      snap.Host,
		PrivEsc:   snap.PrivEsc,
		Directory: snap.Directory,
		Errors:    snap.Errors,
	}
}

// GroupBySeverity groups findings into severity buckets ordered Critical -> Informational.
func GroupBySeverity(findings []model.Finding) []model.SeverityGroup {
	buckets := make(map[model.Severity][]model.Finding)
	for _, f := range findings {
		buckets[f.Severity] = append(buckets[f.Severity], f)
	}

	var groups []model.SeverityGroup
	for _, sev := range model.AllSeverities() {
		if list := buckets[sev]; len(list) > 0 {
			groups = append(groups, model.SeverityGroup{
				Severity: sev,
				Findings: list,
			})
		}
	}
	return groups
}

func deduplicateAndSort(in []model.Finding) []model.Finding {
	type dedupKey struct {
		id     string
		object string
	}

	index := make(map[dedupKey]int, len(in))
	out := make([]model.Finding, 0, len(in))

	for _, f := range in {
		f = normalizeFinding(f)
		key := dedupKey{
			id:     strings.ToUpper(f.ID),
			object: strings.ToLower(f.AffectedObject),
		}
		if existingIdx, exists := index[key]; exists {
			existing := &out[existingIdx]
			if f.Severity.Rank() < existing.Severity.Rank() {
				existing.Severity = f.Severity
			}
			if f.Confidence.Rank() < existing.Confidence.Rank() {
				existing.Confidence = f.Confidence
			}
			existing.Evidence = mergeUniqueStrings(existing.Evidence, f.Evidence)
			continue
		}
		index[key] = len(out)
		out = append(out, f)
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Severity.Rank() != out[j].Severity.Rank() {
			return out[i].Severity.Rank() < out[j].Severity.Rank()
		}
		if out[i].Confidence.Rank() != out[j].Confidence.Rank() {
			return out[i].Confidence.Rank() < out[j].Confidence.Rank()
		}
		if out[i].ID != out[j].ID {
			return out[i].ID < out[j].ID
		}
		return out[i].AffectedObject < out[j].AffectedObject
	})

	return out
}

func normalizeFinding(f model.Finding) model.Finding {
	f.ID = strings.TrimSpace(f.ID)
	f.Title = strings.TrimSpace(f.Title)
	f.Category = strings.TrimSpace(f.Category)
	f.Description = strings.TrimSpace(f.Description)
	f.AffectedObject = strings.TrimSpace(f.AffectedObject)
	f.SecurityImpact = strings.TrimSpace(f.SecurityImpact)
	f.Recommendation = strings.TrimSpace(f.Recommendation)
	f.Evidence = mergeUniqueStrings(nil, f.Evidence)
	if f.Severity == "" {
		f.Severity = model.SeverityInformational
	}
	if f.Confidence == "" {
		f.Confidence = model.ConfidenceLow
	}
	if f.ValidationStatus == "" {
		f.ValidationStatus = model.StatusInformational
	}
	return f
}

func mergeUniqueStrings(base, extra []string) []string {
	seen := make(map[string]struct{}, len(base)+len(extra))
	merged := make([]string, 0, len(base)+len(extra))
	for _, list := range [][]string{base, extra} {
		for _, item := range list {
			trimmed := strings.TrimSpace(item)
			if trimmed == "" {
				continue
			}
			if _, ok := seen[trimmed]; ok {
				continue
			}
			seen[trimmed] = struct{}{}
			merged = append(merged, trimmed)
		}
	}
	return merged
}
