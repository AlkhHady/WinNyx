package assessment

import (
	"testing"
	"time"

	"github.com/AlkhHady/WinNyx/internal/model"
)

type stubRule struct {
	id    string
	phase model.Phase
	fn    func(snap *model.CollectionSnapshot) []model.Finding
}

func (r stubRule) ID() string                                              { return r.id }
func (r stubRule) Phase() model.Phase                                      { return r.phase }
func (r stubRule) Evaluate(snap *model.CollectionSnapshot) []model.Finding { return r.fn(snap) }

func TestEngineDeduplicatesNormalizesAndSorts(t *testing.T) {
	eng := NewEngine()

	eng.RegisterRule(stubRule{
		id:    "PE-002",
		phase: model.PhasePrivEsc,
		fn: func(snap *model.CollectionSnapshot) []model.Finding {
			return []model.Finding{
				{
					ID:               "PE-002",
					Title:            "  Unquoted Service Path  ",
					Category:         "Services",
					Severity:         model.SeverityMedium,
					Confidence:       model.ConfidenceMedium,
					AffectedObject:   `HKLM\SYSTEM\CurrentControlSet\Services\DemoSvc`,
					Evidence:         []string{" ImagePath=C:\\Program Files\\Demo\\svc.exe ", "Start=Auto"},
					ValidationStatus: model.StatusPotential,
				},
				{
					ID:               "pe-002",
					Title:            "Unquoted Service Path",
					Category:         "Services",
					Severity:         model.SeverityHigh,
					Confidence:       model.ConfidenceHigh,
					AffectedObject:   `hklm\system\currentcontrolset\services\demosvc`,
					Evidence:         []string{"Start=Auto", "WritableParent=C:\\Program Files\\Demo"},
					ValidationStatus: model.StatusConfirmed,
				},
			}
		},
	})

	eng.RegisterRule(stubRule{
		id:    "PE-001",
		phase: model.PhasePrivEsc,
		fn: func(snap *model.CollectionSnapshot) []model.Finding {
			return []model.Finding{{
				ID:               "PE-001",
				Title:            "AlwaysInstallElevated Enabled",
				Category:         "Registry",
				Severity:         model.SeverityCritical,
				Confidence:       model.ConfidenceHigh,
				AffectedObject:   `HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer`,
				Evidence:         []string{"AlwaysInstallElevated=1"},
				ValidationStatus: model.StatusConfirmed,
			}}
		},
	})

	eng.RegisterRule(stubRule{
		id:    "AD-001",
		phase: model.PhaseADAssess,
		fn: func(snap *model.CollectionSnapshot) []model.Finding {
			t.Fatal("AD rule should not run for Privilege Escalation phase")
			return nil
		},
	})

	start := time.Date(2026, 11, 29, 14, 0, 0, 0, time.UTC)
	snap := &model.CollectionSnapshot{
		Phase:               model.PhasePrivEsc,
		PhaseName:           model.PhasePrivEsc.String(),
		StartedAt:           start,
		CompletedAt:         start.Add(250 * time.Millisecond),
		Context:             model.ExecutionContext{Hostname: "WKSTN-01", Username: "alice"},
		CollectorsRun:       2,
		CollectorsSucceeded: 2,
	}

	rep := eng.Analyze(model.BuildMetadata{ToolName: "WinNyx", Version: "0.1.0"}, snap)

	if rep.FindingsSummary.Total != 2 {
		t.Fatalf("expected 2 deduplicated findings, got %d", rep.FindingsSummary.Total)
	}
	if rep.Findings[0].ID != "PE-001" || rep.Findings[0].Severity != model.SeverityCritical {
		t.Fatalf("expected Critical PE-001 first, got %+v", rep.Findings[0])
	}
	if rep.Findings[1].Severity != model.SeverityHigh || rep.Findings[1].Confidence != model.ConfidenceHigh {
		t.Fatalf("expected deduplicated PE-002 to retain High severity/confidence, got %+v", rep.Findings[1])
	}
	if len(rep.Findings[1].Evidence) != 3 {
		t.Fatalf("expected 3 unique merged evidence items, got %v", rep.Findings[1].Evidence)
	}
	if rep.Metadata.DurationMs != 250 {
		t.Fatalf("expected duration 250ms, got %d", rep.Metadata.DurationMs)
	}
}
