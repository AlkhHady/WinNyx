package collector

import (
	"context"
	"testing"

	"github.com/AlkhHady/WinNyx/internal/model"
)

func TestRegisterPrivEscCollectorsPhaseScope(t *testing.T) {
	reg := NewRegistry()
	RegisterPrivEscCollectors(reg)

	cols := reg.CollectorsForPhase(model.PhasePrivEsc)
	if len(cols) != 6 {
		t.Fatalf("expected 6 privesc collectors, got %d", len(cols))
	}
	for _, other := range []model.Phase{model.PhaseHostEnum, model.PhaseADEnum, model.PhaseADAssess} {
		if got := reg.CollectorsForPhase(other); len(got) != 0 {
			t.Fatalf("expected 0 collectors for %s, got %d", other.String(), len(got))
		}
	}

	snap, err := reg.RunPhase(context.Background(), model.PhasePrivEsc, Config{MaxWorkers: 4}, model.ExecutionContext{Hostname: "TEST"}, nil)
	if err != nil {
		t.Fatalf("RunPhase failed: %v", err)
	}
	if snap.CollectorsRun != 6 || snap.PrivEsc == nil {
		t.Fatalf("unexpected PhasePrivEsc snapshot: run=%d privesc=%v", snap.CollectorsRun, snap.PrivEsc)
	}
}

func TestRegisterDirectoryCollectorsPhaseScope(t *testing.T) {
	reg := NewRegistry()
	RegisterDirectoryCollectors(reg)
	cols := reg.CollectorsForPhase(model.PhaseADEnum)
	if len(cols) != 1 || cols[0].ID() != "ad.enumeration" {
		t.Fatalf("unexpected AD enumeration collectors: %+v", cols)
	}
	if len(reg.CollectorsForPhase(model.PhaseADAssess)) != 0 {
		t.Fatal("AD enumeration registration must not add security assessment collectors")
	}
}

func TestRegisterADAssessmentCollectorsPhaseScope(t *testing.T) {
	reg := NewRegistry()
	RegisterADAssessmentCollectors(reg)
	cols := reg.CollectorsForPhase(model.PhaseADAssess)
	if len(cols) != 1 || cols[0].ID() != "ad.assessment" {
		t.Fatalf("unexpected AD assessment collectors: %+v", cols)
	}
	if len(reg.CollectorsForPhase(model.PhaseADEnum)) != 0 {
		t.Fatal("AD assessment registration must not add enumeration collectors")
	}
}
