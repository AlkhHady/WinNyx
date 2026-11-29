package collector

import (
	"context"
	"testing"

	"github.com/AlkhHady/WinNyx/internal/model"
)

func TestRegisterHostCollectorsPhaseScope(t *testing.T) {
	reg := NewRegistry()
	RegisterHostCollectors(reg)

	hostCols := reg.CollectorsForPhase(model.PhaseHostEnum)
	if len(hostCols) != 8 {
		t.Fatalf("expected 8 host collectors, got %d", len(hostCols))
	}

	for _, other := range []model.Phase{model.PhasePrivEsc, model.PhaseADEnum, model.PhaseADAssess} {
		if cols := reg.CollectorsForPhase(other); len(cols) != 0 {
			t.Fatalf("expected 0 collectors registered for phase %s, got %d", other.String(), len(cols))
		}
	}

	snap, err := reg.RunPhase(context.Background(), model.PhaseHostEnum, Config{MaxWorkers: 4}, model.ExecutionContext{Hostname: "TEST"}, nil)
	if err != nil {
		t.Fatalf("RunPhase failed: %v", err)
	}
	if snap.CollectorsRun != 8 {
		t.Fatalf("expected 8 collectors run, got %d", snap.CollectorsRun)
	}
	if snap.Host == nil {
		t.Fatalf("expected HostData struct initialized after PhaseHostEnum run")
	}
}
