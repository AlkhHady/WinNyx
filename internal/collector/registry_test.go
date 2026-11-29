package collector

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AlkhHady/WinNyx/internal/model"
)

type stubCollector struct {
	id    string
	name  string
	phase model.Phase
	fn    func(ctx context.Context, cfg Config) Result
}

func (s stubCollector) ID() string         { return s.id }
func (s stubCollector) Name() string       { return s.name }
func (s stubCollector) Phase() model.Phase { return s.phase }
func (s stubCollector) Run(ctx context.Context, cfg Config) Result {
	return s.fn(ctx, cfg)
}

func TestRegistryPhaseIsolation(t *testing.T) {
	reg := NewRegistry()
	var ran []string

	reg.Register(stubCollector{
		id:    "host.sys",
		name:  "System",
		phase: model.PhaseHostEnum,
		fn: func(ctx context.Context, cfg Config) Result {
			ran = append(ran, "host.sys")
			return Result{ItemCounts: map[string]int{"system": 1}}
		},
	})
	reg.Register(stubCollector{
		id:    "ad.users",
		name:  "AD Users",
		phase: model.PhaseADEnum,
		fn: func(ctx context.Context, cfg Config) Result {
			ran = append(ran, "ad.users")
			return Result{ItemCounts: map[string]int{"users": 10}}
		},
	})

	snap, err := reg.RunPhase(context.Background(), model.PhaseHostEnum, Config{MaxWorkers: 1}, model.ExecutionContext{Hostname: "TESTHOST"}, nil)
	if err != nil {
		t.Fatalf("RunPhase returned unexpected error: %v", err)
	}
	if len(ran) != 1 || ran[0] != "host.sys" {
		t.Fatalf("expected only host.sys to execute, got %v", ran)
	}
	if snap.CollectorsRun != 1 || snap.CollectorsSucceeded != 1 || snap.CollectorsFailed != 0 {
		t.Fatalf("unexpected collector summary: %+v", snap)
	}
	if snap.ItemCounts["system"] != 1 || snap.ItemCounts["users"] != 0 {
		t.Fatalf("unexpected item counts: %+v", snap.ItemCounts)
	}
}

func TestRegistryBoundedConcurrencyAndErrorHandling(t *testing.T) {
	reg := NewRegistry()
	var active atomic.Int32
	var maxObserved atomic.Int32

	recordConcurrency := func() {
		cur := active.Add(1)
		for {
			prev := maxObserved.Load()
			if cur <= prev || maxObserved.CompareAndSwap(prev, cur) {
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
		active.Add(-1)
	}

	for i := 0; i < 5; i++ {
		id := string(rune('a' + i))
		reg.Register(stubCollector{
			id:    "c." + id,
			name:  "Collector " + id,
			phase: model.PhasePrivEsc,
			fn: func(ctx context.Context, cfg Config) Result {
				recordConcurrency()
				if id == "c" {
					return Result{
						Errors: []model.CollectionError{{
							Collector: "c.c",
							Code:      "ACCESS_DENIED",
							Message:   "denied",
							Timestamp: time.Now().UTC(),
						}},
					}
				}
				if id == "d" {
					panic("simulated panic")
				}
				return Result{ItemCounts: map[string]int{"checks": 1}}
			},
		})
	}

	snap, err := reg.RunPhase(context.Background(), model.PhasePrivEsc, Config{MaxWorkers: 2}, model.ExecutionContext{Hostname: "WIN11"}, nil)
	if err != nil {
		t.Fatalf("RunPhase failed: %v", err)
	}
	if maxObserved.Load() > 2 {
		t.Fatalf("bounded concurrency exceeded limit 2: max=%d", maxObserved.Load())
	}
	if snap.CollectorsRun != 5 || snap.CollectorsSucceeded != 3 || snap.CollectorsFailed != 2 {
		t.Fatalf("unexpected counts: run=%d ok=%d fail=%d", snap.CollectorsRun, snap.CollectorsSucceeded, snap.CollectorsFailed)
	}
	if len(snap.Errors) != 2 {
		t.Fatalf("expected 2 collection errors (denied + panic), got %d", len(snap.Errors))
	}
}

func TestRegistryEmptyPhaseReportsLimitation(t *testing.T) {
	reg := NewRegistry()
	snap, err := reg.RunPhase(context.Background(), model.PhaseADAssess, Config{}, model.ExecutionContext{Hostname: "DC01"}, nil)
	if err != nil {
		t.Fatalf("RunPhase failed: %v", err)
	}
	if len(snap.Errors) != 1 || snap.Errors[0].Code != "NO_COLLECTORS" {
		t.Fatalf("expected NO_COLLECTORS error, got %+v", snap.Errors)
	}
}

func TestRegistryTimeoutAndCancellation(t *testing.T) {
	reg := NewRegistry()
	reg.Register(stubCollector{
		id:    "slow",
		name:  "Slow Collector",
		phase: model.PhaseHostEnum,
		fn: func(ctx context.Context, cfg Config) Result {
			<-ctx.Done()
			return Result{}
		},
	})

	snap, err := reg.RunPhase(
		context.Background(),
		model.PhaseHostEnum,
		Config{CollectorTimeout: 20 * time.Millisecond},
		model.ExecutionContext{Hostname: "HOST1"},
		nil,
	)
	if err != nil {
		t.Fatalf("RunPhase failed: %v", err)
	}
	if len(snap.Errors) != 1 || snap.Errors[0].Code != "TIMEOUT" {
		t.Fatalf("expected TIMEOUT error, got %+v", snap.Errors)
	}
}
