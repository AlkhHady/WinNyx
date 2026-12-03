package collector

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/AlkhHady/WinNyx/internal/model"
)

const (
	defaultMaxWorkers       = 4
	defaultCollectorTimeout = 60 * time.Second
)

// Config controls bounded execution and phase-specific scope parameters.
type Config struct {
	MaxWorkers       int
	CollectorTimeout time.Duration
	Scope            map[string]string
	Progress         func(ProgressEvent)
}

func (c Config) normalized() Config {
	if c.MaxWorkers <= 0 {
		c.MaxWorkers = defaultMaxWorkers
	}
	if c.CollectorTimeout <= 0 {
		c.CollectorTimeout = defaultCollectorTimeout
	}
	return c
}

// Result captures the outcome of a single collector execution.
type Result struct {
	ItemCounts map[string]int
	Errors     []model.CollectionError
	Apply      func(*model.CollectionSnapshot)
}

// Collector defines a single phase-scoped harvesting unit.
type Collector interface {
	ID() string
	Name() string
	Phase() model.Phase
	Run(ctx context.Context, cfg Config) Result
}

// ProgressEvent reports collector lifecycle progress to the interactive UI.
type ProgressEvent struct {
	CollectorID   string
	CollectorName string
	Stage         string
	Completed     int
	Total         int
	ErrorCount    int
	Detail        string
}

// Registry stores phase-scoped collectors.
type Registry struct {
	collectors []Collector
	byID       map[string]struct{}
}

func NewRegistry() *Registry {
	return &Registry{
		byID: make(map[string]struct{}),
	}
}

type funcCollector struct {
	id    string
	name  string
	phase model.Phase
	run   func(context.Context, Config) Result
}

func (c funcCollector) ID() string                                 { return c.id }
func (c funcCollector) Name() string                               { return c.name }
func (c funcCollector) Phase() model.Phase                         { return c.phase }
func (c funcCollector) Run(ctx context.Context, cfg Config) Result { return c.run(ctx, cfg) }

// Register adds a collector to the registry.
// Duplicate IDs or invalid phases fail fast during initialization.
func (r *Registry) Register(c Collector) {
	if c == nil {
		panic("collector: nil collector registration")
	}
	if !c.Phase().Valid() {
		panic(fmt.Sprintf("collector: invalid phase %d for %q", c.Phase(), c.ID()))
	}
	if c.ID() == "" {
		panic("collector: empty collector ID")
	}
	if _, exists := r.byID[c.ID()]; exists {
		panic(fmt.Sprintf("collector: duplicate collector ID %q", c.ID()))
	}
	r.byID[c.ID()] = struct{}{}
	r.collectors = append(r.collectors, c)
}

// CollectorsForPhase returns only the collectors registered for the requested phase.
func (r *Registry) CollectorsForPhase(p model.Phase) []Collector {
	var selected []Collector
	for _, c := range r.collectors {
		if c.Phase() == p {
			selected = append(selected, c)
		}
	}
	return selected
}

type jobOutcome struct {
	collector Collector
	result    Result
}

// RunPhase executes strictly the collectors belonging to phase p with bounded concurrency.
func (r *Registry) RunPhase(
	ctx context.Context,
	p model.Phase,
	cfg Config,
	execCtx model.ExecutionContext,
	onProgress func(ProgressEvent),
) (*model.CollectionSnapshot, error) {
	if !p.Valid() {
		return nil, fmt.Errorf("invalid phase: %d", p)
	}

	cfg = cfg.normalized()
	snap := &model.CollectionSnapshot{
		Phase:      p,
		PhaseName:  p.String(),
		StartedAt:  time.Now().UTC(),
		Context:    execCtx,
		Scope:      copyScope(cfg.Scope),
		ItemCounts: make(map[string]int),
	}

	targets := r.CollectorsForPhase(p)
	if len(targets) == 0 {
		snap.Errors = append(snap.Errors, model.CollectionError{
			Collector: "registry",
			Code:      "NO_COLLECTORS",
			Message:   fmt.Sprintf("no collectors are registered for phase %d (%s)", int(p), p.String()),
			Timestamp: time.Now().UTC(),
		})
		snap.CompletedAt = time.Now().UTC()
		return snap, nil
	}

	workers := cfg.MaxWorkers
	if workers > len(targets) {
		workers = len(targets)
	}

	jobs := make(chan Collector, len(targets))
	outcomes := make(chan jobOutcome, len(targets))

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for c := range jobs {
				if onProgress != nil {
					onProgress(ProgressEvent{
						CollectorID:   c.ID(),
						CollectorName: c.Name(),
						Stage:         "started",
						Total:         len(targets),
					})
				}

				cCtx, cancel := context.WithTimeout(ctx, cfg.CollectorTimeout)
				collectorCfg := cfg
				collectorCfg.Progress = onProgress
				res := runSafely(cCtx, c, collectorCfg)
				cancel()

				if errors.Is(cCtx.Err(), context.DeadlineExceeded) && !hasErrorCode(res.Errors, "TIMEOUT") {
					res.Errors = append(res.Errors, model.CollectionError{
						Collector: c.ID(),
						Code:      "TIMEOUT",
						Message:   fmt.Sprintf("collector timed out after %s", cfg.CollectorTimeout),
						Timestamp: time.Now().UTC(),
					})
				} else if errors.Is(ctx.Err(), context.Canceled) && !hasErrorCode(res.Errors, "CANCELLED") {
					res.Errors = append(res.Errors, model.CollectionError{
						Collector: c.ID(),
						Code:      "CANCELLED",
						Message:   "collection cancelled by user",
						Timestamp: time.Now().UTC(),
					})
				}

				outcomes <- jobOutcome{collector: c, result: res}
			}
		}()
	}

	for _, c := range targets {
		jobs <- c
	}
	close(jobs)

	go func() {
		wg.Wait()
		close(outcomes)
	}()

	completed := 0
	for out := range outcomes {
		completed++
		snap.CollectorsRun++
		if len(out.result.Errors) > 0 {
			snap.CollectorsFailed++
			snap.Errors = append(snap.Errors, out.result.Errors...)
		} else {
			snap.CollectorsSucceeded++
		}

		for k, v := range out.result.ItemCounts {
			snap.ItemCounts[k] += v
		}
		if out.result.Apply != nil {
			out.result.Apply(snap)
		}

		if onProgress != nil {
			stage := "completed"
			if len(out.result.Errors) > 0 {
				stage = "completed_with_errors"
			}
			onProgress(ProgressEvent{
				CollectorID:   out.collector.ID(),
				CollectorName: out.collector.Name(),
				Stage:         stage,
				Completed:     completed,
				Total:         len(targets),
				ErrorCount:    len(out.result.Errors),
			})
		}
	}

	snap.CompletedAt = time.Now().UTC()
	return snap, nil
}

func runSafely(ctx context.Context, c Collector, cfg Config) (res Result) {
	defer func() {
		if r := recover(); r != nil {
			res.Errors = append(res.Errors, model.CollectionError{
				Collector: c.ID(),
				Code:      "INTERNAL_PANIC",
				Message:   fmt.Sprintf("collector recovered from unexpected panic: %v", r),
				Timestamp: time.Now().UTC(),
			})
		}
	}()
	return c.Run(ctx, cfg)
}

func hasErrorCode(errs []model.CollectionError, code string) bool {
	for _, e := range errs {
		if e.Code == code {
			return true
		}
	}
	return false
}

func copyScope(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
