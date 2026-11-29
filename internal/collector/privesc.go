package collector

import (
	"context"

	"github.com/AlkhHady/WinNyx/internal/model"
	"github.com/AlkhHady/WinNyx/internal/platform"
)

type privEscCollector struct {
	id   string
	name string
	run  func(ctx context.Context) Result
}

func (c privEscCollector) ID() string         { return c.id }
func (c privEscCollector) Name() string       { return c.name }
func (c privEscCollector) Phase() model.Phase { return model.PhasePrivEsc }
func (c privEscCollector) Run(ctx context.Context, _ Config) Result {
	return c.run(ctx)
}

func ensurePrivEscData(snap *model.CollectionSnapshot) *model.PrivEscData {
	if snap.PrivEsc == nil {
		snap.PrivEsc = &model.PrivEscData{}
	}
	return snap.PrivEsc
}

func RegisterPrivEscCollectors(r *Registry) {
	items := []privEscCollector{
		{
			id:   "privesc.token",
			name: "Token & Privilege Analysis",
			run: func(ctx context.Context) Result {
				tok, errs := platform.CollectTokenContext(ctx)
				counts := map[string]int{}
				if tok != nil {
					counts["token_privileges"] = len(tok.Privileges)
				}
				return Result{
					ItemCounts: counts,
					Errors:     errs,
					Apply: func(s *model.CollectionSnapshot) {
						ensurePrivEscData(s).Token = tok
					},
				}
			},
		},
		{
			id:   "privesc.services",
			name: "Windows Services Assessment",
			run: func(ctx context.Context) Result {
				svcs, errs := platform.CollectPrivEscServices(ctx)
				return Result{
					ItemCounts: map[string]int{"services_audited": len(svcs)},
					Errors:     errs,
					Apply: func(s *model.CollectionSnapshot) {
						ensurePrivEscData(s).Services = svcs
					},
				}
			},
		},
		{
			id:   "privesc.tasks",
			name: "Scheduled Task Assessment",
			run: func(ctx context.Context) Result {
				tasks, errs := platform.CollectPrivEscTasks(ctx)
				return Result{
					ItemCounts: map[string]int{"tasks_audited": len(tasks)},
					Errors:     errs,
					Apply: func(s *model.CollectionSnapshot) {
						ensurePrivEscData(s).ScheduledTasks = tasks
					},
				}
			},
		},
		{
			id:   "privesc.registry",
			name: "Registry Assessment",
			run: func(ctx context.Context) Result {
				regAudit, errs := platform.CollectPrivEscRegistry(ctx)
				counts := map[string]int{}
				if regAudit != nil {
					counts["autoruns_audited"] = len(regAudit.Autoruns)
				}
				return Result{
					ItemCounts: counts,
					Errors:     errs,
					Apply: func(s *model.CollectionSnapshot) {
						ensurePrivEscData(s).Registry = regAudit
					},
				}
			},
		},
		{
			id:   "privesc.filesystem",
			name: "Targeted PATH & Directory Assessment",
			run: func(ctx context.Context) Result {
				paths, errs := platform.CollectPathAudits(ctx)
				return Result{
					ItemCounts: map[string]int{"path_entries_audited": len(paths)},
					Errors:     errs,
					Apply: func(s *model.CollectionSnapshot) {
						ensurePrivEscData(s).PathDirectories = paths
					},
				}
			},
		},
		{
			id:   "privesc.security",
			name: "Local Security Settings Assessment",
			run: func(ctx context.Context) Result {
				sec, secErrs := platform.CollectSecurityConfig(ctx)
				osCtx, osErrs := platform.CollectPrivEscOSContext(ctx)
				errs := append(secErrs, osErrs...)
				return Result{
					ItemCounts: map[string]int{"security_checks": 1},
					Errors:     errs,
					Apply: func(s *model.CollectionSnapshot) {
						pe := ensurePrivEscData(s)
						pe.Security = sec
						pe.OS = osCtx
					},
				}
			},
		},
	}

	for _, c := range items {
		r.Register(c)
	}
}
