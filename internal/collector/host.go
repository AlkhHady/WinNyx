package collector

import (
	"context"

	"github.com/AlkhHady/WinNyx/internal/model"
	"github.com/AlkhHady/WinNyx/internal/platform"
)

type hostCollector struct {
	id   string
	name string
	run  func(ctx context.Context) Result
}

func (c hostCollector) ID() string         { return c.id }
func (c hostCollector) Name() string       { return c.name }
func (c hostCollector) Phase() model.Phase { return model.PhaseHostEnum }
func (c hostCollector) Run(ctx context.Context, _ Config) Result {
	return c.run(ctx)
}

func ensureHostData(snap *model.CollectionSnapshot) *model.HostData {
	if snap.Host == nil {
		snap.Host = &model.HostData{}
	}
	return snap.Host
}

func RegisterHostCollectors(r *Registry) {
	items := []hostCollector{
		{
			id:   "host.system",
			name: "System Information",
			run: func(ctx context.Context) Result {
				sys, errs := platform.CollectSystemInfo(ctx)
				counts := map[string]int{}
				if sys != nil {
					counts["hotfixes"] = len(sys.Hotfixes)
				}
				return Result{
					ItemCounts: counts,
					Errors:     errs,
					Apply: func(s *model.CollectionSnapshot) {
						ensureHostData(s).System = sys
					},
				}
			},
		},
		{
			id:   "host.users",
			name: "Users & Local Groups",
			run: func(ctx context.Context) Result {
				ug, errs := platform.CollectUsersAndGroups(ctx)
				counts := map[string]int{}
				if ug != nil {
					counts["local_users"] = len(ug.LocalUsers)
					counts["local_groups"] = len(ug.LocalGroups)
					counts["token_privileges"] = len(ug.TokenPrivileges)
				}
				return Result{
					ItemCounts: counts,
					Errors:     errs,
					Apply: func(s *model.CollectionSnapshot) {
						ensureHostData(s).UsersAndGroups = ug
					},
				}
			},
		},
		{
			id:   "host.processes",
			name: "Running Processes",
			run: func(ctx context.Context) Result {
				procs, errs := platform.CollectProcesses(ctx)
				return Result{
					ItemCounts: map[string]int{"processes": len(procs)},
					Errors:     errs,
					Apply: func(s *model.CollectionSnapshot) {
						ensureHostData(s).Processes = procs
					},
				}
			},
		},
		{
			id:   "host.services",
			name: "Windows Services",
			run: func(ctx context.Context) Result {
				svcs, errs := platform.CollectServices(ctx)
				return Result{
					ItemCounts: map[string]int{"services": len(svcs)},
					Errors:     errs,
					Apply: func(s *model.CollectionSnapshot) {
						ensureHostData(s).Services = svcs
					},
				}
			},
		},
		{
			id:   "host.tasks",
			name: "Scheduled Tasks",
			run: func(ctx context.Context) Result {
				tasks, errs := platform.CollectScheduledTasks(ctx)
				return Result{
					ItemCounts: map[string]int{"scheduled_tasks": len(tasks)},
					Errors:     errs,
					Apply: func(s *model.CollectionSnapshot) {
						ensureHostData(s).ScheduledTasks = tasks
					},
				}
			},
		},
		{
			id:   "host.software",
			name: "Installed Software",
			run: func(ctx context.Context) Result {
				sw, errs := platform.CollectSoftware(ctx)
				return Result{
					ItemCounts: map[string]int{"software": len(sw)},
					Errors:     errs,
					Apply: func(s *model.CollectionSnapshot) {
						ensureHostData(s).Software = sw
					},
				}
			},
		},
		{
			id:   "host.network",
			name: "Network & Shares",
			run: func(ctx context.Context) Result {
				netInfo, errs := platform.CollectNetwork(ctx)
				counts := map[string]int{}
				if netInfo != nil {
					counts["network_interfaces"] = len(netInfo.Interfaces)
					counts["tcp_connections"] = len(netInfo.TCPConnections)
					counts["mapped_drives"] = len(netInfo.MappedDrives)
					counts["network_shares"] = len(netInfo.Shares)
				}
				return Result{
					ItemCounts: counts,
					Errors:     errs,
					Apply: func(s *model.CollectionSnapshot) {
						ensureHostData(s).Network = netInfo
					},
				}
			},
		},
		{
			id:   "host.security",
			name: "Security Configuration",
			run: func(ctx context.Context) Result {
				sec, errs := platform.CollectSecurityConfig(ctx)
				return Result{
					ItemCounts: map[string]int{"security_configs": 1},
					Errors:     errs,
					Apply: func(s *model.CollectionSnapshot) {
						ensureHostData(s).Security = sec
					},
				}
			},
		},
	}

	for _, c := range items {
		r.Register(c)
	}
}
