package collector

import (
	"context"

	"github.com/AlkhHady/WinNyx/internal/model"
	"github.com/AlkhHady/WinNyx/internal/platform"
)

func runDirectoryCollector(ctx context.Context, cfg Config, id, name string, countFn func(*model.DirectoryData) map[string]int) Result {
	data, errs := platform.CollectDirectory(ctx, cfg.Scope["dc"], cfg.Scope["base_dn"], func(detail string) {
		if cfg.Progress != nil {
			cfg.Progress(ProgressEvent{CollectorID: id, CollectorName: name, Stage: "detail", Detail: detail})
		}
	})
	counts := make(map[string]int)
	if data != nil {
		counts = countFn(data)
	}
	return Result{ItemCounts: counts, Errors: errs, Apply: func(snap *model.CollectionSnapshot) { snap.Directory = data }}
}

func RegisterDirectoryCollectors(r *Registry) {
	const id, name = "ad.enumeration", "Active Directory Enumeration"
	r.Register(funcCollector{
		id:    id,
		name:  name,
		phase: model.PhaseADEnum,
		run: func(ctx context.Context, cfg Config) Result {
			return runDirectoryCollector(ctx, cfg, id, name, func(d *model.DirectoryData) map[string]int {
				return map[string]int{
					"domain_users":            len(d.Users),
					"domain_groups":           len(d.Groups),
					"domain_computers":        len(d.Computers),
					"organizational_units":    len(d.OUs),
					"group_policy_objects":    len(d.GPOs),
					"service_principal_names": len(d.SPNs),
					"domain_trusts":           len(d.Trusts),
				}
			})
		},
	})
}

func RegisterADAssessmentCollectors(r *Registry) {
	const id, name = "ad.assessment", "Active Directory Security Data"
	r.Register(funcCollector{
		id:    id,
		name:  name,
		phase: model.PhaseADAssess,
		run: func(ctx context.Context, cfg Config) Result {
			return runDirectoryCollector(ctx, cfg, id, name, func(d *model.DirectoryData) map[string]int {
				return map[string]int{
					"users_assessed":                len(d.Users),
					"groups_assessed":               len(d.Groups),
					"computers_assessed":            len(d.Computers),
					"organizational_units_assessed": len(d.OUs),
					"group_policy_objects_assessed": len(d.GPOs),
					"trusts_assessed":               len(d.Trusts),
				}
			})
		},
	})
}
