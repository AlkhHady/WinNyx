package collector

import (
	"context"

	"github.com/AlkhHady/WinNyx/internal/model"
	"github.com/AlkhHady/WinNyx/internal/platform"
)

type directoryCollector struct{}

func (directoryCollector) ID() string         { return "ad.enumeration" }
func (directoryCollector) Name() string       { return "Active Directory Enumeration" }
func (directoryCollector) Phase() model.Phase { return model.PhaseADEnum }
func (directoryCollector) Run(ctx context.Context, cfg Config) Result {
	data, errs := platform.CollectDirectory(ctx, cfg.Scope["dc"], cfg.Scope["base_dn"], func(detail string) {
		if cfg.Progress != nil {
			cfg.Progress(ProgressEvent{CollectorID: "ad.enumeration", CollectorName: "Active Directory Enumeration", Stage: "detail", Detail: detail})
		}
	})
	counts := make(map[string]int)
	if data != nil {
		counts["domain_users"] = len(data.Users)
		counts["domain_groups"] = len(data.Groups)
		counts["domain_computers"] = len(data.Computers)
		counts["organizational_units"] = len(data.OUs)
		counts["group_policy_objects"] = len(data.GPOs)
		counts["service_principal_names"] = len(data.SPNs)
		counts["domain_trusts"] = len(data.Trusts)
	}
	return Result{ItemCounts: counts, Errors: errs, Apply: func(snap *model.CollectionSnapshot) { snap.Directory = data }}
}

func RegisterDirectoryCollectors(r *Registry) {
	r.Register(directoryCollector{})
}
