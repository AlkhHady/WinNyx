package collector

import (
	"context"

	"github.com/AlkhHady/WinNyx/internal/model"
	"github.com/AlkhHady/WinNyx/internal/platform"
)

type adAssessmentCollector struct{}

func (adAssessmentCollector) ID() string         { return "ad.assessment" }
func (adAssessmentCollector) Name() string       { return "Active Directory Security Data" }
func (adAssessmentCollector) Phase() model.Phase { return model.PhaseADAssess }
func (adAssessmentCollector) Run(ctx context.Context, cfg Config) Result {
	data, errs := platform.CollectDirectory(ctx, cfg.Scope["dc"], cfg.Scope["base_dn"], func(detail string) {
		if cfg.Progress != nil {
			cfg.Progress(ProgressEvent{CollectorID: "ad.assessment", CollectorName: "Active Directory Security Data", Stage: "detail", Detail: detail})
		}
	})
	counts := make(map[string]int)
	if data != nil {
		counts["users_assessed"] = len(data.Users)
		counts["groups_assessed"] = len(data.Groups)
		counts["computers_assessed"] = len(data.Computers)
		counts["organizational_units_assessed"] = len(data.OUs)
		counts["group_policy_objects_assessed"] = len(data.GPOs)
		counts["trusts_assessed"] = len(data.Trusts)
	}
	return Result{ItemCounts: counts, Errors: errs, Apply: func(snap *model.CollectionSnapshot) { snap.Directory = data }}
}

func RegisterADAssessmentCollectors(r *Registry) {
	r.Register(adAssessmentCollector{})
}
