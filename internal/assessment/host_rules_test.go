package assessment

import (
	"testing"

	"github.com/AlkhHady/WinNyx/internal/model"
)

func boolPtr(b bool) *bool    { return &b }
func u32Ptr(v uint32) *uint32 { return &v }

func TestRegisterHostRulesProducesAccurateFindings(t *testing.T) {
	eng := NewEngine()
	RegisterHostRules(eng)

	snap := &model.CollectionSnapshot{
		Phase: model.PhaseHostEnum,
		Host: &model.HostData{
			Network: &model.NetworkInfo{
				Shares: []model.NetworkShare{
					{Name: "C$", Type: "Disk (Special)", Path: `C:\`},
					{Name: "IPC$", Type: "IPC (Special)"},
					{Name: "SharedTools", Type: "Disk", Path: `D:\Tools`},
				},
			},
			Security: &model.SecurityConfig{
				Defender: &model.DefenderConfig{
					RealTimeProtection: boolPtr(false),
					Source:             "Registry",
				},
				Firewall: []model.FirewallProfile{
					{Name: "Domain", Enabled: boolPtr(true), Source: "COM"},
					{Name: "Public", Enabled: boolPtr(false), Source: "COM"},
				},
				SMB: &model.SMBConfig{
					SMB1Enabled:          boolPtr(true),
					ServerRequireSigning: boolPtr(false),
				},
				RDP: &model.RDPConfig{
					Enabled:    true,
					NLAEnabled: boolPtr(false),
					Port:       3389,
				},
				UAC: &model.UACConfig{
					Enabled:                       boolPtr(false),
					LocalAccountTokenFilterPolicy: u32Ptr(1),
				},
			},
		},
	}

	rep := eng.Analyze(model.BuildMetadata{ToolName: "WinNyx", Version: "0.1.0"}, snap)
	if rep.FindingsSummary.Total != 8 {
		t.Fatalf("expected 8 findings, got %d: %+v", rep.FindingsSummary.Total, rep.Findings)
	}

	seenIDs := make(map[string]model.Finding)
	for _, f := range rep.Findings {
		seenIDs[f.ID] = f
	}

	if seenIDs["HOST-001"].Severity != model.SeverityHigh || seenIDs["HOST-001"].ValidationStatus != model.StatusConfirmed {
		t.Fatalf("unexpected HOST-001 classification: %+v", seenIDs["HOST-001"])
	}
	if seenIDs["HOST-009"].AffectedObject != "Share:SharedTools" {
		t.Fatalf("expected only custom share SharedTools, got %+v", seenIDs["HOST-009"])
	}
}

func TestRegisterHostRulesEmptyAndHardenedHost(t *testing.T) {
	eng := NewEngine()
	RegisterHostRules(eng)

	hardened := &model.CollectionSnapshot{
		Phase: model.PhaseHostEnum,
		Host: &model.HostData{
			Security: &model.SecurityConfig{
				Defender: &model.DefenderConfig{RealTimeProtection: boolPtr(true)},
				Firewall: []model.FirewallProfile{{Name: "Domain", Enabled: boolPtr(true)}},
				SMB:      &model.SMBConfig{SMB1Enabled: boolPtr(false), ServerRequireSigning: boolPtr(true)},
				RDP:      &model.RDPConfig{Enabled: false},
				UAC:      &model.UACConfig{Enabled: boolPtr(true), LocalAccountTokenFilterPolicy: u32Ptr(0)},
			},
		},
	}

	rep := eng.Analyze(model.BuildMetadata{ToolName: "WinNyx"}, hardened)
	if rep.FindingsSummary.Total != 0 {
		t.Fatalf("expected 0 findings on hardened host, got %+v", rep.Findings)
	}
}
