package assessment

import (
	"fmt"
	"strings"

	"github.com/AlkhHady/WinNyx/internal/model"
)

type hostRule struct {
	id string
	fn func(*model.CollectionSnapshot) []model.Finding
}

func (r hostRule) ID() string                                          { return r.id }
func (r hostRule) Phase() model.Phase                                  { return model.PhaseHostEnum }
func (r hostRule) Evaluate(snap *model.CollectionSnapshot) []model.Finding { return r.fn(snap) }

func RegisterHostRules(e *Engine) {
	rules := []hostRule{
		{id: "HOST-001", fn: evalDefenderState},
		{id: "HOST-002", fn: evalFirewallProfiles},
		{id: "HOST-003", fn: evalSMBConfig},
		{id: "HOST-004", fn: evalRDPConfig},
		{id: "HOST-005", fn: evalUACConfig},
		{id: "HOST-006", fn: evalNonDefaultShares},
	}
	for _, r := range rules {
		e.RegisterRule(r)
	}
}

func evalDefenderState(snap *model.CollectionSnapshot) []model.Finding {
	if snap.Host == nil || snap.Host.Security == nil || snap.Host.Security.Defender == nil {
		return nil
	}
	d := snap.Host.Security.Defender
	if d.RealTimeProtection == nil || *d.RealTimeProtection {
		return nil
	}
	return []model.Finding{{
		ID:               "HOST-001",
		Title:            "Windows Defender Real-Time Protection Disabled",
		Category:         "Endpoint Protection",
		Severity:         model.SeverityHigh,
		Confidence:       model.ConfidenceHigh,
		Description:      "Windows Defender real-time malware monitoring is disabled on this host.",
		AffectedObject:   "Windows Defender",
		Evidence:         []string{"RealTimeProtectionEnabled=false", "Source=" + d.Source},
		SecurityImpact:   "Malicious payloads on disk or in memory are not actively scanned by Defender.",
		Recommendation:   "Verify whether an authorized EDR replaces Defender; otherwise re-enable real-time protection.",
		ValidationStatus: model.StatusConfirmed,
	}}
}

func evalFirewallProfiles(snap *model.CollectionSnapshot) []model.Finding {
	if snap.Host == nil || snap.Host.Security == nil {
		return nil
	}
	var out []model.Finding
	for _, p := range snap.Host.Security.Firewall {
		if p.Enabled != nil && !*p.Enabled {
			out = append(out, model.Finding{
				ID:               "HOST-002",
				Title:            "Windows Firewall Profile Disabled",
				Category:         "Host Firewall",
				Severity:         model.SeverityMedium,
				Confidence:       model.ConfidenceHigh,
				Description:      fmt.Sprintf("The Windows Defender Firewall %s profile is disabled.", p.Name),
				AffectedObject:   "FirewallProfile:" + p.Name,
				Evidence:         []string{"Profile=" + p.Name, "Enabled=false", "Source=" + p.Source},
				SecurityImpact:   "Listening network services on this profile are exposed without host firewall filtering.",
				Recommendation:   fmt.Sprintf("Enable the %s firewall profile with explicit inbound allow rules.", p.Name),
				ValidationStatus: model.StatusConfirmed,
			})
		}
	}
	return out
}

func evalSMBConfig(snap *model.CollectionSnapshot) []model.Finding {
	if snap.Host == nil || snap.Host.Security == nil || snap.Host.Security.SMB == nil {
		return nil
	}
	smb := snap.Host.Security.SMB
	var out []model.Finding

	if smb.SMB1Enabled != nil && *smb.SMB1Enabled {
		out = append(out, model.Finding{
			ID:               "HOST-003",
			Title:            "SMBv1 Protocol Enabled",
			Category:         "Network Services",
			Severity:         model.SeverityHigh,
			Confidence:       model.ConfidenceHigh,
			Description:      "Legacy SMBv1 server protocol support is enabled in the registry.",
			AffectedObject:   `HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters\SMB1`,
			Evidence:         []string{"SMB1=1"},
			SecurityImpact:   "SMBv1 lacks modern security features and exposes the host to legacy SMB protocol attacks.",
			Recommendation:   "Disable SMBv1 on both server and client components if no legacy dependency requires it.",
			ValidationStatus: model.StatusConfirmed,
		})
	}

	if smb.ServerRequireSigning != nil && !*smb.ServerRequireSigning {
		out = append(out, model.Finding{
			ID:               "HOST-004",
			Title:            "SMB Server Signing Not Required",
			Category:         "Network Services",
			Severity:         model.SeverityMedium,
			Confidence:       model.ConfidenceMedium,
			Description:      "SMB server packet signing is not enforced (RequireSecuritySignature=0).",
			AffectedObject:   `HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters\RequireSecuritySignature`,
			Evidence:         []string{"RequireSecuritySignature=0"},
			SecurityImpact:   "Clients and servers may be susceptible to SMB relay attacks if signing is not enforced.",
			Recommendation:   "Enforce SMB signing via Group Policy where compatible with environment clients.",
			ValidationStatus: model.StatusPotential,
		})
	}
	return out
}

func evalRDPConfig(snap *model.CollectionSnapshot) []model.Finding {
	if snap.Host == nil || snap.Host.Security == nil || snap.Host.Security.RDP == nil {
		return nil
	}
	rdp := snap.Host.Security.RDP
	if !rdp.Enabled {
		return nil
	}

	port := fmt.Sprintf("Port=%d", rdp.Port)
	if rdp.NLAEnabled != nil && !*rdp.NLAEnabled {
		return []model.Finding{{
			ID:               "HOST-005",
			Title:            "RDP Enabled Without Network Level Authentication",
			Category:         "Remote Access",
			Severity:         model.SeverityMedium,
			Confidence:       model.ConfidenceHigh,
			Description:      "Remote Desktop is enabled with Network Level Authentication (NLA) disabled.",
			AffectedObject:   `HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`,
			Evidence:         []string{"fDenyTSConnections=0", "UserAuthentication=0", port},
			SecurityImpact:   "Unauthenticated clients can reach the full pre-logon session screen, increasing exposure to pre-auth RDP bugs.",
			Recommendation:   "Require Network Level Authentication (UserAuthentication=1) and restrict RDP network access.",
			ValidationStatus: model.StatusConfirmed,
		}}
	}

	return []model.Finding{{
		ID:               "HOST-006",
		Title:            "Remote Desktop Service Enabled",
		Category:         "Remote Access",
		Severity:         model.SeverityInformational,
		Confidence:       model.ConfidenceHigh,
		Description:      "Remote Desktop connections are permitted on this host.",
		AffectedObject:   `HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server`,
		Evidence:         []string{"fDenyTSConnections=0", port},
		SecurityImpact:   "Increases remote administrative attack surface if exposed beyond management networks.",
		Recommendation:   "Confirm RDP access is restricted to authorized jump hosts or management subnets.",
		ValidationStatus: model.StatusInformational,
	}}
}

func evalUACConfig(snap *model.CollectionSnapshot) []model.Finding {
	if snap.Host == nil || snap.Host.Security == nil || snap.Host.Security.UAC == nil {
		return nil
	}
	return evaluateUACFindings(snap.Host.Security.UAC, "HOST-007", "HOST-008")
}

func evaluateUACFindings(uac *model.UACConfig, disabledID, remoteID string) []model.Finding {
	if uac == nil {
		return nil
	}
	var out []model.Finding

	if uac.Enabled != nil && !*uac.Enabled {
		out = append(out, model.Finding{
			ID:               disabledID,
			Title:            "User Account Control (UAC) Disabled",
			Category:         "Access Control",
			Severity:         model.SeverityHigh,
			Confidence:       model.ConfidenceHigh,
			Description:      "EnableLUA is set to 0, disabling UAC split-token isolation.",
			AffectedObject:   `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableLUA`,
			Evidence:         []string{"EnableLUA=0"},
			SecurityImpact:   "Administrator sessions run with full privileges by default without elevation boundaries.",
			Recommendation:   "Set EnableLUA=1 and enforce secure desktop prompting.",
			ValidationStatus: model.StatusConfirmed,
		})
	}

	if uac.LocalAccountTokenFilterPolicy != nil && *uac.LocalAccountTokenFilterPolicy == 1 {
		out = append(out, model.Finding{
			ID:               remoteID,
			Title:            "UAC Remote Restrictions Disabled (LocalAccountTokenFilterPolicy)",
			Category:         "Access Control",
			Severity:         model.SeverityMedium,
			Confidence:       model.ConfidenceHigh,
			Description:      "LocalAccountTokenFilterPolicy=1 disables UAC filtering for remote logons by local administrators.",
			AffectedObject:   `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\LocalAccountTokenFilterPolicy`,
			Evidence:         []string{"LocalAccountTokenFilterPolicy=1"},
			SecurityImpact:   "Non-RID-500 local administrator accounts receive elevated tokens over SMB/WinRM/RPC.",
			Recommendation:   "Remove LocalAccountTokenFilterPolicy or set it to 0 unless required for legacy remote management.",
			ValidationStatus: model.StatusPotential,
		})
	}
	return out
}

func evalNonDefaultShares(snap *model.CollectionSnapshot) []model.Finding {
	if snap.Host == nil || snap.Host.Network == nil {
		return nil
	}
	var out []model.Finding
	for _, s := range snap.Host.Network.Shares {
		upper := strings.ToUpper(s.Name)
		if upper == "ADMIN$" || upper == "IPC$" || upper == "PRINT$" || (len(upper) == 2 && upper[1] == '$') {
			continue
		}
		ev := []string{"ShareName=" + s.Name, "Type=" + s.Type}
		if s.Path != "" {
			ev = append(ev, "Path="+s.Path)
		}
		out = append(out, model.Finding{
			ID:               "HOST-009",
			Title:            "Non-Default Local Network Share Configured",
			Category:         "Network Shares",
			Severity:         model.SeverityInformational,
			Confidence:       model.ConfidenceHigh,
			Description:      fmt.Sprintf("A custom local share (%s) is exposed on this host.", s.Name),
			AffectedObject:   "Share:" + s.Name,
			Evidence:         ev,
			SecurityImpact:   "Custom shares may expose sensitive local files if share or NTFS permissions are overly broad.",
			Recommendation:   "Review share and NTFS ACLs to ensure least-privilege access.",
			ValidationStatus: model.StatusInformational,
		})
	}
	return out
}
