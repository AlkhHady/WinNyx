package assessment

import (
	"fmt"
	"strings"

	"github.com/AlkhHady/WinNyx/internal/model"
)

type privEscRule struct {
	id string
	fn func(*model.CollectionSnapshot) []model.Finding
}

func (r privEscRule) ID() string                                              { return r.id }
func (r privEscRule) Phase() model.Phase                                      { return model.PhasePrivEsc }
func (r privEscRule) Evaluate(snap *model.CollectionSnapshot) []model.Finding { return r.fn(snap) }

func RegisterPrivEscRules(e *Engine) {
	rules := []privEscRule{
		{id: "PE-001", fn: evalTokenPrivileges},
		{id: "PE-002", fn: evalServiceRisks},
		{id: "PE-003", fn: evalTaskRisks},
		{id: "PE-004", fn: evalRegistryRisks},
		{id: "PE-005", fn: evalPathRisks},
		{id: "PE-006", fn: evalPrivEscSecurity},
	}
	for _, r := range rules {
		e.RegisterRule(r)
	}
}

var highImpactPrivs = map[string]string{
	"SeImpersonatePrivilege":        "Allows impersonating tokens of privileged clients connecting to controlled endpoints.",
	"SeAssignPrimaryTokenPrivilege": "Allows assigning a primary token to a new child process.",
	"SeBackupPrivilege":             "Allows bypassing NTFS DACLs to read protected files and registry hives.",
	"SeRestorePrivilege":            "Allows bypassing NTFS DACLs to overwrite arbitrary system files or service binaries.",
	"SeDebugPrivilege":              "Allows opening and injecting into arbitrary processes including SYSTEM services.",
	"SeTakeOwnershipPrivilege":      "Allows taking ownership of arbitrary securable objects and modifying their DACLs.",
	"SeLoadDriverPrivilege":         "Allows loading kernel-mode drivers.",
	"SeCreateTokenPrivilege":        "Allows creating arbitrary access tokens with elevated privileges.",
	"SeTcbPrivilege":                "Grants Trusted Computing Base rights equivalent to full SYSTEM authority.",
	"SeManageVolumePrivilege":       "Allows raw volume operations that can bypass filesystem ACL protections.",
}

func evalTokenPrivileges(snap *model.CollectionSnapshot) []model.Finding {
	if snap.PrivEsc == nil || snap.PrivEsc.Token == nil {
		return nil
	}
	tok := snap.PrivEsc.Token
	var out []model.Finding

	for _, p := range tok.Privileges {
		impact, interesting := highImpactPrivs[p.Name]
		if !interesting {
			continue
		}

		sev := model.SeverityInformational
		conf := model.ConfidenceHigh
		status := model.StatusInformational
		stateStr := "Disabled"
		if p.Enabled {
			stateStr = "Enabled"
		}

		if !tok.Elevated && tok.IntegrityLevel != "High" && tok.IntegrityLevel != "System" {
			if p.Enabled {
				sev = model.SeverityMedium
				conf = model.ConfidenceMedium
				status = model.StatusPotential
			} else {
				sev = model.SeverityMedium
				conf = model.ConfidenceMedium
				status = model.StatusPotential
			}
		}

		out = append(out, model.Finding{
			ID:               "PE-001",
			Title:            fmt.Sprintf("Notable Token Privilege Present: %s", p.Name),
			Category:         "Token & Privileges",
			Severity:         sev,
			Confidence:       conf,
			Description:      fmt.Sprintf("Current token holds %s (%s) in %s integrity context (Elevated=%t).", p.Name, stateStr, tok.IntegrityLevel, tok.Elevated),
			AffectedObject:   fmt.Sprintf("%s:%s", tok.Username, p.Name),
			Evidence:         []string{"Privilege=" + p.Name, "State=" + stateStr, "Integrity=" + tok.IntegrityLevel, fmt.Sprintf("Elevated=%t", tok.Elevated)},
			SecurityImpact:   impact,
			Recommendation:   "Remove unnecessary user rights assignments from non-administrative accounts via Local/Domain Security Policy.",
			ValidationStatus: status,
		})
	}
	return out
}

func evalServiceRisks(snap *model.CollectionSnapshot) []model.Finding {
	if snap.PrivEsc == nil {
		return nil
	}
	elevatedCtx := snap.PrivEsc.Token != nil && snap.PrivEsc.Token.Elevated
	var out []model.Finding

	for _, svc := range snap.PrivEsc.Services {
		privilegedAcct := isPrivilegedAccount(svc.Account)

		if svc.Unquoted {
			writableCand := ""
			var candACL model.AccessAssessment
			for _, c := range svc.HijackCandidates {
				if c.ACL.Writable {
					writableCand = c.Path
					candACL = c.ACL
					break
				}
			}

			if writableCand != "" && !elevatedCtx {
				sev := model.SeverityMedium
				if privilegedAcct {
					sev = model.SeverityHigh
				}
				out = append(out, model.Finding{
					ID:               "PE-002",
					Title:            "Exploitable Unquoted Service Path",
					Category:         "Windows Services",
					Severity:         sev,
					Confidence:       model.ConfidenceHigh,
					Description:      fmt.Sprintf("Service %s uses an unquoted binary path with spaces and a writable hijack location.", svc.Name),
					AffectedObject:   "Service:" + svc.Name,
					Evidence:         append([]string{"BinaryPath=" + svc.RawBinaryPath, "Account=" + svc.Account, "HijackTarget=" + writableCand}, aclEvidence("HijackDirACL", candACL)...),
					SecurityImpact:   "Placing a crafted executable at the hijack path can execute arbitrary code under the service account on startup.",
					Recommendation:   "Quote the service ImagePath in the registry and restrict write permissions on parent directories.",
					ValidationStatus: model.StatusConfirmed,
				})
			} else if privilegedAcct {
				out = append(out, model.Finding{
					ID:               "PE-002",
					Title:            "Unquoted Service Path (No Writable Hijack Directory Observed)",
					Category:         "Windows Services",
					Severity:         model.SeverityInformational,
					Confidence:       model.ConfidenceMedium,
					Description:      fmt.Sprintf("Service %s uses an unquoted binary path under %s, though no intermediate directory appeared writable by the current token.", svc.Name, svc.Account),
					AffectedObject:   "Service:" + svc.Name,
					Evidence:         []string{"BinaryPath=" + svc.RawBinaryPath, "Account=" + svc.Account},
					SecurityImpact:   "Not directly exploitable by the current user unless an intermediate directory becomes writable.",
					Recommendation:   "Enclose ImagePath in quotation marks as defense in depth.",
					ValidationStatus: model.StatusInformational,
				})
			}
		}

		if svc.ServiceACL.Writable && !elevatedCtx {
			sev := model.SeverityMedium
			if privilegedAcct {
				sev = model.SeverityHigh
			}
			out = append(out, model.Finding{
				ID:               "PE-003",
				Title:            "Weak Service Configuration ACL",
				Category:         "Windows Services",
				Severity:         sev,
				Confidence:       model.ConfidenceHigh,
				Description:      fmt.Sprintf("Current token holds modification rights on service %s.", svc.Name),
				AffectedObject:   "Service:" + svc.Name,
				Evidence:         append([]string{"Account=" + svc.Account, "StartType=" + svc.StartType}, aclEvidence("ServiceACL", svc.ServiceACL)...),
				SecurityImpact:   "Modifying the service binPath or permissions allows arbitrary command execution under the service account.",
				Recommendation:   "Restrict service DACL modification rights to Administrators and SYSTEM.",
				ValidationStatus: model.StatusConfirmed,
			})
		}

		if svc.RegistryKeyACL.Writable && !elevatedCtx {
			sev := model.SeverityMedium
			if privilegedAcct {
				sev = model.SeverityHigh
			}
			out = append(out, model.Finding{
				ID:               "PE-004",
				Title:            "Weak Service Registry Key Permissions",
				Category:         "Windows Services",
				Severity:         sev,
				Confidence:       model.ConfidenceHigh,
				Description:      fmt.Sprintf("Current token has write permissions on the registry key for service %s.", svc.Name),
				AffectedObject:   `HKLM\SYSTEM\CurrentControlSet\Services\` + svc.Name,
				Evidence:         append([]string{"Account=" + svc.Account}, aclEvidence("RegistryACL", svc.RegistryKeyACL)...),
				SecurityImpact:   "Altering ImagePath or FailureCommand in the registry grants execution under the service account.",
				Recommendation:   "Harden registry key permissions on HKLM\\SYSTEM\\CurrentControlSet\\Services\\*.",
				ValidationStatus: model.StatusConfirmed,
			})
		}

		if (svc.BinaryACL.Writable || svc.BinaryDirACL.Writable) && !elevatedCtx {
			sev := model.SeverityMedium
			if privilegedAcct {
				sev = model.SeverityHigh
			}
			ev := []string{"Executable=" + svc.ExecutablePath, "Account=" + svc.Account}
			if svc.BinaryACL.Writable {
				ev = append(ev, aclEvidence("BinaryACL", svc.BinaryACL)...)
			}
			if svc.BinaryDirACL.Writable {
				ev = append(ev, aclEvidence("BinaryDirACL", svc.BinaryDirACL)...)
			}
			out = append(out, model.Finding{
				ID:               "PE-005",
				Title:            "Writable Service Executable or Parent Directory",
				Category:         "Windows Services",
				Severity:         sev,
				Confidence:       model.ConfidenceHigh,
				Description:      fmt.Sprintf("Service %s references an executable or directory writable by the current token.", svc.Name),
				AffectedObject:   svc.ExecutablePath,
				Evidence:         ev,
				SecurityImpact:   "Replacing the service binary or planting DLLs in its directory yields execution as the service account.",
				Recommendation:   "Ensure service binaries and installation directories permit writes only by Administrators and TrustedInstaller.",
				ValidationStatus: model.StatusConfirmed,
			})
		}
	}
	return out
}

func evalTaskRisks(snap *model.CollectionSnapshot) []model.Finding {
	if snap.PrivEsc == nil {
		return nil
	}
	elevatedCtx := snap.PrivEsc.Token != nil && snap.PrivEsc.Token.Elevated
	var out []model.Finding

	for _, t := range snap.PrivEsc.ScheduledTasks {
		if !t.Enabled || elevatedCtx {
			continue
		}
		privileged := isPrivilegedAccount(t.RunAs)

		if t.BinaryACL.Writable || t.BinaryDirACL.Writable || t.TaskFileACL.Writable {
			sev := model.SeverityMedium
			if privileged {
				sev = model.SeverityHigh
			}
			ev := []string{"Task=" + t.Path, "RunAs=" + t.RunAs, "Executable=" + t.ExecutablePath}
			if t.BinaryACL.Writable {
				ev = append(ev, aclEvidence("BinaryACL", t.BinaryACL)...)
			}
			if t.BinaryDirACL.Writable {
				ev = append(ev, aclEvidence("BinaryDirACL", t.BinaryDirACL)...)
			}
			if t.TaskFileACL.Writable {
				ev = append(ev, aclEvidence("TaskFileACL", t.TaskFileACL)...)
			}
			out = append(out, model.Finding{
				ID:               "PE-006",
				Title:            "Writable Scheduled Task Target or Definition",
				Category:         "Scheduled Tasks",
				Severity:         sev,
				Confidence:       model.ConfidenceHigh,
				Description:      fmt.Sprintf("Enabled scheduled task %s references a writable binary, directory, or task definition file.", t.Path),
				AffectedObject:   "Task:" + t.Path,
				Evidence:         ev,
				SecurityImpact:   "Modifying the referenced binary or task definition triggers code execution under the task principal.",
				Recommendation:   "Restrict filesystem ACLs on task executables and System32\\Tasks files to administrative principals.",
				ValidationStatus: model.StatusConfirmed,
			})
		}
	}
	return out
}

func evalRegistryRisks(snap *model.CollectionSnapshot) []model.Finding {
	if snap.PrivEsc == nil || snap.PrivEsc.Registry == nil {
		return nil
	}
	reg := snap.PrivEsc.Registry
	elevatedCtx := snap.PrivEsc.Token != nil && snap.PrivEsc.Token.Elevated
	var out []model.Finding

	hklmAIE := reg.AlwaysInstallElevatedHKLM != nil && *reg.AlwaysInstallElevatedHKLM
	hkcuAIE := reg.AlwaysInstallElevatedHKCU != nil && *reg.AlwaysInstallElevatedHKCU
	if hklmAIE && hkcuAIE {
		out = append(out, model.Finding{
			ID:               "PE-007",
			Title:            "AlwaysInstallElevated Enabled for Both HKLM and HKCU",
			Category:         "Registry",
			Severity:         model.SeverityHigh,
			Confidence:       model.ConfidenceHigh,
			Description:      "AlwaysInstallElevated is set to 1 in both HKLM and HKCU Windows Installer policy keys.",
			AffectedObject:   `HKLM+HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer`,
			Evidence:         []string{"HKLM AlwaysInstallElevated=1", "HKCU AlwaysInstallElevated=1"},
			SecurityImpact:   "Any standard user can install a crafted MSI package that executes with SYSTEM privileges.",
			Recommendation:   "Set AlwaysInstallElevated to 0 or delete the policy value from both HKLM and HKCU.",
			ValidationStatus: model.StatusConfirmed,
		})
	} else if hklmAIE || hkcuAIE {
		which := "HKCU"
		if hklmAIE {
			which = "HKLM"
		}
		out = append(out, model.Finding{
			ID:               "PE-007",
			Title:            "AlwaysInstallElevated Partially Configured",
			Category:         "Registry",
			Severity:         model.SeverityInformational,
			Confidence:       model.ConfidenceHigh,
			Description:      fmt.Sprintf("AlwaysInstallElevated=1 is configured only in %s; Windows Installer requires both HKLM and HKCU to be 1.", which),
			AffectedObject:   which + `\SOFTWARE\Policies\Microsoft\Windows\Installer`,
			Evidence:         []string{which + " AlwaysInstallElevated=1"},
			SecurityImpact:   "Not exploitable on its own, though half of the AlwaysInstallElevated prerequisite is present.",
			Recommendation:   "Remove the partial AlwaysInstallElevated policy value.",
			ValidationStatus: model.StatusInformational,
		})
	}

	if reg.AutoAdminLogon != nil && *reg.AutoAdminLogon && reg.DefaultPasswordPresent {
		out = append(out, model.Finding{
			ID:               "PE-008",
			Title:            "Winlogon AutoAdminLogon with Stored DefaultPassword",
			Category:         "Registry",
			Severity:         model.SeverityMedium,
			Confidence:       model.ConfidenceHigh,
			Description:      "Winlogon AutoAdminLogon is enabled and a DefaultPassword registry value is present (value withheld).",
			AffectedObject:   `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`,
			Evidence:         []string{"AutoAdminLogon=1", "DefaultPassword=Present (Redacted)"},
			SecurityImpact:   "Stored plaintext autologon credentials in HKLM are typically readable by local users.",
			Recommendation:   "Disable AutoAdminLogon and remove DefaultPassword from Winlogon registry keys.",
			ValidationStatus: model.StatusConfirmed,
		})
	}

	if strings.HasPrefix(strings.ToLower(reg.WSUSServerURL), "http://") {
		out = append(out, model.Finding{
			ID:               "PE-009",
			Title:            "WSUS Configured Over Unencrypted HTTP",
			Category:         "Registry",
			Severity:         model.SeverityMedium,
			Confidence:       model.ConfidenceMedium,
			Description:      "Windows Update is configured to use a plaintext HTTP WSUS server URL.",
			AffectedObject:   `HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\WUServer`,
			Evidence:         []string{"WUServer=" + reg.WSUSServerURL},
			SecurityImpact:   "An on-path attacker may spoof update metadata if WSUS traffic is not protected by TLS.",
			Recommendation:   "Configure WSUS to use HTTPS with certificate validation.",
			ValidationStatus: model.StatusPotential,
		})
	}

	if !elevatedCtx {
		for _, ka := range reg.AutorunKeyACLs {
			if ka.ACL.Writable && strings.HasPrefix(ka.KeyPath, "HKLM\\") {
				out = append(out, model.Finding{
					ID:               "PE-010",
					Title:            "Writable Machine-Wide Autorun Registry Key",
					Category:         "Autoruns",
					Severity:         model.SeverityHigh,
					Confidence:       model.ConfidenceHigh,
					Description:      fmt.Sprintf("Current token can modify machine-wide autorun key %s.", ka.KeyPath),
					AffectedObject:   ka.KeyPath,
					Evidence:         aclEvidence("KeyACL", ka.ACL),
					SecurityImpact:   "Arbitrary commands added here execute when higher-privileged users log on.",
					Recommendation:   "Restrict HKLM Run/RunOnce registry write permissions to Administrators and SYSTEM.",
					ValidationStatus: model.StatusConfirmed,
				})
			}
		}

		for _, ar := range reg.Autoruns {
			if ar.BinaryACL.Writable || ar.BinaryDirACL.Writable {
				sev := model.SeverityMedium
				if strings.HasPrefix(ar.KeyPath, "HKLM\\") {
					sev = model.SeverityHigh
				}
				ev := []string{"Key=" + ar.KeyPath, "Value=" + ar.ValueName, "Executable=" + ar.ExecutablePath}
				if ar.BinaryACL.Writable {
					ev = append(ev, aclEvidence("BinaryACL", ar.BinaryACL)...)
				}
				if ar.BinaryDirACL.Writable {
					ev = append(ev, aclEvidence("BinaryDirACL", ar.BinaryDirACL)...)
				}
				out = append(out, model.Finding{
					ID:               "PE-011",
					Title:            "Writable Autorun Executable or Directory",
					Category:         "Autoruns",
					Severity:         sev,
					Confidence:       model.ConfidenceHigh,
					Description:      fmt.Sprintf("Autorun entry %s references a writable binary or parent folder.", ar.ValueName),
					AffectedObject:   ar.KeyPath + `\` + ar.ValueName,
					Evidence:         ev,
					SecurityImpact:   "Replacing the target binary or planting a DLL executes code in the context of users triggering the autorun.",
					Recommendation:   "Lock down filesystem permissions on autorun binaries and directories.",
					ValidationStatus: model.StatusConfirmed,
				})
			}
		}
	}

	return out
}

func evalPathRisks(snap *model.CollectionSnapshot) []model.Finding {
	if snap.PrivEsc == nil {
		return nil
	}
	elevatedCtx := snap.PrivEsc.Token != nil && snap.PrivEsc.Token.Elevated
	if elevatedCtx {
		return nil
	}

	var out []model.Finding
	for idx, p := range snap.PrivEsc.PathDirectories {
		if p.Exists && p.ACL.Writable {
			out = append(out, model.Finding{
				ID:               "PE-012",
				Title:            "Writable Directory in PATH Environment",
				Category:         "Filesystem & DLL Search Order",
				Severity:         model.SeverityMedium,
				Confidence:       model.ConfidenceMedium,
				Description:      fmt.Sprintf("PATH entry %s (index %d) is writable by the current token.", p.Path, idx),
				AffectedObject:   p.Path,
				Evidence:         append([]string{fmt.Sprintf("PATHIndex=%d", idx)}, aclEvidence("DirACL", p.ACL)...),
				SecurityImpact:   "Privileged processes resolving unqualified executables or DLLs via PATH may load attacker-planted files.",
				Recommendation:   "Remove writable user directories from system PATH and harden permissions on shared tool folders.",
				ValidationStatus: model.StatusPotential,
			})
		}
	}
	return out
}

func evalPrivEscSecurity(snap *model.CollectionSnapshot) []model.Finding {
	if snap.PrivEsc == nil {
		return nil
	}
	var out []model.Finding

	if snap.PrivEsc.Security != nil && snap.PrivEsc.Security.UAC != nil {
		out = append(out, evaluateUACFindings(snap.PrivEsc.Security.UAC, "PE-013", "PE-014")...)
	}

	if snap.PrivEsc.OS != nil {
		osCtx := snap.PrivEsc.OS
		if osCtx.WDigestUseLogonCred != nil && *osCtx.WDigestUseLogonCred == 1 {
			out = append(out, model.Finding{
				ID:               "PE-015",
				Title:            "WDigest Cleartext Credential Caching Enabled",
				Category:         "Credential Protection",
				Severity:         model.SeverityMedium,
				Confidence:       model.ConfidenceHigh,
				Description:      "UseLogonCredential=1 enables legacy WDigest cleartext credential retention in LSASS.",
				AffectedObject:   `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest`,
				Evidence:         []string{"UseLogonCredential=1"},
				SecurityImpact:   "Increases credential exposure risk if administrative access is later obtained.",
				Recommendation:   "Set UseLogonCredential to 0 or remove the registry value.",
				ValidationStatus: model.StatusConfirmed,
			})
		}
		if osCtx.LSARunAsPPL == nil || *osCtx.LSARunAsPPL == 0 {
			out = append(out, model.Finding{
				ID:               "PE-016",
				Title:            "LSA Protection (RunAsPPL) Not Enforced",
				Category:         "Credential Protection",
				Severity:         model.SeverityInformational,
				Confidence:       model.ConfidenceHigh,
				Description:      "LSASS is not configured to run as a Protected Process Light (RunAsPPL).",
				AffectedObject:   `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\RunAsPPL`,
				Evidence:         []string{"RunAsPPL=0 or unset"},
				SecurityImpact:   "Reduces defense-in-depth against LSASS memory access once administrative rights are gained.",
				Recommendation:   "Evaluate enabling RunAsPPL=1 after verifying third-party LSA plugin compatibility.",
				ValidationStatus: model.StatusInformational,
			})
		}
	}
	return out
}

func isPrivilegedAccount(account string) bool {
	a := strings.ToLower(strings.TrimSpace(account))
	if a == "" {
		return false
	}
	for _, needle := range []string{"localsystem", `\system`, "system", "s-1-5-18", "administrator", `\administrator`, "trustedinstaller"} {
		if a == needle || strings.HasSuffix(a, `\`+needle) {
			return true
		}
	}
	return false
}

func aclEvidence(prefix string, acl model.AccessAssessment) []string {
	var ev []string
	if len(acl.MatchedSIDs) > 0 {
		ev = append(ev, prefix+"_Principals="+strings.Join(acl.MatchedSIDs, ", "))
	}
	if len(acl.MatchedRights) > 0 {
		ev = append(ev, prefix+"_Rights="+strings.Join(acl.MatchedRights, ", "))
	}
	return ev
}
