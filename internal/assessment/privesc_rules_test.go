package assessment

import (
	"testing"

	"github.com/AlkhHady/WinNyx/internal/model"
)

func TestPrivEscRulesDistinguishConfirmedPotentialAndInformational(t *testing.T) {
	eng := NewEngine()
	RegisterPrivEscRules(eng)

	snap := &model.CollectionSnapshot{
		Phase: model.PhasePrivEsc,
		PrivEsc: &model.PrivEscData{
			Token: &model.TokenContextInfo{
				Username:       "svc_web",
				IntegrityLevel: "Medium",
				Elevated:       false,
				Privileges: []model.TokenPrivilege{
					{Name: "SeImpersonatePrivilege", Enabled: true},
					{Name: "SeBackupPrivilege", Enabled: false},
				},
			},
			Services: []model.ServiceAudit{
				{
					Name:           "ExploitableSvc",
					Account:        "LocalSystem",
					RawBinaryPath:  `C:\Program Files\Custom App\svc.exe`,
					ExecutablePath: `C:\Program Files\Custom App\svc.exe`,
					Unquoted:       true,
					HijackCandidates: []model.PathAudit{
						{Path: `C:\Program.exe`, Exists: true, ACL: model.AccessAssessment{Evaluated: true, Writable: false}},
						{Path: `C:\Program Files\Custom.exe`, Exists: true, ACL: model.AccessAssessment{Evaluated: true, Writable: true, MatchedSIDs: []string{"BUILTIN\\Users"}}},
					},
				},
				{
					Name:           "SafeUnquotedSvc",
					Account:        "LocalSystem",
					RawBinaryPath:  `C:\Program Files\Locked App\svc.exe`,
					ExecutablePath: `C:\Program Files\Locked App\svc.exe`,
					Unquoted:       true,
					HijackCandidates: []model.PathAudit{
						{Path: `C:\Program Files\Locked.exe`, Exists: true, ACL: model.AccessAssessment{Evaluated: true, Writable: false}},
					},
				},
			},
			Registry: &model.RegistryAudit{
				AlwaysInstallElevatedHKLM: boolPtr(true),
				AlwaysInstallElevatedHKCU: boolPtr(false),
				AutoAdminLogon:            boolPtr(true),
				DefaultPasswordPresent:    true,
				WSUSServerURL:             "http://wsus.corp.local:8530",
			},
			PathDirectories: []model.PathAudit{
				{Path: `C:\CustomTools`, Exists: true, ACL: model.AccessAssessment{Evaluated: true, Writable: true, MatchedSIDs: []string{"Everyone"}}},
			},
		},
	}

	rep := eng.Analyze(model.BuildMetadata{ToolName: "WinNyx"}, snap)

	byKey := make(map[string]model.Finding)
	for _, f := range rep.Findings {
		byKey[f.ID+"|"+f.AffectedObject] = f
	}

	if f := byKey["PE-001|svc_web:SeImpersonatePrivilege"]; f.Severity != model.SeverityMedium || f.Confidence != model.ConfidenceMedium || f.ValidationStatus != model.StatusPotential {
		t.Fatalf("expected Potential Medium for enabled SeImpersonatePrivilege without exploitation evidence, got %+v", f)
	}
	if f := byKey["PE-001|svc_web:SeBackupPrivilege"]; f.Severity != model.SeverityMedium || f.ValidationStatus != model.StatusPotential {
		t.Fatalf("expected Potential Medium for disabled SeBackupPrivilege, got %+v", f)
	}
	if f := byKey["PE-002|Service:ExploitableSvc"]; f.Severity != model.SeverityHigh || f.ValidationStatus != model.StatusConfirmed {
		t.Fatalf("expected Confirmed High for ExploitableSvc, got %+v", f)
	}
	if f := byKey["PE-002|Service:SafeUnquotedSvc"]; f.Severity != model.SeverityInformational || f.ValidationStatus != model.StatusInformational {
		t.Fatalf("expected Informational for non-writable unquoted SafeUnquotedSvc, got %+v", f)
	}
	if f := byKey[`PE-007|HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer`]; f.Severity != model.SeverityInformational {
		t.Fatalf("expected Informational for single-hive AlwaysInstallElevated, got %+v", f)
	}
	if f := byKey[`PE-008|HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`]; f.Severity != model.SeverityMedium || f.ValidationStatus != model.StatusConfirmed {
		t.Fatalf("expected Confirmed Medium for AutoAdminLogon, got %+v", f)
	}
	if f := byKey[`PE-009|HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\WUServer`]; f.ValidationStatus != model.StatusPotential {
		t.Fatalf("expected Potential for HTTP WSUS, got %+v", f)
	}
	if f := byKey[`PE-012|C:\CustomTools`]; f.ValidationStatus != model.StatusPotential {
		t.Fatalf("expected Potential for writable PATH dir, got %+v", f)
	}
}

func TestPrivilegedServiceAccountClassification(t *testing.T) {
	for _, account := range []string{"LocalService", "NT AUTHORITY\\NetworkService"} {
		if isPrivilegedAccount(account) {
			t.Errorf("%q should not be treated as SYSTEM or Administrator", account)
		}
	}
	for _, account := range []string{"LocalSystem", "NT AUTHORITY\\SYSTEM", "Administrator", "NT SERVICE\\TrustedInstaller", "S-1-5-18"} {
		if !isPrivilegedAccount(account) {
			t.Errorf("%q should be treated as highly privileged", account)
		}
	}
}
