package assessment

import (
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"github.com/AlkhHady/WinNyx/internal/model"
)

func TestDirectoryRulesReportADConditionsWithoutTreatingInventoryAsAttack(t *testing.T) {
	engine := NewEngine()
	RegisterDirectoryRules(engine)
	now := time.Now().UTC()
	snapshot := &model.CollectionSnapshot{
		Phase: model.PhaseADAssess, StartedAt: now, CompletedAt: now,
		Directory: &model.DirectoryData{
			Domain: &model.DomainInfo{DomainSID: "S-1-5-21-1-2-3"},
			Users: []model.ADUser{
				{SAMAccountName: "legacy", DistinguishedName: "CN=legacy,DC=corp,DC=local", Enabled: true, DontRequirePreauth: true, UserAccountControl: 0x400000},
				{SAMAccountName: "disabled", DistinguishedName: "CN=disabled,DC=corp,DC=local", Enabled: false, DontRequirePreauth: true},
				{SAMAccountName: "svc", DistinguishedName: "CN=svc,DC=corp,DC=local", Enabled: true, PasswordNotRequired: true, UserAccountControl: 0x20, ServicePrincipalNames: []string{"HTTP/app.corp.local"}},
			},
			Computers: []model.ADComputer{{Name: "APP01", DistinguishedName: "CN=APP01,DC=corp,DC=local", Enabled: true, TrustedForDelegation: true, UserAccountControl: 0x80000}},
			Trusts:    []model.ADTrust{{TargetName: "partner.corp.local", DistinguishedName: "CN=partner,DC=corp,DC=local", Direction: "Inbound", TrustType: "ActiveDirectory"}},
		},
	}
	report := engine.Analyze(model.BuildMetadata{ToolName: "WinNyx"}, snapshot)
	byID := make(map[string][]model.Finding)
	for _, finding := range report.Findings {
		byID[finding.ID] = append(byID[finding.ID], finding)
	}
	if len(byID["AD-001"]) != 1 || byID["AD-001"][0].AffectedObject != "CN=legacy,DC=corp,DC=local" {
		t.Fatalf("unexpected pre-auth findings: %+v", byID["AD-001"])
	}
	if len(byID["AD-002"]) != 1 || byID["AD-002"][0].Severity != model.SeverityMedium {
		t.Fatalf("unexpected unconstrained delegation finding: %+v", byID["AD-002"])
	}
	if len(byID["AD-007"]) != 1 || byID["AD-007"][0].Severity != model.SeverityInformational {
		t.Fatalf("SPN inventory should be informational: %+v", byID["AD-007"])
	}
	if len(byID["AD-009"]) != 1 || byID["AD-009"][0].ValidationStatus != model.StatusConfirmed {
		t.Fatalf("password-not-required flag should be reported as observed configuration: %+v", byID["AD-009"])
	}
	if len(byID["AD-010"]) != 1 || byID["AD-010"][0].Severity != model.SeverityInformational {
		t.Fatalf("trust inventory should remain informational: %+v", byID["AD-010"])
	}
}

func TestDirectoryRulesAssessLegacyEncryptionAndBroadACL(t *testing.T) {
	engine := NewEngine()
	RegisterDirectoryRules(engine)
	now := time.Now().UTC()
	snapshot := &model.CollectionSnapshot{
		Phase: model.PhaseADAssess, StartedAt: now, CompletedAt: now,
		Directory: &model.DirectoryData{
			Domain: &model.DomainInfo{DistinguishedName: "DC=corp,DC=local", DomainSID: "S-1-5-21-1-2-3"},
			Users:  []model.ADUser{{SAMAccountName: "legacy", DistinguishedName: "CN=legacy,DC=corp,DC=local", SupportedEncTypes: 0x3}},
			Groups: []model.ADGroup{{SAMAccountName: "Operators", DistinguishedName: "CN=Operators,DC=corp,DC=local", RawSecurityDescriptor: broadWriteDescriptor()}},
		},
	}
	report := engine.Analyze(model.BuildMetadata{ToolName: "WinNyx"}, snapshot)
	var encryption, acl bool
	for _, finding := range report.Findings {
		if finding.ID == "AD-003" && finding.Severity == model.SeverityMedium {
			encryption = true
		}
		if finding.ID == "AD-004" && finding.AffectedObject == "CN=Operators,DC=corp,DC=local" {
			acl = true
			for _, evidence := range finding.Evidence {
				if strings.Contains(evidence, "WriteData") {
					t.Fatalf("directory ACL evidence used filesystem rights: %v", finding.Evidence)
				}
			}
		}
	}
	if !encryption || !acl {
		t.Fatalf("expected DES and broad ACL findings, got %+v", report.Findings)
	}
}

func TestDirectoryRulesMapNestedPrivilegedMembershipAndStaleAccount(t *testing.T) {
	engine := NewEngine()
	RegisterDirectoryRules(engine)
	lastLogon := time.Now().UTC().Add(-120 * 24 * time.Hour).Format(time.RFC3339)
	now := time.Now().UTC()
	snapshot := &model.CollectionSnapshot{
		Phase: model.PhaseADAssess, StartedAt: now, CompletedAt: now,
		Directory: &model.DirectoryData{Groups: []model.ADGroup{
			{SAMAccountName: "Domain Admins", SID: "S-1-5-21-1-2-3-512", DistinguishedName: "CN=Domain Admins,DC=corp,DC=local", Members: []string{"CN=IT Admins,DC=corp,DC=local"}},
			{SAMAccountName: "IT Admins", SID: "S-1-5-21-1-2-3-1001", DistinguishedName: "CN=IT Admins,DC=corp,DC=local", Members: []string{"CN=alice,DC=corp,DC=local"}},
		}, Users: []model.ADUser{{SAMAccountName: "alice", DistinguishedName: "CN=alice,DC=corp,DC=local", Enabled: true, LastLogonTimestamp: lastLogon}}},
	}
	report := engine.Analyze(model.BuildMetadata{ToolName: "WinNyx"}, snapshot)
	var nested, stale bool
	for _, finding := range report.Findings {
		if finding.ID == "AD-005" && finding.AffectedObject == "CN=Domain Admins,DC=corp,DC=local" {
			nested = true
		}
		if finding.ID == "AD-006" && finding.AffectedObject == "CN=alice,DC=corp,DC=local" {
			stale = true
		}
	}
	if !nested || !stale {
		t.Fatalf("expected nested privileged membership and stale account observations, got %+v", report.Findings)
	}
}

func broadWriteDescriptor() []byte {
	sid := []byte{1, 1, 0, 0, 0, 0, 0, 5, 11, 0, 0, 0}
	aceSize := 8 + len(sid)
	aclSize := 8 + aceSize
	data := make([]byte, 20+aclSize)
	data[0] = 1
	binary.LittleEndian.PutUint16(data[2:4], 0x8004)
	binary.LittleEndian.PutUint32(data[16:20], 20)
	acl := data[20:]
	acl[0] = 2
	binary.LittleEndian.PutUint16(acl[2:4], uint16(aclSize))
	binary.LittleEndian.PutUint16(acl[4:6], 1)
	ace := acl[8:]
	ace[0] = 0
	binary.LittleEndian.PutUint16(ace[2:4], uint16(aceSize))
	binary.LittleEndian.PutUint32(ace[4:8], 0x10000000)
	copy(ace[8:], sid)
	return data
}
