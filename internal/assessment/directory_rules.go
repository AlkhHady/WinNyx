package assessment

import (
	"fmt"
	"strings"
	"time"

	"github.com/AlkhHady/WinNyx/internal/model"
	"github.com/AlkhHady/WinNyx/internal/platform"
)

type directoryRule struct {
	id string
	fn func(*model.CollectionSnapshot) []model.Finding
}

func (r directoryRule) ID() string                                              { return r.id }
func (r directoryRule) Phase() model.Phase                                      { return model.PhaseADAssess }
func (r directoryRule) Evaluate(snap *model.CollectionSnapshot) []model.Finding { return r.fn(snap) }

func RegisterDirectoryRules(e *Engine) {
	rules := []directoryRule{
		{id: "AD-001", fn: evalADNoPreauth},
		{id: "AD-002", fn: evalADDelegation},
		{id: "AD-003", fn: evalADEncryption},
		{id: "AD-004", fn: evalADBroadACLs},
		{id: "AD-005", fn: evalADPrivilegedMembership},
		{id: "AD-006", fn: evalADStaleAccounts},
		{id: "AD-007", fn: evalADSPNs},
		{id: "AD-008", fn: evalADRBCD},
		{id: "AD-009", fn: evalADAccountHygiene},
		{id: "AD-010", fn: evalADTrustInventory},
	}
	for _, rule := range rules {
		e.RegisterRule(rule)
	}
}

func evalADNoPreauth(snap *model.CollectionSnapshot) []model.Finding {
	if snap.Directory == nil {
		return nil
	}
	var findings []model.Finding
	for _, user := range snap.Directory.Users {
		if !user.Enabled || !user.DontRequirePreauth {
			continue
		}
		findings = append(findings, model.Finding{
			ID: "AD-001", Title: "Kerberos Pre-Authentication Not Required", Category: "Account Security",
			Severity: model.SeverityMedium, Confidence: model.ConfidenceHigh,
			Description:      "This enabled account is configured without Kerberos pre-authentication. The configuration can expose encrypted authentication material to offline password guessing; WinNyx did not request or attempt to obtain that material.",
			AffectedObject:   user.DistinguishedName,
			Evidence:         []string{"sAMAccountName=" + user.SAMAccountName, fmt.Sprintf("userAccountControl=0x%08x", user.UserAccountControl), "DONT_REQUIRE_PREAUTH=true"},
			SecurityImpact:   "A weak account password may be guessed offline without first authenticating to the domain.",
			Recommendation:   "Enable Kerberos pre-authentication unless a documented application requirement prevents it, and review the account password policy.",
			ValidationStatus: model.StatusPotential,
		})
	}
	return findings
}

func evalADDelegation(snap *model.CollectionSnapshot) []model.Finding {
	if snap.Directory == nil {
		return nil
	}
	domainControllers := make(map[string]struct{})
	if snap.Directory.Domain != nil {
		for _, dc := range snap.Directory.Domain.DomainControllers {
			domainControllers[strings.ToLower(dc.Name)] = struct{}{}
			domainControllers[strings.ToLower(dc.DNSHostName)] = struct{}{}
		}
	}
	var findings []model.Finding
	for _, user := range snap.Directory.Users {
		if !user.Enabled {
			continue
		}
		if _, isDC := domainControllers[strings.ToLower(user.SAMAccountName)]; isDC {
			continue
		}
		if user.TrustedForDelegation {
			findings = append(findings, delegationFinding(user.DistinguishedName, user.SAMAccountName, "Unconstrained delegation", []string{"userAccountControl=TRUSTED_FOR_DELEGATION", fmt.Sprintf("userAccountControl=0x%08x", user.UserAccountControl)}))
		}
		if user.TrustedToAuthForDeleg || len(user.AllowedToDelegateTo) > 0 {
			evidence := []string{"sAMAccountName=" + user.SAMAccountName}
			if user.TrustedToAuthForDeleg {
				evidence = append(evidence, "userAccountControl=TRUSTED_TO_AUTH_FOR_DELEGATION")
			}
			for _, target := range user.AllowedToDelegateTo {
				evidence = append(evidence, "AllowedToDelegateTo="+target)
			}
			findings = append(findings, delegationFinding(user.DistinguishedName, user.SAMAccountName, "Constrained delegation", evidence))
		}
	}
	for _, computer := range snap.Directory.Computers {
		if !computer.Enabled {
			continue
		}
		if _, isDC := domainControllers[strings.ToLower(computer.Name)]; isDC {
			continue
		}
		if computer.TrustedForDelegation {
			findings = append(findings, delegationFinding(computer.DistinguishedName, computer.Name, "Unconstrained delegation", []string{"userAccountControl=TRUSTED_FOR_DELEGATION", fmt.Sprintf("userAccountControl=0x%08x", computer.UserAccountControl)}))
		}
		if computer.TrustedToAuthForDeleg || len(computer.AllowedToDelegateTo) > 0 {
			evidence := []string{"computer=" + computer.Name}
			if computer.TrustedToAuthForDeleg {
				evidence = append(evidence, "userAccountControl=TRUSTED_TO_AUTH_FOR_DELEGATION")
			}
			for _, target := range computer.AllowedToDelegateTo {
				evidence = append(evidence, "AllowedToDelegateTo="+target)
			}
			findings = append(findings, delegationFinding(computer.DistinguishedName, computer.Name, "Constrained delegation", evidence))
		}
	}
	return findings
}

func delegationFinding(object, name, kind string, evidence []string) model.Finding {
	severity := model.SeverityMedium
	if kind == "Constrained delegation" {
		severity = model.SeverityInformational
	}
	return model.Finding{
		ID: "AD-002", Title: kind + " Configured", Category: "Kerberos Delegation", Severity: severity, Confidence: model.ConfidenceHigh,
		Description:    fmt.Sprintf("%s is configured for enabled account %s. The setting alone does not establish that the account is exploitable.", kind, name),
		AffectedObject: object, Evidence: evidence,
		SecurityImpact:   "Delegation can extend the impact of compromise to services or users represented by delegated tickets.",
		Recommendation:   "Limit delegation to documented service requirements, prefer constrained delegation, and exclude sensitive accounts from delegation.",
		ValidationStatus: model.StatusPotential,
	}
}

func evalADEncryption(snap *model.CollectionSnapshot) []model.Finding {
	if snap.Directory == nil {
		return nil
	}
	var findings []model.Finding
	add := func(object, name string, flags uint32) {
		if flags == 0 {
			return
		}
		var legacy []string
		if flags&0x1 != 0 {
			legacy = append(legacy, "DES-CBC-CRC")
		}
		if flags&0x2 != 0 {
			legacy = append(legacy, "DES-CBC-MD5")
		}
		if len(legacy) > 0 {
			findings = append(findings, model.Finding{ID: "AD-003", Title: "Legacy DES Kerberos Encryption Enabled", Category: "Kerberos Encryption", Severity: model.SeverityMedium, Confidence: model.ConfidenceHigh,
				Description: "The account advertises a legacy DES Kerberos encryption type.", AffectedObject: object,
				Evidence:       []string{"Account=" + name, fmt.Sprintf("msDS-SupportedEncryptionTypes=0x%x", flags), "LegacyTypes=" + strings.Join(legacy, ", ")},
				SecurityImpact: "DES provides weak cryptographic protection and may permit downgrade to legacy Kerberos encryption.",
				Recommendation: "Remove DES encryption types and verify clients and services support AES Kerberos encryption.", ValidationStatus: model.StatusConfirmed})
			return
		}
		if flags&0x4 != 0 {
			findings = append(findings, model.Finding{ID: "AD-003", Title: "RC4 Kerberos Encryption Supported", Category: "Kerberos Encryption", Severity: model.SeverityInformational, Confidence: model.ConfidenceHigh,
				Description: "The account advertises RC4 Kerberos encryption. RC4 support is a compatibility observation and is not by itself evidence of an exploitable weakness.", AffectedObject: object,
				Evidence:       []string{"Account=" + name, fmt.Sprintf("msDS-SupportedEncryptionTypes=0x%x", flags), "RC4=true"},
				SecurityImpact: "Legacy encryption support can reduce Kerberos cryptographic strength and may enable downgrade scenarios.",
				Recommendation: "Prefer AES encryption and remove RC4 support when dependent systems have been updated.", ValidationStatus: model.StatusInformational})
		}
	}
	for _, user := range snap.Directory.Users {
		add(user.DistinguishedName, user.SAMAccountName, user.SupportedEncTypes)
	}
	for _, computer := range snap.Directory.Computers {
		add(computer.DistinguishedName, computer.Name, computer.SupportedEncTypes)
	}
	return findings
}

func evalADBroadACLs(snap *model.CollectionSnapshot) []model.Finding {
	if snap.Directory == nil {
		return nil
	}
	trustees := broadADTrustees(snap.Directory.Domain)
	objects := make([]aclObject, 0, len(snap.Directory.Users)+len(snap.Directory.Groups)+len(snap.Directory.Computers)+len(snap.Directory.OUs)+len(snap.Directory.GPOs)+len(snap.Directory.Trusts)+1)
	if domain := snap.Directory.Domain; domain != nil {
		objects = append(objects, aclObject{name: "Domain root", dn: domain.DistinguishedName, descriptor: domain.RawSecurityDescriptor, critical: true})
	}
	for _, user := range snap.Directory.Users {
		objects = append(objects, aclObject{name: user.SAMAccountName, dn: user.DistinguishedName, descriptor: user.RawSecurityDescriptor})
	}
	for _, group := range snap.Directory.Groups {
		objects = append(objects, aclObject{name: group.SAMAccountName, dn: group.DistinguishedName, descriptor: group.RawSecurityDescriptor})
	}
	for _, computer := range snap.Directory.Computers {
		objects = append(objects, aclObject{name: computer.Name, dn: computer.DistinguishedName, descriptor: computer.RawSecurityDescriptor})
	}
	for _, ou := range snap.Directory.OUs {
		objects = append(objects, aclObject{name: ou.Name, dn: ou.DistinguishedName, descriptor: ou.RawSecurityDescriptor})
	}
	for _, gpo := range snap.Directory.GPOs {
		objects = append(objects, aclObject{name: gpo.DisplayName, dn: gpo.DistinguishedName, descriptor: gpo.RawSecurityDescriptor, critical: true})
	}
	for _, trust := range snap.Directory.Trusts {
		objects = append(objects, aclObject{name: trust.TargetName, dn: trust.DistinguishedName, descriptor: trust.RawSecurityDescriptor, critical: true})
	}
	var findings []model.Finding
	for _, object := range objects {
		if len(object.descriptor) == 0 {
			continue
		}
		sd, err := platform.ParseSecurityDescriptor(object.descriptor)
		if err != nil {
			findings = append(findings, model.Finding{ID: "AD-004", Title: "Directory Object ACL Could Not Be Assessed", Category: "Active Directory ACLs", Severity: model.SeverityInformational, Confidence: model.ConfidenceLow,
				Description: "The collected security descriptor could not be parsed, so broad write permissions on this object were not evaluated.", AffectedObject: object.dn,
				Evidence: []string{"Object=" + object.name, "ParserError=" + err.Error()}, SecurityImpact: "A dangerous permission could be missed when the ACL cannot be interpreted.",
				Recommendation: "Review this object's security descriptor with a trusted Windows ACL inspection tool.", ValidationStatus: model.StatusInformational})
			continue
		}
		access := platform.EvaluateWriteAccessNamed(sd, trustees, adDirectoryWriteMask, adDirectoryMapping, adDirectoryRightNames)
		if !access.Writable {
			continue
		}
		severity := model.SeverityMedium
		if object.critical && (containsRight(access.MatchedRights, "WriteDAC") || containsRight(access.MatchedRights, "WriteOwner")) {
			severity = model.SeverityHigh
		}
		findings = append(findings, model.Finding{ID: "AD-004", Title: "Broad Principal Has Directory Object Write Rights", Category: "Active Directory ACLs", Severity: severity, Confidence: model.ConfidenceMedium,
			Description: "A broad principal is granted a write-capable right on this directory object. Effective access can depend on inherited permissions and group membership.", AffectedObject: object.dn,
			Evidence:       append([]string{"Object=" + object.name}, aclEvidence("DACL", access)...),
			SecurityImpact: "A broadly available write permission may allow unintended changes to the object or its security policy.",
			Recommendation: "Review the ACE, inheritance, and intended principals; remove broad write permissions where they are not required.", ValidationStatus: model.StatusPotential})
	}
	return findings
}

type aclObject struct {
	name       string
	dn         string
	descriptor []byte
	critical   bool
}

var (
	adDirectoryMapping    = platform.GenericMapping{Read: 0x00020094, Write: 0x00020028, Execute: 0x00020004, All: 0x000F01FF}
	adDirectoryWriteMask  = uint32(0x00000001 | 0x00000002 | 0x00000008 | 0x00000020 | 0x00000040 | 0x00000100 | 0x00010000 | 0x00040000 | 0x00080000)
	adDirectoryRightNames = map[uint32]string{
		0x00000001: "CreateChild", 0x00000002: "DeleteChild", 0x00000008: "WriteSelf",
		0x00000020: "WriteProperty", 0x00000040: "DeleteTree", 0x00000100: "ExtendedRight",
		0x00010000: "Delete", 0x00040000: "WriteDACL", 0x00080000: "WriteOwner",
	}
)

func broadADTrustees(domain *model.DomainInfo) map[string]struct{} {
	trustees := map[string]struct{}{"S-1-1-0": {}, "S-1-5-11": {}, "S-1-5-32-545": {}}
	if domain != nil && domain.DomainSID != "" {
		trustees[domain.DomainSID+"-513"] = struct{}{}
	}
	return trustees
}

func containsRight(rights []string, target string) bool {
	for _, right := range rights {
		if right == target {
			return true
		}
	}
	return false
}

func evalADPrivilegedMembership(snap *model.CollectionSnapshot) []model.Finding {
	if snap.Directory == nil {
		return nil
	}
	groups := make(map[string]model.ADGroup, len(snap.Directory.Groups))
	users := make(map[string]model.ADUser, len(snap.Directory.Users))
	for _, group := range snap.Directory.Groups {
		groups[strings.ToLower(group.DistinguishedName)] = group
	}
	for _, user := range snap.Directory.Users {
		users[strings.ToLower(user.DistinguishedName)] = user
	}
	var findings []model.Finding
	for _, group := range snap.Directory.Groups {
		if !isPrivilegedADGroup(group) {
			continue
		}
		var evidence []string
		walkPrivilegedMembers(group, groups, users, map[string]struct{}{}, []string{group.SAMAccountName}, &evidence)
		if len(evidence) == 0 {
			continue
		}
		findings = append(findings, model.Finding{ID: "AD-005", Title: "Privileged Group Membership Map", Category: "Privileged Access", Severity: model.SeverityInformational, Confidence: model.ConfidenceHigh,
			Description: "The listed accounts and nested groups are members of a high-privilege domain group. Membership is reported for review and is not classified as excessive by itself.", AffectedObject: group.DistinguishedName,
			Evidence: evidence, SecurityImpact: "Membership in this group grants elevated rights within the domain or forest.",
			Recommendation: "Verify that each listed account and nested group has a current business need for privileged access.", ValidationStatus: model.StatusInformational})
	}
	return findings
}

func walkPrivilegedMembers(group model.ADGroup, groups map[string]model.ADGroup, users map[string]model.ADUser, visited map[string]struct{}, path []string, evidence *[]string) {
	key := strings.ToLower(group.DistinguishedName)
	if _, ok := visited[key]; ok {
		return
	}
	visited[key] = struct{}{}
	defer delete(visited, key)
	for _, memberDN := range group.Members {
		memberKey := strings.ToLower(memberDN)
		if nested, ok := groups[memberKey]; ok {
			nextPath := append(append([]string(nil), path...), nested.SAMAccountName)
			*evidence = append(*evidence, "NestedGroup="+strings.Join(nextPath, " -> "))
			walkPrivilegedMembers(nested, groups, users, visited, nextPath, evidence)
			continue
		}
		if user, ok := users[memberKey]; ok {
			*evidence = append(*evidence, "Member="+strings.Join(path, " -> ")+" -> "+user.SAMAccountName)
		}
		if len(*evidence) >= 100 {
			return
		}
	}
}

func isPrivilegedADGroup(group model.ADGroup) bool {
	sid := strings.ToUpper(group.SID)
	for _, suffix := range []string{"-512", "-518", "-519", "-520", "-544", "-548", "-549", "-550", "-551"} {
		if strings.HasSuffix(sid, suffix) {
			return true
		}
	}
	name := strings.ToLower(group.SAMAccountName)
	for _, privilegedName := range []string{"domain admins", "enterprise admins", "schema admins", "administrators", "account operators", "server operators", "print operators", "backup operators", "group policy creator owners"} {
		if name == privilegedName {
			return true
		}
	}
	return false
}

func evalADStaleAccounts(snap *model.CollectionSnapshot) []model.Finding {
	if snap.Directory == nil {
		return nil
	}
	cutoff := time.Now().UTC().Add(-90 * 24 * time.Hour)
	var findings []model.Finding
	for _, user := range snap.Directory.Users {
		if !user.Enabled || user.LastLogonTimestamp == "" {
			continue
		}
		lastLogon, err := time.Parse(time.RFC3339, user.LastLogonTimestamp)
		if err != nil || lastLogon.After(cutoff) {
			continue
		}
		findings = append(findings, model.Finding{ID: "AD-006", Title: "Enabled Account Has Stale Replicated Logon Timestamp", Category: "Account Hygiene", Severity: model.SeverityInformational, Confidence: model.ConfidenceMedium,
			Description: "The enabled account's lastLogonTimestamp is at least 90 days old. This replicated attribute is approximate and does not prove that the account is unused.", AffectedObject: user.DistinguishedName,
			Evidence:       []string{"sAMAccountName=" + user.SAMAccountName, "lastLogonTimestamp=" + user.LastLogonTimestamp, "Threshold=90 days"},
			SecurityImpact: "Unneeded enabled accounts expand the number of identities that must be protected and reviewed.",
			Recommendation: "Confirm account ownership and business need with the account owner before disabling or removing it.", ValidationStatus: model.StatusInformational})
	}
	return findings
}

func evalADSPNs(snap *model.CollectionSnapshot) []model.Finding {
	if snap.Directory == nil {
		return nil
	}
	var findings []model.Finding
	for _, user := range snap.Directory.Users {
		if !user.Enabled || len(user.ServicePrincipalNames) == 0 {
			continue
		}
		evidence := []string{"sAMAccountName=" + user.SAMAccountName}
		for _, spn := range user.ServicePrincipalNames {
			evidence = append(evidence, "SPN="+spn)
		}
		findings = append(findings, model.Finding{ID: "AD-007", Title: "Enabled User Account Has Service Principal Names", Category: "Kerberos Service Accounts", Severity: model.SeverityInformational, Confidence: model.ConfidenceHigh,
			Description: "This enabled user account is associated with service principal names. The inventory is informational; WinNyx did not request tickets or attempt credential recovery.", AffectedObject: user.DistinguishedName,
			Evidence: evidence, SecurityImpact: "Service identities require strong, managed credentials and a review of their assigned privileges.",
			Recommendation: "Prefer managed service accounts where supported and verify that the account has only required privileges.", ValidationStatus: model.StatusInformational})
	}
	return findings
}

func evalADRBCD(snap *model.CollectionSnapshot) []model.Finding {
	if snap.Directory == nil {
		return nil
	}
	trustees := broadADTrustees(snap.Directory.Domain)
	var findings []model.Finding
	for _, computer := range snap.Directory.Computers {
		if !computer.HasRBCD {
			continue
		}
		sd, err := platform.ParseSecurityDescriptor(computer.RawRBCD)
		if err == nil {
			access := platform.EvaluateWriteAccessNamed(sd, trustees, 0x100, adDirectoryMapping, adDirectoryRightNames)
			if access.Writable {
				findings = append(findings, model.Finding{ID: "AD-008", Title: "Broad Principal Allowed for Resource-Based Delegation", Category: "Kerberos Delegation", Severity: model.SeverityHigh, Confidence: model.ConfidenceMedium,
					Description: "The resource-based delegation descriptor grants a broad principal the directory control-access right used for delegation. Review the effective principals and ACE scope.", AffectedObject: computer.DistinguishedName,
					Evidence:       append([]string{"Computer=" + computer.Name}, aclEvidence("RBCD", access)...),
					SecurityImpact: "A broad principal may be able to obtain delegated access to services on this computer.",
					Recommendation: "Restrict the resource-based delegation descriptor to the specific trusted service principals that require it.", ValidationStatus: model.StatusPotential})
				continue
			}
		}
		findings = append(findings, model.Finding{ID: "AD-008", Title: "Resource-Based Constrained Delegation Configured", Category: "Kerberos Delegation", Severity: model.SeverityInformational, Confidence: model.ConfidenceHigh,
			Description: "A resource-based constrained delegation descriptor is present on this computer. Its presence alone is not evidence of a weakness.", AffectedObject: computer.DistinguishedName,
			Evidence:       []string{"Computer=" + computer.Name, "msDS-AllowedToActOnBehalfOfOtherIdentity=present"},
			SecurityImpact: "Review of the descriptor determines which principals may delegate access to services on this computer.",
			Recommendation: "Verify that each listed principal is an approved service identity and remove obsolete delegation entries.", ValidationStatus: model.StatusInformational})
	}
	return findings
}

func evalADAccountHygiene(snap *model.CollectionSnapshot) []model.Finding {
	if snap.Directory == nil {
		return nil
	}
	var findings []model.Finding
	for _, user := range snap.Directory.Users {
		if !user.Enabled {
			continue
		}
		if user.PasswordNotRequired {
			findings = append(findings, model.Finding{ID: "AD-009", Title: "Enabled Account Does Not Require a Password", Category: "Account Security", Severity: model.SeverityMedium, Confidence: model.ConfidenceHigh,
				Description: "The enabled account has the PASSWD_NOTREQD account-control flag set.", AffectedObject: user.DistinguishedName,
				Evidence:       []string{"sAMAccountName=" + user.SAMAccountName, "userAccountControl=PASSWD_NOTREQD", fmt.Sprintf("userAccountControl=0x%08x", user.UserAccountControl)},
				SecurityImpact: "The account policy permits passwordless configuration, which weakens authentication assurance.",
				Recommendation: "Clear PASSWD_NOTREQD and ensure the account has a strong credential or an approved managed service identity.", ValidationStatus: model.StatusConfirmed})
		}
		if user.PasswordNeverExpires && user.AdminCount > 0 {
			findings = append(findings, model.Finding{ID: "AD-009", Title: "Protected-Account Marker with Password Never Expires", Category: "Account Security", Severity: model.SeverityInformational, Confidence: model.ConfidenceLow,
				Description: "The account has adminCount set and its password never expires. adminCount is a protection marker and does not prove current privileged-group membership.", AffectedObject: user.DistinguishedName,
				Evidence:       []string{"sAMAccountName=" + user.SAMAccountName, "adminCount=" + fmt.Sprint(user.AdminCount), "DONT_EXPIRE_PASSWORD=true"},
				SecurityImpact: "Long-lived credentials on accounts that may be protected increase the time available for credential exposure and reuse.",
				Recommendation: "Confirm the account's current role and use an appropriate managed rotation policy where possible.", ValidationStatus: model.StatusInformational})
		}
	}
	return findings
}

func evalADTrustInventory(snap *model.CollectionSnapshot) []model.Finding {
	if snap.Directory == nil {
		return nil
	}
	var findings []model.Finding
	for _, trust := range snap.Directory.Trusts {
		evidence := []string{"Target=" + trust.TargetName, "Direction=" + trust.Direction, "Type=" + trust.TrustType, fmt.Sprintf("TrustAttributes=0x%x", trust.Attributes), fmt.Sprintf("SIDFilteringIndicated=%t", trust.SIDFiltering)}
		for _, flag := range trust.AttributeFlags {
			evidence = append(evidence, "Attribute="+flag)
		}
		findings = append(findings, model.Finding{ID: "AD-010", Title: "Domain Trust Configuration Observed", Category: "Domain Relationships", Severity: model.SeverityInformational, Confidence: model.ConfidenceHigh,
			Description: "This trust relationship was collected for review. The configuration is not classified as weak based on direction or trust type alone.", AffectedObject: trust.DistinguishedName,
			Evidence: evidence, SecurityImpact: "Trust direction and filtering affect which identities and security identifiers can cross domain boundaries.",
			Recommendation:   "Verify that the relationship, direction, scope, and SID-filtering configuration match the approved domain trust design.",
			ValidationStatus: model.StatusInformational})
	}
	return findings
}
