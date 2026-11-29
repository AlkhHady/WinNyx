package platform

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/AlkhHady/WinNyx/internal/model"
	"github.com/go-ldap/ldap/v3"
)

const directoryPageSize = 500

func CollectDirectory(ctx context.Context, domainController, searchBase string, progress func(string)) (*model.DirectoryData, []model.CollectionError) {
	step := func(label string) {
		if progress != nil {
			progress(label)
		}
	}
	started := time.Now().UTC()
	errs := make([]model.CollectionError, 0)
	addErr := func(target, code string, err error) {
		errs = append(errs, model.CollectionError{Collector: "ad.enumeration", Target: target, Code: code, Message: err.Error(), Timestamp: time.Now().UTC()})
	}

	dc := strings.TrimSpace(domainController)
	domain := strings.TrimSpace(os.Getenv("USERDNSDOMAIN"))
	if dc == "" {
		if domain == "" {
			return nil, []model.CollectionError{{Collector: "ad.enumeration", Code: "DOMAIN_UNAVAILABLE", Message: "domain controller was not specified and USERDNSDOMAIN is unavailable", Timestamp: time.Now().UTC()}}
		}
		_, records, err := net.DefaultResolver.LookupSRV(ctx, "ldap", "tcp", "dc._msdcs."+domain)
		if err != nil || len(records) == 0 {
			if err == nil {
				err = fmt.Errorf("no LDAP domain controller records found for %s", domain)
			}
			return nil, []model.CollectionError{{Collector: "ad.enumeration", Target: domain, Code: "DC_DISCOVERY_FAILED", Message: err.Error(), Timestamp: time.Now().UTC()}}
		}
		dc = net.JoinHostPort(strings.TrimSuffix(records[0].Target, "."), fmt.Sprint(records[0].Port))
	}

	conn, err := dialDirectory(ctx, dc)
	if err != nil {
		addErr(dc, "LDAP_CONNECT_FAILED", err)
		return nil, errs
	}
	defer conn.Close()
	watchDone := make(chan struct{})
	defer close(watchDone)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-watchDone:
		}
	}()

	step("Reading LDAP RootDSE and resolving the search base")
	root, err := conn.Search(ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 10, false,
		"(objectClass=*)", []string{"defaultNamingContext", "rootDomainNamingContext", "dnsHostName", "namingContexts", "supportedCapabilities"}, nil))
	if err != nil || root == nil || len(root.Entries) == 0 {
		if err == nil {
			err = fmt.Errorf("RootDSE returned no entries")
		}
		addErr("RootDSE", "ROOT_DSE_FAILED", err)
		return nil, errs
	}
	rootEntry := root.Entries[0]
	base := strings.TrimSpace(searchBase)
	if base == "" {
		base = rootEntry.GetAttributeValue("defaultNamingContext")
	}
	if base == "" {
		addErr("RootDSE", "SEARCH_BASE_UNAVAILABLE", fmt.Errorf("defaultNamingContext is empty; provide an LDAP search base DN"))
		return nil, errs
	}

	data := &model.DirectoryData{
		Metadata: model.DirectoryCollectionMetadata{DomainController: dc, SearchBase: base, StartedAt: started},
		RootDSE:  make(map[string]string),
	}
	for _, name := range []string{"defaultNamingContext", "rootDomainNamingContext", "dnsHostName", "namingContexts", "supportedCapabilities"} {
		if value := rootEntry.GetAttributeValue(name); value != "" {
			data.RootDSE[name] = value
		}
	}

	step("Reading domain settings")
	domainResult, err := conn.Search(ldap.NewSearchRequest(base, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 10, false,
		"(objectClass=*)", []string{"objectSid", "nETBIOSName", "msDS-Behavior-Version", "minPwdLength", "pwdHistoryLength", "lockoutThreshold", "maxPwdAge", "nTSecurityDescriptor"}, nil))
	if err != nil {
		addErr("Domain", "DOMAIN_INFO_FAILED", err)
	}
	if domainResult != nil && len(domainResult.Entries) > 0 {
		entry := domainResult.Entries[0]
		data.Domain = &model.DomainInfo{
			DNSName:               domainNameFromDN(base),
			DistinguishedName:     base,
			NetBIOSName:           entry.GetAttributeValue("nETBIOSName"),
			DomainSID:             decodeSID(string(entry.GetRawAttributeValue("objectSid"))),
			DomainFunctionalLevel: entry.GetAttributeValue("msDS-Behavior-Version"),
			MinPasswordLength:     intAttribute(entry, "minPwdLength"),
			PasswordHistoryLength: intAttribute(entry, "pwdHistoryLength"),
			LockoutThreshold:      intAttribute(entry, "lockoutThreshold"),
			MaxPasswordAgeDays:    maxPasswordAgeDays(entry.GetAttributeValue("maxPwdAge")),
			RawSecurityDescriptor: entry.GetRawAttributeValue("nTSecurityDescriptor"),
		}
	} else if err == nil {
		addErr("Domain", "DOMAIN_INFO_EMPTY", fmt.Errorf("domain search returned no entry for %s", base))
	}
	if data.Domain == nil {
		data.Domain = &model.DomainInfo{DistinguishedName: base, DNSName: domainNameFromDN(base)}
	}
	rootDomainBase := rootEntry.GetAttributeValue("rootDomainNamingContext")
	if rootDomainBase != "" && !strings.EqualFold(rootDomainBase, base) {
		forestResult, forestErr := conn.Search(ldap.NewSearchRequest(rootDomainBase, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 10, false,
			"(objectClass=*)", []string{"msDS-Behavior-Version"}, nil))
		if forestErr != nil {
			addErr("Forest Root", "FOREST_INFO_FAILED", forestErr)
		} else if forestResult != nil && len(forestResult.Entries) > 0 {
			data.Domain.ForestFunctionalLevel = forestResult.Entries[0].GetAttributeValue("msDS-Behavior-Version")
		}
	}

	step("Enumerating users (paged, 500 entries per page)")
	users, err := searchDirectory(ctx, conn, base, "(&(objectCategory=person)(objectClass=user))", []string{
		"sAMAccountName", "distinguishedName", "displayName", "userPrincipalName", "objectSid", "userAccountControl", "nTSecurityDescriptor",
		"adminCount", "accountExpires", "lastLogon", "lastLogonTimestamp", "pwdLastSet", "primaryGroupID", "memberOf",
		"servicePrincipalName", "msDS-AllowedToDelegateTo", "msDS-SupportedEncryptionTypes",
	})
	if err != nil {
		addErr("Users", "USER_ENUMERATION_FAILED", err)
	}
	if users != nil {
		for _, entry := range users {
			flags := uint32Attribute(entry, "userAccountControl")
			user := model.ADUser{
				SAMAccountName: entry.GetAttributeValue("sAMAccountName"), DistinguishedName: entry.DN,
				DisplayName: entry.GetAttributeValue("displayName"), UserPrincipalName: entry.GetAttributeValue("userPrincipalName"),
				SID: decodeSID(string(entry.GetRawAttributeValue("objectSid"))), Enabled: flags&0x2 == 0,
				PasswordNeverExpires: flags&0x10000 != 0, PasswordNotRequired: flags&0x20 != 0,
				DontRequirePreauth: flags&0x400000 != 0, TrustedForDelegation: flags&0x80000 != 0,
				TrustedToAuthForDeleg: flags&0x1000000 != 0, UseDESKeyOnly: flags&0x200000 != 0,
				AdminCount: intAttribute(entry, "adminCount"), AccountExpires: windowsFileTime(entry.GetAttributeValue("accountExpires"), "Never"),
				LastLogon: windowsFileTime(entry.GetAttributeValue("lastLogon"), ""), LastLogonTimestamp: windowsFileTime(entry.GetAttributeValue("lastLogonTimestamp"), ""),
				PwdLastSet: windowsFileTime(entry.GetAttributeValue("pwdLastSet"), "Must change at next logon"), UserAccountControl: flags,
				PrimaryGroupID: intAttribute(entry, "primaryGroupID"), MemberOf: entry.GetAttributeValues("memberOf"),
				ServicePrincipalNames: entry.GetAttributeValues("servicePrincipalName"),
				AllowedToDelegateTo:   entry.GetAttributeValues("msDS-AllowedToDelegateTo"),
				SupportedEncTypes:     uint32Attribute(entry, "msDS-SupportedEncryptionTypes"), RawSecurityDescriptor: entry.GetRawAttributeValue("nTSecurityDescriptor"),
			}
			data.Users = append(data.Users, user)
			for _, spn := range user.ServicePrincipalNames {
				data.SPNs = append(data.SPNs, model.SPNEntry{SPN: spn, AccountName: user.SAMAccountName, ObjectClass: "user", DistinguishedName: user.DistinguishedName, Enabled: user.Enabled, AdminCount: user.AdminCount})
			}
		}
	}

	step("Enumerating groups and membership attributes (paged)")
	groups, err := searchDirectory(ctx, conn, base, "(objectCategory=group)", []string{"name", "sAMAccountName", "distinguishedName", "objectSid", "description", "groupType", "adminCount", "member", "memberOf", "nTSecurityDescriptor"})
	if err != nil {
		addErr("Groups", "GROUP_ENUMERATION_FAILED", err)
	}
	if groups != nil {
		for _, entry := range groups {
			members, memberErr := collectGroupMembers(ctx, conn, entry)
			if memberErr != nil {
				addErr(entry.DN, "GROUP_MEMBER_RANGE_FAILED", memberErr)
			}
			data.Groups = append(data.Groups, model.ADGroup{Name: entry.GetAttributeValue("name"), SAMAccountName: entry.GetAttributeValue("sAMAccountName"), DistinguishedName: entry.DN,
				SID: decodeSID(string(entry.GetRawAttributeValue("objectSid"))), Description: entry.GetAttributeValue("description"), GroupType: int32Attribute(entry, "groupType"),
				Scope: groupScope(int32Attribute(entry, "groupType")), AdminCount: intAttribute(entry, "adminCount"), Members: members, MemberOf: entry.GetAttributeValues("memberOf"), RawSecurityDescriptor: entry.GetRawAttributeValue("nTSecurityDescriptor")})
		}
	}

	step("Enumerating computer accounts and delegation attributes (paged)")
	computers, err := searchDirectory(ctx, conn, base, "(objectCategory=computer)", []string{"name", "sAMAccountName", "distinguishedName", "dNSHostName", "objectSid", "operatingSystem", "operatingSystemVersion", "userAccountControl", "lastLogonTimestamp", "servicePrincipalName", "msDS-AllowedToDelegateTo", "msDS-SupportedEncryptionTypes", "msDS-AllowedToActOnBehalfOfOtherIdentity", "nTSecurityDescriptor"})
	if err != nil {
		addErr("Computers", "COMPUTER_ENUMERATION_FAILED", err)
	}
	if computers != nil {
		for _, entry := range computers {
			flags := uint32Attribute(entry, "userAccountControl")
			rbcd := entry.GetRawAttributeValue("msDS-AllowedToActOnBehalfOfOtherIdentity")
			data.Computers = append(data.Computers, model.ADComputer{Name: entry.GetAttributeValue("name"), SAMAccountName: entry.GetAttributeValue("sAMAccountName"), DistinguishedName: entry.DN,
				DNSHostName: entry.GetAttributeValue("dNSHostName"), SID: decodeSID(string(entry.GetRawAttributeValue("objectSid"))), OperatingSystem: entry.GetAttributeValue("operatingSystem"),
				OperatingSystemVersion: entry.GetAttributeValue("operatingSystemVersion"), Enabled: flags&0x2 == 0, TrustedForDelegation: flags&0x80000 != 0,
				TrustedToAuthForDeleg: flags&0x1000000 != 0, LastLogonTimestamp: windowsFileTime(entry.GetAttributeValue("lastLogonTimestamp"), ""), UserAccountControl: flags,
				ServicePrincipalNames: entry.GetAttributeValues("servicePrincipalName"), AllowedToDelegateTo: entry.GetAttributeValues("msDS-AllowedToDelegateTo"),
				HasRBCD: len(rbcd) > 0, RawRBCD: rbcd,
				SupportedEncTypes: uint32Attribute(entry, "msDS-SupportedEncryptionTypes"), RawSecurityDescriptor: entry.GetRawAttributeValue("nTSecurityDescriptor")})
			for _, spn := range entry.GetAttributeValues("servicePrincipalName") {
				data.SPNs = append(data.SPNs, model.SPNEntry{SPN: spn, AccountName: entry.GetAttributeValue("sAMAccountName"), ObjectClass: "computer", DistinguishedName: entry.DN, Enabled: flags&0x2 == 0})
			}
		}
	}

	step("Enumerating organizational units and linked policy metadata (paged)")
	ous, err := searchDirectory(ctx, conn, base, "(objectClass=organizationalUnit)", []string{"name", "distinguishedName", "description", "gPLink", "gPOptions", "nTSecurityDescriptor"})
	if err != nil {
		addErr("Organizational Units", "OU_ENUMERATION_FAILED", err)
	}
	if ous != nil {
		for _, entry := range ous {
			gpLink := entry.GetAttributeValue("gPLink")
			data.OUs = append(data.OUs, model.ADOrganizationalUnit{Name: entry.GetAttributeValue("name"), DistinguishedName: entry.DN, Description: entry.GetAttributeValue("description"), GPLink: gpLink, GPOptions: intAttribute(entry, "gPOptions"), LinkedGPOs: parseGPOLinks(gpLink), RawSecurityDescriptor: entry.GetRawAttributeValue("nTSecurityDescriptor")})
		}
	}

	step("Enumerating Group Policy Objects (paged)")
	gpos, err := searchDirectory(ctx, conn, base, "(objectClass=groupPolicyContainer)", []string{"name", "displayName", "distinguishedName", "gPCFileSysPath", "versionNumber", "flags", "nTSecurityDescriptor"})
	if err != nil {
		addErr("Group Policy Objects", "GPO_ENUMERATION_FAILED", err)
	}
	if gpos != nil {
		for _, entry := range gpos {
			data.GPOs = append(data.GPOs, model.ADGPO{Name: entry.GetAttributeValue("name"), DisplayName: entry.GetAttributeValue("displayName"), DistinguishedName: entry.DN, FileSysPath: entry.GetAttributeValue("gPCFileSysPath"), VersionNumber: intAttribute(entry, "versionNumber"), Flags: intAttribute(entry, "flags"), RawSecurityDescriptor: entry.GetRawAttributeValue("nTSecurityDescriptor")})
		}
	}

	step("Enumerating domain trusts (paged)")
	trusts, err := searchDirectory(ctx, conn, base, "(objectClass=trustedDomain)", []string{"trustPartner", "flatName", "trustDirection", "trustType", "trustAttributes", "nTSecurityDescriptor"})
	if err != nil {
		addErr("Domain Trusts", "TRUST_ENUMERATION_FAILED", err)
	}
	if trusts != nil {
		for _, entry := range trusts {
			flags := uint32Attribute(entry, "trustAttributes")
			data.Trusts = append(data.Trusts, model.ADTrust{TargetName: entry.GetAttributeValue("trustPartner"), FlatName: entry.GetAttributeValue("flatName"), Direction: trustDirection(uint32Attribute(entry, "trustDirection")), TrustType: trustType(uint32Attribute(entry, "trustType")), Attributes: flags, AttributeFlags: trustAttributeNames(flags), SIDFiltering: flags&(0x4|0x40) != 0, DistinguishedName: entry.DN, RawSecurityDescriptor: entry.GetRawAttributeValue("nTSecurityDescriptor")})
		}
	}

	step("Identifying domain controllers")
	dcs, err := searchDirectory(ctx, conn, base, "(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))", []string{"name", "dNSHostName", "msDS-SiteName", "operatingSystem", "userAccountControl"})
	if err != nil {
		addErr("Domain Controllers", "DC_ENUMERATION_FAILED", err)
	}
	if dcs != nil {
		for _, entry := range dcs {
			flags := uint32Attribute(entry, "userAccountControl")
			data.Domain.DomainControllers = append(data.Domain.DomainControllers, model.DomainController{Name: entry.GetAttributeValue("name"), DNSHostName: entry.GetAttributeValue("dNSHostName"), Site: entry.GetAttributeValue("msDS-SiteName"), OS: entry.GetAttributeValue("operatingSystem"), IsReadOnly: flags&0x4000000 != 0})
		}
	}

	data.Metadata.CompletedAt = time.Now().UTC()
	step("Directory enumeration complete")
	return data, errs
}

func searchDirectory(ctx context.Context, conn *ldap.Conn, base, filter string, attrs []string) ([]*ldap.Entry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	request := ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 30, false, filter, attrs, []ldap.Control{ldap.NewControlPaging(directoryPageSize), &ldap.ControlMicrosoftSDFlags{ControlValue: 0x07}})
	result, err := conn.SearchWithPaging(request, directoryPageSize)
	if err := ctx.Err(); err != nil {
		return resultEntries(result), err
	}
	return resultEntries(result), err
}

func collectGroupMembers(ctx context.Context, conn *ldap.Conn, entry *ldap.Entry) ([]string, error) {
	var members []string
	nextRange := -1
	for _, attr := range entry.Attributes {
		if strings.EqualFold(attr.Name, "member") {
			return attr.Values, nil
		}
		if !strings.HasPrefix(strings.ToLower(attr.Name), "member;range=") {
			continue
		}
		members = append(members, attr.Values...)
		upper, complete, ok := parseMemberRange(attr.Name)
		if !ok {
			return members, fmt.Errorf("invalid member range attribute %q", attr.Name)
		}
		if complete {
			return members, nil
		}
		nextRange = upper + 1
	}
	if nextRange < 0 {
		return members, nil
	}

	for {
		if err := ctx.Err(); err != nil {
			return members, err
		}
		attribute := fmt.Sprintf("member;range=%d-*", nextRange)
		request := ldap.NewSearchRequest(entry.DN, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 10, false, "(objectClass=*)", []string{attribute}, nil)
		result, err := conn.Search(request)
		if err != nil {
			return members, err
		}
		if len(result.Entries) == 0 {
			return members, fmt.Errorf("no entry returned for member range starting at %d", nextRange)
		}
		found := false
		for _, attr := range result.Entries[0].Attributes {
			if !strings.HasPrefix(strings.ToLower(attr.Name), "member;range=") {
				continue
			}
			found = true
			members = append(members, attr.Values...)
			upper, complete, ok := parseMemberRange(attr.Name)
			if !ok {
				return members, fmt.Errorf("invalid member range attribute %q", attr.Name)
			}
			if complete {
				return members, nil
			}
			nextRange = upper + 1
		}
		if !found {
			return members, fmt.Errorf("server did not return the requested member range")
		}
	}
}

func parseMemberRange(name string) (int, bool, bool) {
	_, value, ok := strings.Cut(strings.ToLower(name), "member;range=")
	if !ok {
		return 0, false, false
	}
	_, upper, ok := strings.Cut(value, "-")
	if !ok {
		return 0, false, false
	}
	if upper == "*" {
		return 0, true, true
	}
	end, err := strconv.Atoi(upper)
	return end, false, err == nil && end >= 0
}

func resultEntries(result *ldap.SearchResult) []*ldap.Entry {
	if result == nil {
		return nil
	}
	return result.Entries
}

func intAttribute(entry *ldap.Entry, name string) int {
	var value int
	_, _ = fmt.Sscan(entry.GetAttributeValue(name), &value)
	return value
}

func int32Attribute(entry *ldap.Entry, name string) int32 { return int32(uint32Attribute(entry, name)) }

func uint32Attribute(entry *ldap.Entry, name string) uint32 {
	var value uint32
	_, _ = fmt.Sscan(entry.GetAttributeValue(name), &value)
	return value
}

func decodeSID(raw string) string {
	b := []byte(raw)
	if len(b) < 8 || int(b[1])*4+8 > len(b) {
		return ""
	}
	authority := uint64(0)
	for _, part := range b[2:8] {
		authority = authority<<8 | uint64(part)
	}
	parts := []string{fmt.Sprintf("S-%d-%d", b[0], authority)}
	for i := 0; i < int(b[1]); i++ {
		parts = append(parts, fmt.Sprint(binary.LittleEndian.Uint32(b[8+i*4:])))
	}
	return strings.Join(parts, "-")
}

func groupScope(groupType int32) string {
	switch uint32(groupType) & 0x0000000e {
	case 0x2:
		return "Global"
	case 0x4:
		return "DomainLocal"
	case 0x8:
		return "Universal"
	default:
		return "Unknown"
	}
}

func trustDirection(direction uint32) string {
	switch direction {
	case 1:
		return "Inbound"
	case 2:
		return "Outbound"
	case 3:
		return "Bidirectional"
	default:
		return "Disabled or Unknown"
	}
}

func trustType(kind uint32) string {
	switch kind {
	case 1:
		return "Downlevel"
	case 2:
		return "ActiveDirectory"
	case 3:
		return "MIT"
	default:
		return "Unknown"
	}
}

func trustAttributeNames(flags uint32) []string {
	names := []struct {
		flag uint32
		name string
	}{{0x1, "NonTransitive"}, {0x2, "UplevelOnly"}, {0x4, "QuarantinedDomain"}, {0x8, "ForestTransitive"}, {0x10, "CrossOrganization"}, {0x20, "WithinForest"}, {0x40, "TreatAsExternal"}, {0x80, "UsesRC4Encryption"}, {0x200, "CrossOrganizationNoTGTDelegation"}, {0x400, "PIMTrust"}}
	var out []string
	for _, item := range names {
		if flags&item.flag != 0 {
			out = append(out, item.name)
		}
	}
	return out
}

func maxPasswordAgeDays(raw string) int {
	var ticks int64
	if _, err := fmt.Sscan(raw, &ticks); err != nil || ticks >= 0 {
		return 0
	}
	return int(-(ticks / int64(24*time.Hour/100)))
}

func windowsFileTime(raw, zeroLabel string) string {
	var value uint64
	if _, err := fmt.Sscan(raw, &value); err != nil {
		return ""
	}
	if value == 0 {
		return zeroLabel
	}
	if value == uint64(1<<63-1) {
		return "Never"
	}
	const epochOffset = uint64(116444736000000000)
	if value < epochOffset || value-epochOffset > uint64((1<<63-1)/100) {
		return raw
	}
	return time.Unix(0, int64(value-epochOffset)*100).UTC().Format(time.RFC3339)
}

func domainNameFromDN(dn string) string {
	parts := strings.Split(dn, ",")
	labels := make([]string, 0, len(parts))
	for _, part := range parts {
		key, value, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok && strings.EqualFold(key, "DC") {
			labels = append(labels, value)
		}
	}
	return strings.Join(labels, ".")
}

func parseGPOLinks(raw string) []string {
	var links []string
	for rest := raw; ; {
		start := strings.Index(strings.ToUpper(rest), "[LDAP://")
		if start < 0 {
			return links
		}
		rest = rest[start+len("[LDAP://"):]
		end := strings.IndexByte(rest, ';')
		if end < 0 {
			return links
		}
		dn := strings.TrimSpace(rest[:end])
		if dn != "" {
			links = append(links, dn)
		}
	}
}
