package model

import "time"

type DirectoryData struct {
	Metadata  DirectoryCollectionMetadata `json:"metadata"`
	Domain    *DomainInfo                 `json:"domain,omitempty"`
	Users     []ADUser                    `json:"users,omitempty"`
	Groups    []ADGroup                   `json:"groups,omitempty"`
	Computers []ADComputer                `json:"computers,omitempty"`
	OUs       []ADOrganizationalUnit      `json:"ous,omitempty"`
	GPOs      []ADGPO                     `json:"gpos,omitempty"`
	SPNs      []SPNEntry                  `json:"spns,omitempty"`
	Trusts    []ADTrust                   `json:"trusts,omitempty"`
	RootDSE   map[string]string           `json:"root_dse,omitempty"`
}

type DomainInfo struct {
	DNSName               string             `json:"dns_name"`
	NetBIOSName           string             `json:"netbios_name,omitempty"`
	DistinguishedName     string             `json:"distinguished_name"`
	DomainSID             string             `json:"domain_sid,omitempty"`
	DomainFunctionalLevel string             `json:"domain_functional_level,omitempty"`
	ForestFunctionalLevel string             `json:"forest_functional_level,omitempty"`
	DomainControllers     []DomainController `json:"domain_controllers,omitempty"`
	MinPasswordLength     int                `json:"min_password_length,omitempty"`
	PasswordHistoryLength int                `json:"password_history_length,omitempty"`
	LockoutThreshold      int                `json:"lockout_threshold,omitempty"`
	MaxPasswordAgeDays    int                `json:"max_password_age_days,omitempty"`
	RawSecurityDescriptor []byte             `json:"-"`
}

type DomainController struct {
	Name            string `json:"name"`
	DNSHostName     string `json:"dns_hostname"`
	Site            string `json:"site,omitempty"`
	OS              string `json:"os,omitempty"`
	IsGlobalCatalog bool   `json:"is_global_catalog,omitempty"`
	IsReadOnly      bool   `json:"is_read_only,omitempty"`
}

type ADUser struct {
	SAMAccountName        string   `json:"sam_account_name"`
	DistinguishedName     string   `json:"distinguished_name"`
	DisplayName           string   `json:"display_name,omitempty"`
	UserPrincipalName     string   `json:"user_principal_name,omitempty"`
	SID                   string   `json:"sid,omitempty"`
	Enabled               bool     `json:"enabled"`
	PasswordNeverExpires  bool     `json:"password_never_expires"`
	PasswordNotRequired   bool     `json:"password_not_required"`
	DontRequirePreauth    bool     `json:"dont_require_preauth"`
	TrustedForDelegation  bool     `json:"trusted_for_delegation"`
	TrustedToAuthForDeleg bool     `json:"trusted_to_auth_for_delegation"`
	UseDESKeyOnly         bool     `json:"use_des_key_only,omitempty"`
	AdminCount            int      `json:"admin_count,omitempty"`
	AccountExpires        string   `json:"account_expires,omitempty"`
	LastLogon             string   `json:"last_logon,omitempty"`
	LastLogonTimestamp    string   `json:"last_logon_timestamp,omitempty"`
	PwdLastSet            string   `json:"pwd_last_set,omitempty"`
	UserAccountControl    uint32   `json:"user_account_control"`
	PrimaryGroupID        int      `json:"primary_group_id,omitempty"`
	MemberOf              []string `json:"member_of,omitempty"`
	ServicePrincipalNames []string `json:"service_principal_names,omitempty"`
	AllowedToDelegateTo   []string `json:"allowed_to_delegate_to,omitempty"`
	SupportedEncTypes     uint32   `json:"supported_encryption_types,omitempty"`
	RawSecurityDescriptor []byte   `json:"-"`
}

type ADGroup struct {
	Name                  string   `json:"name"`
	SAMAccountName        string   `json:"sam_account_name"`
	DistinguishedName     string   `json:"distinguished_name"`
	SID                   string   `json:"sid,omitempty"`
	Description           string   `json:"description,omitempty"`
	GroupType             int32    `json:"group_type"`
	Scope                 string   `json:"scope,omitempty"`
	AdminCount            int      `json:"admin_count,omitempty"`
	Members               []string `json:"members,omitempty"`
	MemberOf              []string `json:"member_of,omitempty"`
	RawSecurityDescriptor []byte   `json:"-"`
}

type ADComputer struct {
	Name                   string   `json:"name"`
	SAMAccountName         string   `json:"sam_account_name"`
	DistinguishedName      string   `json:"distinguished_name"`
	DNSHostName            string   `json:"dns_hostname,omitempty"`
	SID                    string   `json:"sid,omitempty"`
	OperatingSystem        string   `json:"operating_system,omitempty"`
	OperatingSystemVersion string   `json:"operating_system_version,omitempty"`
	Enabled                bool     `json:"enabled"`
	TrustedForDelegation   bool     `json:"trusted_for_delegation"`
	TrustedToAuthForDeleg  bool     `json:"trusted_to_auth_for_delegation"`
	LastLogonTimestamp     string   `json:"last_logon_timestamp,omitempty"`
	UserAccountControl     uint32   `json:"user_account_control"`
	ServicePrincipalNames  []string `json:"service_principal_names,omitempty"`
	AllowedToDelegateTo    []string `json:"allowed_to_delegate_to,omitempty"`
	HasRBCD                bool     `json:"has_rbcd,omitempty"`
	RawRBCD                []byte   `json:"-"`
	SupportedEncTypes      uint32   `json:"supported_encryption_types,omitempty"`
	RawSecurityDescriptor  []byte   `json:"-"`
}

type ADOrganizationalUnit struct {
	Name                  string   `json:"name"`
	DistinguishedName     string   `json:"distinguished_name"`
	Description           string   `json:"description,omitempty"`
	GPLink                string   `json:"gp_link,omitempty"`
	GPOptions             int      `json:"gp_options,omitempty"`
	LinkedGPOs            []string `json:"linked_gpos,omitempty"`
	RawSecurityDescriptor []byte   `json:"-"`
}

type ADGPO struct {
	Name                  string `json:"name"`
	DisplayName           string `json:"display_name"`
	DistinguishedName     string `json:"distinguished_name"`
	FileSysPath           string `json:"file_sys_path,omitempty"`
	VersionNumber         int    `json:"version_number,omitempty"`
	Flags                 int    `json:"flags,omitempty"`
	RawSecurityDescriptor []byte `json:"-"`
}

type SPNEntry struct {
	SPN               string `json:"spn"`
	AccountName       string `json:"account_name"`
	ObjectClass       string `json:"object_class"`
	DistinguishedName string `json:"distinguished_name"`
	Enabled           bool   `json:"enabled"`
	AdminCount        int    `json:"admin_count,omitempty"`
}

type ADTrust struct {
	TargetName            string   `json:"target_name"`
	FlatName              string   `json:"flat_name,omitempty"`
	Direction             string   `json:"direction"`
	TrustType             string   `json:"trust_type"`
	Attributes            uint32   `json:"attributes"`
	AttributeFlags        []string `json:"attribute_flags,omitempty"`
	SIDFiltering          bool     `json:"sid_filtering"`
	DistinguishedName     string   `json:"distinguished_name,omitempty"`
	RawSecurityDescriptor []byte   `json:"-"`
}

type DirectoryCollectionMetadata struct {
	DomainController string    `json:"domain_controller,omitempty"`
	SearchBase       string    `json:"search_base,omitempty"`
	StartedAt        time.Time `json:"started_at,omitempty"`
	CompletedAt      time.Time `json:"completed_at,omitempty"`
}
