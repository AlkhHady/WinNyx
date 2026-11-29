package model

type HostData struct {
	System         *SystemInfo         `json:"system,omitempty"`
	UsersAndGroups *UserGroupInfo      `json:"users_and_groups,omitempty"`
	Processes      []ProcessInfo       `json:"processes,omitempty"`
	Services       []ServiceInfo       `json:"services,omitempty"`
	ScheduledTasks []ScheduledTaskInfo `json:"scheduled_tasks,omitempty"`
	Software       []SoftwareInfo      `json:"software,omitempty"`
	Network        *NetworkInfo        `json:"network,omitempty"`
	Security       *SecurityConfig     `json:"security,omitempty"`
}

type SystemInfo struct {
	ComputerName   string       `json:"computer_name"`
	DNSHostName    string       `json:"dns_hostname,omitempty"`
	ProductName    string       `json:"product_name"`
	Edition        string       `json:"edition,omitempty"`
	Version        string       `json:"version"`
	DisplayVersion string       `json:"display_version,omitempty"`
	BuildNumber    string       `json:"build_number"`
	UBR            uint32       `json:"ubr,omitempty"`
	Architecture   string       `json:"architecture"`
	UptimeSeconds  uint64       `json:"uptime_seconds"`
	UptimeHuman    string       `json:"uptime_human"`
	Domain         string       `json:"domain,omitempty"`
	Workgroup      string       `json:"workgroup,omitempty"`
	DomainJoined   bool         `json:"domain_joined"`
	Hotfixes       []HotfixInfo `json:"hotfixes,omitempty"`
}

type HotfixInfo struct {
	ID     string `json:"id"`
	Source string `json:"source"`
}

type UserGroupInfo struct {
	CurrentUser     string           `json:"current_user"`
	CurrentDomain   string           `json:"current_domain,omitempty"`
	CurrentSID      string           `json:"current_sid,omitempty"`
	IntegrityLevel  string           `json:"integrity_level"`
	Elevated        bool             `json:"elevated"`
	TokenPrivileges []TokenPrivilege `json:"token_privileges,omitempty"`
	TokenGroups     []string         `json:"token_groups,omitempty"`
	LocalUsers      []LocalUser      `json:"local_users,omitempty"`
	LocalGroups     []LocalGroup     `json:"local_groups,omitempty"`
}

type TokenPrivilege struct {
	Name             string `json:"name"`
	Enabled          bool   `json:"enabled"`
	EnabledByDefault bool   `json:"enabled_by_default"`
}

type LocalUser struct {
	Name            string `json:"name"`
	FullName        string `json:"full_name,omitempty"`
	Comment         string `json:"comment,omitempty"`
	Enabled         bool   `json:"enabled"`
	PasswordExpired bool   `json:"password_expired"`
	PasswordAgeDays uint32 `json:"password_age_days"`
	LastLogon       string `json:"last_logon,omitempty"`
}

type LocalGroup struct {
	Name    string   `json:"name"`
	Comment string   `json:"comment,omitempty"`
	Members []string `json:"members,omitempty"`
}

type ProcessInfo struct {
	PID            uint32 `json:"pid"`
	PPID           uint32 `json:"ppid"`
	Name           string `json:"name"`
	Owner          string `json:"owner,omitempty"`
	ExecutablePath string `json:"executable_path,omitempty"`
}

type ServiceInfo struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	Status      string `json:"status"`
	StartType   string `json:"start_type"`
	Account     string `json:"account,omitempty"`
	BinaryPath  string `json:"binary_path,omitempty"`
	PID         uint32 `json:"pid,omitempty"`
}

type ScheduledTaskInfo struct {
	Name      string   `json:"name"`
	Path      string   `json:"path"`
	Status    string   `json:"status"`
	Enabled   bool     `json:"enabled"`
	RunAs     string   `json:"run_as,omitempty"`
	Action    string   `json:"action,omitempty"`
	Arguments string   `json:"arguments,omitempty"`
	Triggers  []string `json:"triggers,omitempty"`
}

type SoftwareInfo struct {
	Name            string `json:"name"`
	Version         string `json:"version,omitempty"`
	Publisher       string `json:"publisher,omitempty"`
	InstallLocation string `json:"install_location,omitempty"`
	Source          string `json:"source"`
}

type NetworkInfo struct {
	Interfaces     []NetworkInterface `json:"interfaces,omitempty"`
	TCPConnections []TCPConnection    `json:"tcp_connections,omitempty"`
	MappedDrives   []MappedDrive      `json:"mapped_drives,omitempty"`
	Shares         []NetworkShare     `json:"shares,omitempty"`
}

type NetworkInterface struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	MAC         string   `json:"mac,omitempty"`
	IPAddresses []string `json:"ip_addresses,omitempty"`
	DNSServers  []string `json:"dns_servers,omitempty"`
	DNSSuffix   string   `json:"dns_suffix,omitempty"`
	Operational bool     `json:"operational"`
}

type TCPConnection struct {
	Protocol   string `json:"protocol"`
	LocalAddr  string `json:"local_addr"`
	LocalPort  uint16 `json:"local_port"`
	RemoteAddr string `json:"remote_addr"`
	RemotePort uint16 `json:"remote_port"`
	State      string `json:"state"`
	PID        uint32 `json:"pid"`
}

type MappedDrive struct {
	LocalName  string `json:"local_name"`
	RemotePath string `json:"remote_path"`
	Provider   string `json:"provider,omitempty"`
}

type NetworkShare struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	Path   string `json:"path,omitempty"`
	Remark string `json:"remark,omitempty"`
}

type SecurityConfig struct {
	Defender *DefenderConfig   `json:"defender,omitempty"`
	Firewall []FirewallProfile `json:"firewall,omitempty"`
	RDP      *RDPConfig        `json:"rdp,omitempty"`
	SMB      *SMBConfig        `json:"smb,omitempty"`
	UAC      *UACConfig        `json:"uac,omitempty"`
}

type DefenderConfig struct {
	ServiceRunning     *bool    `json:"service_running,omitempty"`
	RealTimeProtection *bool    `json:"real_time_protection,omitempty"`
	BehaviorMonitor    *bool    `json:"behavior_monitor,omitempty"`
	IOAVProtection     *bool    `json:"ioav_protection,omitempty"`
	TamperProtection   *bool    `json:"tamper_protection,omitempty"`
	ExclusionPaths     []string `json:"exclusion_paths,omitempty"`
	Source             string   `json:"source,omitempty"`
}

type FirewallProfile struct {
	Name                  string `json:"name"`
	Enabled               *bool  `json:"enabled,omitempty"`
	DefaultInboundAction  string `json:"default_inbound_action,omitempty"`
	DefaultOutboundAction string `json:"default_outbound_action,omitempty"`
	Source                string `json:"source,omitempty"`
}

type RDPConfig struct {
	Enabled    bool   `json:"enabled"`
	NLAEnabled *bool  `json:"nla_enabled,omitempty"`
	Port       uint32 `json:"port,omitempty"`
}

type SMBConfig struct {
	SMB1Enabled          *bool `json:"smb1_enabled,omitempty"`
	ServerRequireSigning *bool `json:"server_require_signing,omitempty"`
	ServerEnableSigning  *bool `json:"server_enable_signing,omitempty"`
	ServerEncryptData    *bool `json:"server_encrypt_data,omitempty"`
	ClientRequireSigning *bool `json:"client_require_signing,omitempty"`
	ClientEnableSigning  *bool `json:"client_enable_signing,omitempty"`
}

type UACConfig struct {
	Enabled                       *bool   `json:"enabled,omitempty"`
	ConsentPromptAdmin            *uint32 `json:"consent_prompt_admin,omitempty"`
	PromptOnSecureDesktop         *uint32 `json:"prompt_on_secure_desktop,omitempty"`
	FilterAdminToken              *uint32 `json:"filter_admin_token,omitempty"`
	LocalAccountTokenFilterPolicy *uint32 `json:"local_account_token_filter_policy,omitempty"`
}
