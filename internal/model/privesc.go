package model

type PrivEscData struct {
	Token           *TokenContextInfo   `json:"token,omitempty"`
	Services        []ServiceAudit      `json:"services,omitempty"`
	ScheduledTasks  []TaskAudit         `json:"scheduled_tasks,omitempty"`
	Registry        *RegistryAudit      `json:"registry,omitempty"`
	PathDirectories []PathAudit         `json:"path_directories,omitempty"`
	Security        *SecurityConfig     `json:"security,omitempty"`
	OS              *PrivEscOSContext   `json:"os_context,omitempty"`
}

type TokenContextInfo struct {
	Username       string           `json:"username"`
	Domain         string           `json:"domain,omitempty"`
	UserSID        string           `json:"user_sid,omitempty"`
	IntegrityLevel string           `json:"integrity_level"`
	Elevated       bool             `json:"elevated"`
	GroupSIDs      []string         `json:"group_sids,omitempty"`
	Privileges     []TokenPrivilege `json:"privileges,omitempty"`
}

type AccessAssessment struct {
	Evaluated     bool     `json:"evaluated"`
	Writable      bool     `json:"writable"`
	MatchedSIDs   []string `json:"matched_sids,omitempty"`
	MatchedRights []string `json:"matched_rights,omitempty"`
	Error         string   `json:"error,omitempty"`
}

type ServiceAudit struct {
	Name              string           `json:"name"`
	DisplayName       string           `json:"display_name"`
	Status            string           `json:"status"`
	StartType         string           `json:"start_type"`
	Account           string           `json:"account,omitempty"`
	RawBinaryPath     string           `json:"raw_binary_path,omitempty"`
	ExecutablePath    string           `json:"executable_path,omitempty"`
	Unquoted          bool             `json:"unquoted"`
	HijackCandidates  []PathAudit      `json:"hijack_candidates,omitempty"`
	ServiceACL        AccessAssessment `json:"service_acl"`
	RegistryKeyACL    AccessAssessment `json:"registry_key_acl"`
	BinaryACL         AccessAssessment `json:"binary_acl"`
	BinaryDirACL      AccessAssessment `json:"binary_dir_acl"`
}

type TaskAudit struct {
	Name           string           `json:"name"`
	Path           string           `json:"path"`
	Status         string           `json:"status"`
	Enabled        bool             `json:"enabled"`
	RunAs          string           `json:"run_as,omitempty"`
	RawAction      string           `json:"raw_action,omitempty"`
	ExecutablePath string           `json:"executable_path,omitempty"`
	BinaryExists   bool             `json:"binary_exists"`
	BinaryACL      AccessAssessment `json:"binary_acl"`
	BinaryDirACL   AccessAssessment `json:"binary_dir_acl"`
	TaskFileACL    AccessAssessment `json:"task_file_acl"`
}

type RegistryAudit struct {
	AlwaysInstallElevatedHKLM *bool             `json:"always_install_elevated_hklm,omitempty"`
	AlwaysInstallElevatedHKCU *bool             `json:"always_install_elevated_hkcu,omitempty"`
	AutoAdminLogon            *bool             `json:"auto_admin_logon,omitempty"`
	DefaultPasswordPresent    bool              `json:"default_password_present"`
	WSUSServerURL             string            `json:"wsus_server_url,omitempty"`
	Autoruns                  []AutorunAudit    `json:"autoruns,omitempty"`
	AutorunKeyACLs            []RegistryKeyAudit `json:"autorun_key_acls,omitempty"`
}

type AutorunAudit struct {
	KeyPath        string           `json:"key_path"`
	ValueName      string           `json:"value_name"`
	RawCommand     string           `json:"raw_command"`
	ExecutablePath string           `json:"executable_path,omitempty"`
	BinaryACL      AccessAssessment `json:"binary_acl"`
	BinaryDirACL   AccessAssessment `json:"binary_dir_acl"`
}

type RegistryKeyAudit struct {
	KeyPath string           `json:"key_path"`
	ACL     AccessAssessment `json:"acl"`
}

type PathAudit struct {
	Path   string           `json:"path"`
	Exists bool             `json:"exists"`
	ACL    AccessAssessment `json:"acl"`
}

type PrivEscOSContext struct {
	LSARunAsPPL          *uint32 `json:"lsa_run_as_ppl,omitempty"`
	WDigestUseLogonCred  *uint32 `json:"wdigest_use_logon_cred,omitempty"`
	CredentialGuardState *uint32 `json:"credential_guard_state,omitempty"`
}
