//go:build windows

package platform

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/AlkhHady/WinNyx/internal/model"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	modKernel32          = windows.NewLazySystemDLL("kernel32.dll")
	modAdvapi32          = windows.NewLazySystemDLL("advapi32.dll")
	modNetapi32          = windows.NewLazySystemDLL("netapi32.dll")
	procGetTickCount64   = modKernel32.NewProc("GetTickCount64")
	procGetNativeSysInfo = modKernel32.NewProc("GetNativeSystemInfo")
	procLookupPrivName   = modAdvapi32.NewProc("LookupPrivilegeNameW")
	procNetUserEnum      = modNetapi32.NewProc("NetUserEnum")
	procNetLocalGrpEnum  = modNetapi32.NewProc("NetLocalGroupEnum")
	procNetLocalGrpMbrs  = modNetapi32.NewProc("NetLocalGroupGetMembers")

	kbRegex = regexp.MustCompile(`(?i)\bKB\d{6,8}\b`)
)

type winSystemInfo struct {
	ProcessorArchitecture     uint16
	Reserved                  uint16
	PageSize                  uint32
	MinimumApplicationAddress uintptr
	MaximumApplicationAddress uintptr
	ActiveProcessorMask       uintptr
	NumberOfProcessors        uint32
	ProcessorType             uint32
	AllocationGranularity     uint32
	ProcessorLevel            uint16
	ProcessorRevision         uint16
}

type netUserInfo1 struct {
	Name        *uint16
	Password    *uint16
	PasswordAge uint32
	Priv        uint32
	HomeDir     *uint16
	Comment     *uint16
	Flags       uint32
	ScriptPath  *uint16
}

type netUserInfo2 struct {
	Name         *uint16
	Password     *uint16
	PasswordAge  uint32
	Priv         uint32
	HomeDir      *uint16
	Comment      *uint16
	Flags        uint32
	ScriptPath   *uint16
	AuthFlags    uint32
	FullName     *uint16
	UsrComment   *uint16
	Parms        *uint16
	Workstations *uint16
	LastLogon    uint32
	LastLogoff   uint32
	AcctExpires  uint32
	MaxStorage   uint32
	UnitsPerWeek uint32
	LogonHours   *byte
	BadPwCount   uint32
	NumLogons    uint32
	LogonServer  *uint16
	CountryCode  uint32
	CodePage     uint32
}

type localGroupInfo1 struct {
	Name    *uint16
	Comment *uint16
}

type localGroupMembersInfo2 struct {
	SID           *windows.SID
	SIDUsage      uint32
	DomainAndName *uint16
}

func CollectSystemInfo(ctx context.Context) (*model.SystemInfo, []model.CollectionError) {
	var errs []model.CollectionError
	info := &model.SystemInfo{}

	if h, err := os.Hostname(); err == nil {
		info.ComputerName = h
	}
	info.DNSHostName = queryComputerName(windows.ComputerNameDnsFullyQualified)
	if info.ComputerName == "" {
		info.ComputerName = queryComputerName(windows.ComputerNamePhysicalNetBIOS)
	}

	ver := windows.RtlGetVersion()
	info.Version = fmt.Sprintf("%d.%d.%d", ver.MajorVersion, ver.MinorVersion, ver.BuildNumber)
	info.BuildNumber = fmt.Sprintf("%d", ver.BuildNumber)
	info.Architecture = nativeArch()

	uptimeMs, _, _ := procGetTickCount64.Call()
	info.UptimeSeconds = uint64(uptimeMs) / 1000
	info.UptimeHuman = formatUptime(info.UptimeSeconds)

	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE); err == nil {
		defer k.Close()
		if v, _, err := k.GetStringValue("ProductName"); err == nil {
			info.ProductName = v
		}
		if v, _, err := k.GetStringValue("EditionID"); err == nil {
			info.Edition = v
		}
		if v, _, err := k.GetStringValue("DisplayVersion"); err == nil {
			info.DisplayVersion = v
		} else if v, _, err := k.GetStringValue("ReleaseId"); err == nil {
			info.DisplayVersion = v
		}
		if v, _, err := k.GetStringValue("CurrentBuildNumber"); err == nil && v != "" {
			info.BuildNumber = v
		}
		if v, _, err := k.GetIntegerValue("UBR"); err == nil {
			info.UBR = uint32(v)
		}
	} else {
		errs = append(errs, regCollectionError("host.system", `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`, err))
	}

	var nameBuf *uint16
	var joinType uint32
	if err := windows.NetGetJoinInformation(nil, &nameBuf, &joinType); err == nil {
		if nameBuf != nil {
			joinedName := windows.UTF16PtrToString(nameBuf)
			_ = windows.NetApiBufferFree((*byte)(unsafe.Pointer(nameBuf)))
			switch joinType {
			case windows.NetSetupDomainName:
				info.DomainJoined = true
				info.Domain = joinedName
			case windows.NetSetupWorkgroupName:
				info.Workgroup = joinedName
			}
		}
	} else {
		errs = append(errs, apiCollectionError("host.system", "NetGetJoinInformation", err))
	}

	if ctx.Err() == nil {
		hotfixes, hfErrs := collectHotfixesFromRegistry()
		info.Hotfixes = hotfixes
		errs = append(errs, hfErrs...)
	}

	return info, errs
}

func collectHotfixesFromRegistry() ([]model.HotfixInfo, []model.CollectionError) {
	seen := make(map[string]model.HotfixInfo)
	var errs []model.CollectionError

	const cbsPath = `SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages`
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, cbsPath, registry.READ); err == nil {
		names, rErr := k.ReadSubKeyNames(-1)
		_ = k.Close()
		if rErr != nil {
			errs = append(errs, regCollectionError("host.system", cbsPath, rErr))
		}
		for _, name := range names {
			for _, kb := range kbRegex.FindAllString(name, -1) {
				id := strings.ToUpper(kb)
				if _, ok := seen[id]; !ok {
					seen[id] = model.HotfixInfo{ID: id, Source: "CBS"}
				}
			}
		}
	} else if !errors.Is(err, registry.ErrNotExist) {
		errs = append(errs, regCollectionError("host.system", cbsPath, err))
	}

	out := make([]model.HotfixInfo, 0, len(seen))
	for _, hf := range seen {
		out = append(out, hf)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, errs
}

func CollectUsersAndGroups(ctx context.Context) (*model.UserGroupInfo, []model.CollectionError) {
	var errs []model.CollectionError
	execCtx := CurrentExecutionContext()

	info := &model.UserGroupInfo{
		CurrentUser:    execCtx.Username,
		CurrentDomain:  execCtx.Domain,
		IntegrityLevel: execCtx.IntegrityLevel,
		Elevated:       execCtx.Elevated,
	}

	token := windows.GetCurrentProcessToken()
	if tu, err := token.GetTokenUser(); err == nil && tu.User.Sid != nil {
		info.CurrentSID = tu.User.Sid.String()
		if acct, dom, _, err := tu.User.Sid.LookupAccount(""); err == nil {
			info.CurrentUser = acct
			info.CurrentDomain = dom
		}
	} else if err != nil {
		errs = append(errs, apiCollectionError("host.users", "GetTokenUser", err))
	}

	if privs, err := readTokenPrivileges(token); err == nil {
		info.TokenPrivileges = privs
	} else {
		errs = append(errs, apiCollectionError("host.users", "TokenPrivileges", err))
	}

	if tg, err := token.GetTokenGroups(); err == nil {
		for _, g := range tg.AllGroups() {
			if g.Sid == nil {
				continue
			}
			if acct, dom, _, err := g.Sid.LookupAccount(""); err == nil {
				if dom != "" {
					info.TokenGroups = append(info.TokenGroups, dom+`\`+acct)
				} else {
					info.TokenGroups = append(info.TokenGroups, acct)
				}
			} else {
				info.TokenGroups = append(info.TokenGroups, g.Sid.String())
			}
		}
	} else {
		errs = append(errs, apiCollectionError("host.users", "TokenGroups", err))
	}

	if ctx.Err() == nil {
		users, uErr := enumLocalUsers()
		info.LocalUsers = users
		if uErr != nil {
			errs = append(errs, apiCollectionError("host.users", "NetUserEnum", uErr))
		}
	}

	if ctx.Err() == nil {
		groups, gErrs := enumLocalGroups()
		info.LocalGroups = groups
		errs = append(errs, gErrs...)
	}

	return info, errs
}

func readTokenPrivileges(token windows.Token) ([]model.TokenPrivilege, error) {
	var needed uint32
	_ = windows.GetTokenInformation(token, windows.TokenPrivileges, nil, 0, &needed)
	if needed == 0 {
		return nil, errors.New("empty token privilege buffer")
	}
	buf := make([]byte, needed)
	if err := windows.GetTokenInformation(token, windows.TokenPrivileges, &buf[0], needed, &needed); err != nil {
		return nil, err
	}

	tp := (*windows.Tokenprivileges)(unsafe.Pointer(&buf[0]))
	var out []model.TokenPrivilege
	for _, p := range tp.AllPrivileges() {
		luid := p.Luid
		name, err := lookupPrivilegeName(&luid)
		if err != nil {
			name = fmt.Sprintf("LUID(%d:%d)", luid.HighPart, luid.LowPart)
		}
		out = append(out, model.TokenPrivilege{
			Name:             name,
			Enabled:          p.Attributes&windows.SE_PRIVILEGE_ENABLED != 0,
			EnabledByDefault: p.Attributes&windows.SE_PRIVILEGE_ENABLED_BY_DEFAULT != 0,
		})
	}
	return out, nil
}

func lookupPrivilegeName(luid *windows.LUID) (string, error) {
	size := uint32(64)
	for {
		buf := make([]uint16, size)
		r1, _, e1 := procLookupPrivName.Call(
			0,
			uintptr(unsafe.Pointer(luid)),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
		)
		if r1 != 0 {
			return windows.UTF16ToString(buf[:size]), nil
		}
		if e1 != windows.ERROR_INSUFFICIENT_BUFFER {
			return "", e1
		}
	}
}

func enumLocalUsers() ([]model.LocalUser, error) {
	const (
		filterNormalAccount = 0x0002
		maxPreferredLen     = ^uint32(0)
		ufAccountDisable    = 0x0002
		ufPasswordExpired   = 0x800000
	)

	var buf *byte
	var entriesRead, totalEntries uint32
	r0, _, _ := procNetUserEnum.Call(
		0,
		2,
		filterNormalAccount,
		uintptr(unsafe.Pointer(&buf)),
		uintptr(maxPreferredLen),
		uintptr(unsafe.Pointer(&entriesRead)),
		uintptr(unsafe.Pointer(&totalEntries)),
		0,
	)

	if r0 == 0 && buf != nil {
		defer windows.NetApiBufferFree(buf)
		rows := unsafe.Slice((*netUserInfo2)(unsafe.Pointer(buf)), entriesRead)
		users := make([]model.LocalUser, 0, len(rows))
		for _, r := range rows {
			u := model.LocalUser{
				Name:            windows.UTF16PtrToString(r.Name),
				FullName:        windows.UTF16PtrToString(r.FullName),
				Comment:         windows.UTF16PtrToString(r.Comment),
				Enabled:         r.Flags&ufAccountDisable == 0,
				PasswordExpired: r.Flags&ufPasswordExpired != 0,
				PasswordAgeDays: r.PasswordAge / 86400,
			}
			if r.LastLogon > 0 {
				u.LastLogon = time.Unix(int64(r.LastLogon), 0).UTC().Format(time.RFC3339)
			}
			users = append(users, u)
		}
		return users, nil
	}

	// Level 1 works in some restricted environments where level 2 fails.
	buf = nil
	entriesRead, totalEntries = 0, 0
	r1, _, _ := procNetUserEnum.Call(
		0,
		1,
		filterNormalAccount,
		uintptr(unsafe.Pointer(&buf)),
		uintptr(maxPreferredLen),
		uintptr(unsafe.Pointer(&entriesRead)),
		uintptr(unsafe.Pointer(&totalEntries)),
		0,
	)
	if r1 != 0 {
		return nil, syscall.Errno(r1)
	}
	if buf == nil {
		return nil, nil
	}
	defer windows.NetApiBufferFree(buf)

	rows := unsafe.Slice((*netUserInfo1)(unsafe.Pointer(buf)), entriesRead)
	users := make([]model.LocalUser, 0, len(rows))
	for _, r := range rows {
		users = append(users, model.LocalUser{
			Name:            windows.UTF16PtrToString(r.Name),
			Comment:         windows.UTF16PtrToString(r.Comment),
			Enabled:         r.Flags&ufAccountDisable == 0,
			PasswordExpired: r.Flags&ufPasswordExpired != 0,
			PasswordAgeDays: r.PasswordAge / 86400,
		})
	}
	return users, nil
}

func enumLocalGroups() ([]model.LocalGroup, []model.CollectionError) {
	const maxPreferredLen = ^uint32(0)
	var errs []model.CollectionError

	var buf *byte
	var entriesRead, totalEntries uint32
	r0, _, _ := procNetLocalGrpEnum.Call(
		0,
		1,
		uintptr(unsafe.Pointer(&buf)),
		uintptr(maxPreferredLen),
		uintptr(unsafe.Pointer(&entriesRead)),
		uintptr(unsafe.Pointer(&totalEntries)),
		0,
	)
	if r0 != 0 {
		return nil, []model.CollectionError{apiCollectionError("host.users", "NetLocalGroupEnum", syscall.Errno(r0))}
	}
	if buf == nil {
		return nil, nil
	}
	defer windows.NetApiBufferFree(buf)

	rows := unsafe.Slice((*localGroupInfo1)(unsafe.Pointer(buf)), entriesRead)
	groups := make([]model.LocalGroup, 0, len(rows))
	for _, r := range rows {
		gName := windows.UTF16PtrToString(r.Name)
		members, mErr := enumLocalGroupMembers(gName)
		if mErr != nil {
			errs = append(errs, apiCollectionError("host.users", "NetLocalGroupGetMembers:"+gName, mErr))
		}
		groups = append(groups, model.LocalGroup{
			Name:    gName,
			Comment: windows.UTF16PtrToString(r.Comment),
			Members: members,
		})
	}
	return groups, errs
}

func enumLocalGroupMembers(groupName string) ([]string, error) {
	const maxPreferredLen = ^uint32(0)
	namePtr, err := windows.UTF16PtrFromString(groupName)
	if err != nil {
		return nil, err
	}

	var buf *byte
	var entriesRead, totalEntries uint32
	r0, _, _ := procNetLocalGrpMbrs.Call(
		0,
		uintptr(unsafe.Pointer(namePtr)),
		2,
		uintptr(unsafe.Pointer(&buf)),
		uintptr(maxPreferredLen),
		uintptr(unsafe.Pointer(&entriesRead)),
		uintptr(unsafe.Pointer(&totalEntries)),
		0,
	)
	if r0 != 0 {
		return nil, syscall.Errno(r0)
	}
	if buf == nil {
		return nil, nil
	}
	defer windows.NetApiBufferFree(buf)

	rows := unsafe.Slice((*localGroupMembersInfo2)(unsafe.Pointer(buf)), entriesRead)
	members := make([]string, 0, len(rows))
	for _, r := range rows {
		if m := windows.UTF16PtrToString(r.DomainAndName); m != "" {
			members = append(members, m)
		} else if r.SID != nil {
			members = append(members, r.SID.String())
		}
	}
	return members, nil
}

func CollectProcesses(ctx context.Context) ([]model.ProcessInfo, []model.CollectionError) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, []model.CollectionError{apiCollectionError("host.processes", "CreateToolhelp32Snapshot", err)}
	}
	defer windows.CloseHandle(snap)

	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := windows.Process32First(snap, &entry); err != nil {
		return nil, []model.CollectionError{apiCollectionError("host.processes", "Process32First", err)}
	}

	var procs []model.ProcessInfo
	var deniedCount int
	for {
		if ctx.Err() != nil {
			break
		}
		p := model.ProcessInfo{
			PID:  entry.ProcessID,
			PPID: entry.ParentProcessID,
			Name: windows.UTF16ToString(entry.ExeFile[:]),
		}
		if entry.ProcessID > 0 {
			owner, exePath, denied := inspectProcessMetadata(entry.ProcessID)
			p.Owner = owner
			p.ExecutablePath = exePath
			if denied {
				deniedCount++
			}
		}
		procs = append(procs, p)

		if err := windows.Process32Next(snap, &entry); err != nil {
			break
		}
	}

	var errs []model.CollectionError
	if deniedCount > 0 {
		errs = append(errs, model.CollectionError{
			Collector: "host.processes",
			Target:    "OpenProcess",
			Code:      "ACCESS_DENIED",
			Message:   fmt.Sprintf("metadata restricted for %d protected/privileged process(es)", deniedCount),
			Timestamp: time.Now().UTC(),
		})
	}
	return procs, errs
}

func inspectProcessMetadata(pid uint32) (owner, exePath string, denied bool) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", "", errors.Is(err, windows.ERROR_ACCESS_DENIED)
	}
	defer windows.CloseHandle(h)

	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err == nil {
		exePath = windows.UTF16ToString(buf[:size])
	}

	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err == nil {
		defer tok.Close()
		if tu, err := tok.GetTokenUser(); err == nil && tu.User.Sid != nil {
			if acct, dom, _, err := tu.User.Sid.LookupAccount(""); err == nil {
				if dom != "" {
					owner = dom + `\` + acct
				} else {
					owner = acct
				}
			} else {
				owner = tu.User.Sid.String()
			}
		}
	}
	return owner, exePath, false
}

func CollectServices(ctx context.Context) ([]model.ServiceInfo, []model.CollectionError) {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_ENUMERATE_SERVICE)
	if err != nil {
		return nil, []model.CollectionError{apiCollectionError("host.services", "OpenSCManager", err)}
	}
	defer windows.CloseServiceHandle(scm)

	var needed, count, resume uint32
	err = windows.EnumServicesStatusEx(
		scm,
		windows.SC_ENUM_PROCESS_INFO,
		windows.SERVICE_WIN32,
		windows.SERVICE_STATE_ALL,
		nil,
		0,
		&needed,
		&count,
		&resume,
		nil,
	)
	if err != nil && !errors.Is(err, windows.ERROR_MORE_DATA) {
		return nil, []model.CollectionError{apiCollectionError("host.services", "EnumServicesStatusEx", err)}
	}

	buf := make([]byte, needed)
	if err := windows.EnumServicesStatusEx(
		scm,
		windows.SC_ENUM_PROCESS_INFO,
		windows.SERVICE_WIN32,
		windows.SERVICE_STATE_ALL,
		&buf[0],
		needed,
		&needed,
		&count,
		&resume,
		nil,
	); err != nil && !errors.Is(err, windows.ERROR_MORE_DATA) {
		return nil, []model.CollectionError{apiCollectionError("host.services", "EnumServicesStatusEx", err)}
	}

	entries := unsafe.Slice((*windows.ENUM_SERVICE_STATUS_PROCESS)(unsafe.Pointer(&buf[0])), count)
	services := make([]model.ServiceInfo, 0, len(entries))
	var cfgDenied int
	var errs []model.CollectionError

	for _, e := range entries {
		if ctx.Err() != nil {
			break
		}
		name := windows.UTF16PtrToString(e.ServiceName)
		svc := model.ServiceInfo{
			Name:        name,
			DisplayName: windows.UTF16PtrToString(e.DisplayName),
			Status:      serviceStateName(e.ServiceStatusProcess.CurrentState),
			PID:         e.ServiceStatusProcess.ProcessId,
		}

		sh, err := windows.OpenService(scm, e.ServiceName, windows.SERVICE_QUERY_CONFIG)
		if err != nil {
			if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
				cfgDenied++
			}
			services = append(services, svc)
			continue
		}

		if cfg, err := queryServiceConfig(sh); err == nil {
			svc.StartType = serviceStartTypeName(cfg.StartType)
			svc.BinaryPath = windows.UTF16PtrToString(cfg.BinaryPathName)
			svc.Account = windows.UTF16PtrToString(cfg.ServiceStartName)
		} else if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			cfgDenied++
		} else {
			errs = append(errs, apiCollectionError("host.services", "QueryServiceConfig:"+name, err))
		}
		_ = windows.CloseServiceHandle(sh)
		services = append(services, svc)
	}

	if cfgDenied > 0 {
		errs = append(errs, model.CollectionError{
			Collector: "host.services",
			Target:    "QueryServiceConfig",
			Code:      "ACCESS_DENIED",
			Message:   fmt.Sprintf("service configuration restricted for %d service(s)", cfgDenied),
			Timestamp: time.Now().UTC(),
		})
	}
	return services, errs
}

func queryServiceConfig(sh windows.Handle) (*windows.QUERY_SERVICE_CONFIG, error) {
	var needed uint32
	err := windows.QueryServiceConfig(sh, nil, 0, &needed)
	if err != nil && !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
		return nil, err
	}
	buf := make([]byte, needed)
	cfg := (*windows.QUERY_SERVICE_CONFIG)(unsafe.Pointer(&buf[0]))
	if err := windows.QueryServiceConfig(sh, cfg, needed, &needed); err != nil {
		return nil, err
	}
	return cfg, nil
}

func CollectSoftware(ctx context.Context) ([]model.SoftwareInfo, []model.CollectionError) {
	type regRoot struct {
		root   registry.Key
		path   string
		source string
	}
	roots := []regRoot{
		{registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, "HKLM64"},
		{registry.LOCAL_MACHINE, `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`, "HKLM32"},
		{registry.CURRENT_USER, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, "HKCU"},
	}

	var out []model.SoftwareInfo
	var errs []model.CollectionError
	seen := make(map[string]struct{})

	for _, r := range roots {
		if ctx.Err() != nil {
			break
		}
		k, err := registry.OpenKey(r.root, r.path, registry.READ)
		if err != nil {
			if !errors.Is(err, registry.ErrNotExist) {
				errs = append(errs, regCollectionError("host.software", r.source+":"+r.path, err))
			}
			continue
		}
		subkeys, err := k.ReadSubKeyNames(-1)
		_ = k.Close()
		if err != nil {
			errs = append(errs, regCollectionError("host.software", r.source+":"+r.path, err))
			continue
		}

		for _, sub := range subkeys {
			if ctx.Err() != nil {
				break
			}
			sk, err := registry.OpenKey(r.root, r.path+`\`+sub, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			name, _, _ := sk.GetStringValue("DisplayName")
			version, _, _ := sk.GetStringValue("DisplayVersion")
			publisher, _, _ := sk.GetStringValue("Publisher")
			loc, _, _ := sk.GetStringValue("InstallLocation")
			sysComp, _, sysErr := sk.GetIntegerValue("SystemComponent")
			_ = sk.Close()

			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			source := r.source
			if sysErr == nil && sysComp == 1 {
				source += ":SystemComponent"
			}
			key := strings.ToLower(name + "|" + version + "|" + r.source)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, model.SoftwareInfo{
				Name:            name,
				Version:         strings.TrimSpace(version),
				Publisher:       strings.TrimSpace(publisher),
				InstallLocation: strings.TrimSpace(loc),
				Source:          source,
			})
		}
	}

	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out, errs
}

func queryComputerName(format uint32) string {
	size := uint32(128)
	for {
		buf := make([]uint16, size)
		err := windows.GetComputerNameEx(format, &buf[0], &size)
		if err == nil {
			return windows.UTF16ToString(buf[:size])
		}
		if !errors.Is(err, windows.ERROR_MORE_DATA) {
			return ""
		}
	}
}

func nativeArch() string {
	var si winSystemInfo
	_, _, _ = procGetNativeSysInfo.Call(uintptr(unsafe.Pointer(&si)))
	switch si.ProcessorArchitecture {
	case 9:
		return "amd64"
	case 12:
		return "arm64"
	case 0:
		return "x86"
	default:
		return fmt.Sprintf("arch(%d)", si.ProcessorArchitecture)
	}
}

func formatUptime(sec uint64) string {
	days := sec / 86400
	hours := (sec % 86400) / 3600
	mins := (sec % 3600) / 60
	return fmt.Sprintf("%dd %dh %dm", days, hours, mins)
}

func serviceStateName(state uint32) string {
	switch state {
	case windows.SERVICE_STOPPED:
		return "Stopped"
	case windows.SERVICE_START_PENDING:
		return "StartPending"
	case windows.SERVICE_STOP_PENDING:
		return "StopPending"
	case windows.SERVICE_RUNNING:
		return "Running"
	case windows.SERVICE_CONTINUE_PENDING:
		return "ContinuePending"
	case windows.SERVICE_PAUSE_PENDING:
		return "PausePending"
	case windows.SERVICE_PAUSED:
		return "Paused"
	default:
		return fmt.Sprintf("State(%d)", state)
	}
}

func serviceStartTypeName(st uint32) string {
	switch st {
	case windows.SERVICE_BOOT_START:
		return "Boot"
	case windows.SERVICE_SYSTEM_START:
		return "System"
	case windows.SERVICE_AUTO_START:
		return "Automatic"
	case windows.SERVICE_DEMAND_START:
		return "Manual"
	case windows.SERVICE_DISABLED:
		return "Disabled"
	default:
		return fmt.Sprintf("StartType(%d)", st)
	}
}

func regCollectionError(collectorID, target string, err error) model.CollectionError {
	code := "REGISTRY_ERROR"
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		code = "ACCESS_DENIED"
	} else if errors.Is(err, registry.ErrNotExist) {
		code = "NOT_FOUND"
	}
	return model.CollectionError{
		Collector: collectorID,
		Target:    target,
		Code:      code,
		Message:   err.Error(),
		Timestamp: time.Now().UTC(),
	}
}

func apiCollectionError(collectorID, target string, err error) model.CollectionError {
	code := "API_ERROR"
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, syscall.Errno(5)) {
		code = "ACCESS_DENIED"
	}
	return model.CollectionError{
		Collector: collectorID,
		Target:    target,
		Code:      code,
		Message:   err.Error(),
		Timestamp: time.Now().UTC(),
	}
}
