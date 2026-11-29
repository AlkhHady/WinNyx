//go:build windows

package platform

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"github.com/AlkhHady/WinNyx/internal/model"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

func CollectTokenContext(_ context.Context) (*model.TokenContextInfo, []model.CollectionError) {
	execCtx := CurrentExecutionContext()
	info := &model.TokenContextInfo{
		Username:       execCtx.Username,
		Domain:         execCtx.Domain,
		IntegrityLevel: execCtx.IntegrityLevel,
		Elevated:       execCtx.Elevated,
	}

	var errs []model.CollectionError
	token := windows.GetCurrentProcessToken()
	if tu, err := token.GetTokenUser(); err == nil && tu.User.Sid != nil {
		info.UserSID = tu.User.Sid.String()
	} else if err != nil {
		errs = append(errs, apiCollectionError("privesc.token", "GetTokenUser", err))
	}

	if privs, err := readTokenPrivileges(token); err == nil {
		info.Privileges = privs
	} else {
		errs = append(errs, apiCollectionError("privesc.token", "TokenPrivileges", err))
	}

	sids, err := currentTokenSIDSet(token)
	if err != nil {
		errs = append(errs, apiCollectionError("privesc.token", "TokenGroups", err))
	} else {
		for sid := range sids {
			info.GroupSIDs = append(info.GroupSIDs, sid)
		}
	}

	return info, errs
}

func currentTokenSIDSet(token windows.Token) (map[string]struct{}, error) {
	sids := make(map[string]struct{})
	if tu, err := token.GetTokenUser(); err == nil && tu.User.Sid != nil {
		sids[tu.User.Sid.String()] = struct{}{}
	}

	tg, err := token.GetTokenGroups()
	if err != nil {
		return sids, err
	}
	const (
		seGroupEnabled        = 0x00000004
		seGroupUseForDenyOnly = 0x00000010
	)
	for _, g := range tg.AllGroups() {
		if g.Sid == nil {
			continue
		}
		if g.Attributes&seGroupUseForDenyOnly != 0 || g.Attributes&seGroupEnabled == 0 {
			continue
		}
		sids[g.Sid.String()] = struct{}{}
	}
	return sids, nil
}

func currentEnvMap() map[string]string {
	env := make(map[string]string)
	for _, kv := range os.Environ() {
		if k, v, ok := strings.Cut(kv, "="); ok {
			env[k] = v
		}
	}
	return env
}

func pathExists(p string) bool {
	if p == "" {
		return false
	}
	_, err := os.Stat(p)
	return err == nil
}

func inspectObjectACL(objectName string, objType windows.SE_OBJECT_TYPE, tokenSIDs map[string]struct{}, writeMask uint32, mapping GenericMapping) model.AccessAssessment {
	sd, err := windows.GetNamedSecurityInfo(objectName, objType, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return model.AccessAssessment{Error: err.Error()}
	}
	if sd == nil {
		return model.AccessAssessment{Evaluated: true}
	}
	raw := unsafe.Slice((*byte)(unsafe.Pointer(sd)), sd.Length())
	parsed, err := ParseSecurityDescriptor(raw)
	if err != nil {
		return model.AccessAssessment{Error: err.Error()}
	}
	return EvaluateWriteAccess(parsed, tokenSIDs, writeMask, mapping)
}

func inspectFileWriteACL(path string, tokenSIDs map[string]struct{}) model.AccessAssessment {
	if path == "" || !pathExists(path) {
		return model.AccessAssessment{}
	}
	return inspectObjectACL(path, windows.SE_FILE_OBJECT, tokenSIDs, RightFileWrite|RightFileApp|RightWriteDAC|RightWriteOwn, FileGenericMapping)
}

func inspectServiceHandleACL(scm windows.Handle, svcName string, tokenSIDs map[string]struct{}) model.AccessAssessment {
	namePtr, err := windows.UTF16PtrFromString(svcName)
	if err != nil {
		return model.AccessAssessment{Error: err.Error()}
	}
	sh, err := windows.OpenService(scm, namePtr, windows.READ_CONTROL)
	if err != nil {
		return model.AccessAssessment{Error: err.Error()}
	}
	defer windows.CloseServiceHandle(sh)

	sd, err := windows.GetSecurityInfo(sh, windows.SE_SERVICE, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return model.AccessAssessment{Error: err.Error()}
	}
	if sd == nil {
		return model.AccessAssessment{Evaluated: true}
	}
	raw := unsafe.Slice((*byte)(unsafe.Pointer(sd)), sd.Length())
	parsed, err := ParseSecurityDescriptor(raw)
	if err != nil {
		return model.AccessAssessment{Error: err.Error()}
	}
	return EvaluateWriteAccess(parsed, tokenSIDs, RightSvcChange|RightWriteDAC|RightWriteOwn, ServiceGenericMapping)
}

func CollectPrivEscServices(ctx context.Context) ([]model.ServiceAudit, []model.CollectionError) {
	services, errs := CollectServices(ctx)
	tokenSIDs, _ := currentTokenSIDSet(windows.GetCurrentProcessToken())
	env := currentEnvMap()

	scm, scmErr := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_ENUMERATE_SERVICE)
	if scmErr != nil {
		errs = append(errs, apiCollectionError("privesc.services", "OpenSCManager", scmErr))
	} else {
		defer windows.CloseServiceHandle(scm)
	}

	audits := make([]model.ServiceAudit, 0, len(services))
	for _, svc := range services {
		if ctx.Err() != nil {
			break
		}
		exe, unquoted, candidates := ExtractWindowsExecutable(svc.BinaryPath, env, pathExists)
		audit := model.ServiceAudit{
			Name:           svc.Name,
			DisplayName:    svc.DisplayName,
			Status:         svc.Status,
			StartType:      svc.StartType,
			Account:        svc.Account,
			RawBinaryPath:  svc.BinaryPath,
			ExecutablePath: exe,
			Unquoted:       unquoted,
		}

		if scmErr == nil {
			audit.ServiceACL = inspectServiceHandleACL(scm, svc.Name, tokenSIDs)
		}
		audit.RegistryKeyACL = inspectObjectACL(`MACHINE\SYSTEM\CurrentControlSet\Services\`+svc.Name, windows.SE_REGISTRY_KEY, tokenSIDs, RightKeySet|RightKeySubkey|RightWriteDAC|RightWriteOwn, RegistryGenericMapping)

		if exe != "" {
			audit.BinaryACL = inspectFileWriteACL(exe, tokenSIDs)
			audit.BinaryDirACL = inspectFileWriteACL(filepath.Dir(exe), tokenSIDs)
		}

		for _, cand := range candidates {
			dir := filepath.Dir(cand)
			audit.HijackCandidates = append(audit.HijackCandidates, model.PathAudit{
				Path:   cand,
				Exists: pathExists(dir),
				ACL:    inspectFileWriteACL(dir, tokenSIDs),
			})
		}

		audits = append(audits, audit)
	}
	return audits, errs
}

func CollectPrivEscTasks(ctx context.Context) ([]model.TaskAudit, []model.CollectionError) {
	tasks, errs := CollectScheduledTasks(ctx)
	tokenSIDs, _ := currentTokenSIDSet(windows.GetCurrentProcessToken())
	env := currentEnvMap()
	sysRoot := env["SystemRoot"]
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}

	audits := make([]model.TaskAudit, 0, len(tasks))
	for _, t := range tasks {
		if ctx.Err() != nil {
			break
		}
		exe, _, _ := ExtractWindowsExecutable(t.Action, env, pathExists)
		audit := model.TaskAudit{
			Name:           t.Name,
			Path:           t.Path,
			Status:         t.Status,
			Enabled:        t.Enabled,
			RunAs:          t.RunAs,
			RawAction:      t.Action,
			ExecutablePath: exe,
			BinaryExists:   pathExists(exe),
		}

		if exe != "" {
			audit.BinaryACL = inspectFileWriteACL(exe, tokenSIDs)
			audit.BinaryDirACL = inspectFileWriteACL(filepath.Dir(exe), tokenSIDs)
		}

		relTask := strings.TrimPrefix(t.Path, `\`)
		if relTask != "" {
			taskFile := filepath.Join(sysRoot, "System32", "Tasks", relTask)
			audit.TaskFileACL = inspectFileWriteACL(taskFile, tokenSIDs)
		}
		audits = append(audits, audit)
	}
	return audits, errs
}

func CollectPrivEscRegistry(ctx context.Context) (*model.RegistryAudit, []model.CollectionError) {
	audit := &model.RegistryAudit{}
	var errs []model.CollectionError
	tokenSIDs, tokenErr := currentTokenSIDSet(windows.GetCurrentProcessToken())
	if tokenErr != nil {
		errs = append(errs, apiCollectionError("privesc.registry", "GetTokenGroups", tokenErr))
	}
	env := currentEnvMap()

	const instPath = `SOFTWARE\Policies\Microsoft\Windows\Installer`
	var readErr error
	audit.AlwaysInstallElevatedHKLM, readErr = readRegDwordBool(registry.LOCAL_MACHINE, instPath, "AlwaysInstallElevated")
	if readErr != nil {
		errs = append(errs, regCollectionError("privesc.registry", `HKLM\`+instPath, readErr))
	}
	audit.AlwaysInstallElevatedHKCU, readErr = readRegDwordBool(registry.CURRENT_USER, instPath, "AlwaysInstallElevated")
	if readErr != nil {
		errs = append(errs, regCollectionError("privesc.registry", `HKCU\`+instPath, readErr))
	}

	const winlogonPath = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, winlogonPath, registry.QUERY_VALUE); err == nil {
		if v, _, err := k.GetStringValue("AutoAdminLogon"); err == nil {
			b := v == "1"
			audit.AutoAdminLogon = &b
		} else if !errors.Is(err, registry.ErrNotExist) {
			errs = append(errs, regCollectionError("privesc.registry", `HKLM\`+winlogonPath+`\AutoAdminLogon`, err))
		}
		values, err := k.ReadValueNames(-1)
		if err != nil {
			errs = append(errs, regCollectionError("privesc.registry", `HKLM\`+winlogonPath, err))
		} else {
			for _, name := range values {
				if strings.EqualFold(name, "DefaultPassword") {
					audit.DefaultPasswordPresent = true
					break
				}
			}
		}
		_ = k.Close()
	} else if !errors.Is(err, registry.ErrNotExist) {
		errs = append(errs, regCollectionError("privesc.registry", `HKLM\`+winlogonPath, err))
	}

	const wsusPath = `SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate`
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, wsusPath, registry.QUERY_VALUE); err == nil {
		if url, _, err := k.GetStringValue("WUServer"); err == nil {
			audit.WSUSServerURL = strings.TrimSpace(url)
		} else if !errors.Is(err, registry.ErrNotExist) {
			errs = append(errs, regCollectionError("privesc.registry", `HKLM\`+wsusPath+`\WUServer`, err))
		}
		_ = k.Close()
	} else if !errors.Is(err, registry.ErrNotExist) {
		errs = append(errs, regCollectionError("privesc.registry", `HKLM\`+wsusPath, err))
	}

	type autorunLoc struct {
		root   registry.Key
		prefix string
		sdRoot string
		subkey string
	}
	locs := []autorunLoc{
		{registry.LOCAL_MACHINE, "HKLM", "MACHINE", `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`},
		{registry.LOCAL_MACHINE, "HKLM", "MACHINE", `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`},
		{registry.LOCAL_MACHINE, "HKLM", "MACHINE", `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`},
		{registry.LOCAL_MACHINE, "HKLM", "MACHINE", `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run`},
		{registry.CURRENT_USER, "HKCU", "CURRENT_USER", `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`},
		{registry.CURRENT_USER, "HKCU", "CURRENT_USER", `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`},
	}

	for _, loc := range locs {
		if ctx.Err() != nil {
			break
		}
		displayKey := loc.prefix + `\` + loc.subkey
		keyACL := inspectObjectACL(loc.sdRoot+`\`+loc.subkey, windows.SE_REGISTRY_KEY, tokenSIDs, RightKeySet|RightKeySubkey|RightWriteDAC|RightWriteOwn, RegistryGenericMapping)
		audit.AutorunKeyACLs = append(audit.AutorunKeyACLs, model.RegistryKeyAudit{
			KeyPath: displayKey,
			ACL:     keyACL,
		})

		k, err := registry.OpenKey(loc.root, loc.subkey, registry.QUERY_VALUE)
		if err != nil {
			if !errors.Is(err, registry.ErrNotExist) {
				errs = append(errs, regCollectionError("privesc.registry", displayKey, err))
			}
			continue
		}
		names, err := k.ReadValueNames(-1)
		if err != nil {
			errs = append(errs, regCollectionError("privesc.registry", displayKey, err))
			_ = k.Close()
			continue
		}
		for _, name := range names {
			cmd, _, err := k.GetStringValue(name)
			if err != nil {
				continue
			}
			exe, _, _ := ExtractWindowsExecutable(cmd, env, pathExists)
			entry := model.AutorunAudit{
				KeyPath:        displayKey,
				ValueName:      name,
				RawCommand:     cmd,
				ExecutablePath: exe,
			}
			if exe != "" {
				entry.BinaryACL = inspectFileWriteACL(exe, tokenSIDs)
				entry.BinaryDirACL = inspectFileWriteACL(filepath.Dir(exe), tokenSIDs)
			}
			audit.Autoruns = append(audit.Autoruns, entry)
		}
		_ = k.Close()
	}

	return audit, errs
}

func CollectPathAudits(ctx context.Context) ([]model.PathAudit, []model.CollectionError) {
	tokenSIDs, _ := currentTokenSIDSet(windows.GetCurrentProcessToken())
	env := currentEnvMap()
	rawPath := os.Getenv("PATH")
	if rawPath == "" {
		return nil, nil
	}

	seen := make(map[string]struct{})
	var audits []model.PathAudit
	for _, entry := range strings.Split(rawPath, ";") {
		if ctx.Err() != nil {
			break
		}
		cleaned := strings.TrimSpace(ExpandWindowsEnv(strings.Trim(entry, `"`), env))
		if cleaned == "" {
			continue
		}
		norm := strings.ToLower(filepath.Clean(cleaned))
		if _, ok := seen[norm]; ok {
			continue
		}
		seen[norm] = struct{}{}

		exists := pathExists(cleaned)
		var acl model.AccessAssessment
		if exists {
			acl = inspectFileWriteACL(cleaned, tokenSIDs)
		}
		audits = append(audits, model.PathAudit{
			Path:   cleaned,
			Exists: exists,
			ACL:    acl,
		})
	}
	return audits, nil
}

func CollectPrivEscOSContext(_ context.Context) (*model.PrivEscOSContext, []model.CollectionError) {
	out := &model.PrivEscOSContext{}

	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Lsa`, registry.QUERY_VALUE); err == nil {
		if v, _, err := k.GetIntegerValue("RunAsPPL"); err == nil {
			val := uint32(v)
			out.LSARunAsPPL = &val
		}
		_ = k.Close()
	}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest`, registry.QUERY_VALUE); err == nil {
		if v, _, err := k.GetIntegerValue("UseLogonCredential"); err == nil {
			val := uint32(v)
			out.WDigestUseLogonCred = &val
		}
		_ = k.Close()
	}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\DeviceGuard`, registry.QUERY_VALUE); err == nil {
		if v, _, err := k.GetIntegerValue("EnableVirtualizationBasedSecurity"); err == nil {
			val := uint32(v)
			out.CredentialGuardState = &val
		}
		_ = k.Close()
	}

	return out, nil
}

func readRegDwordBool(root registry.Key, subkey, name string) (*bool, error) {
	k, err := registry.OpenKey(root, subkey, registry.QUERY_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue(name)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	b := v == 1
	return &b, nil
}
