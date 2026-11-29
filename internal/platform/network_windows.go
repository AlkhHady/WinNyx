//go:build windows

package platform

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"syscall"
	"unsafe"

	"github.com/AlkhHady/WinNyx/internal/model"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	modIphlpapi             = windows.NewLazySystemDLL("iphlpapi.dll")
	modMpr                  = windows.NewLazySystemDLL("mpr.dll")
	procGetExtendedTcpTable = modIphlpapi.NewProc("GetExtendedTcpTable")
	procNetShareEnum        = modNetapi32.NewProc("NetShareEnum")
	procWNetOpenEnumW       = modMpr.NewProc("WNetOpenEnumW")
	procWNetEnumResourceW   = modMpr.NewProc("WNetEnumResourceW")
	procWNetCloseEnum       = modMpr.NewProc("WNetCloseEnum")
)

type mibTCPRowOwnerPID struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPID  uint32
}

type mibTCP6RowOwnerPID struct {
	LocalAddr     [16]byte
	LocalScopeID  uint32
	LocalPort     uint32
	RemoteAddr    [16]byte
	RemoteScopeID uint32
	RemotePort    uint32
	State         uint32
	OwningPID     uint32
}

type netResourceW struct {
	Scope       uint32
	Type        uint32
	DisplayType uint32
	Usage       uint32
	LocalName   *uint16
	RemoteName  *uint16
	Comment     *uint16
	Provider    *uint16
}

type shareInfo1 struct {
	Netname *uint16
	Type    uint32
	Remark  *uint16
}

type shareInfo2 struct {
	Netname     *uint16
	Type        uint32
	Remark      *uint16
	Permissions uint32
	MaxUses     uint32
	CurrentUses uint32
	Path        *uint16
	Passwd      *uint16
}

func CollectNetwork(ctx context.Context) (*model.NetworkInfo, []model.CollectionError) {
	info := &model.NetworkInfo{}
	var errs []model.CollectionError

	if ifaces, err := collectInterfaces(); err == nil {
		info.Interfaces = ifaces
	} else {
		errs = append(errs, apiCollectionError("host.network", "GetAdaptersAddresses", err))
	}

	if ctx.Err() == nil {
		conns, cErrs := collectTCPConnections()
		info.TCPConnections = conns
		errs = append(errs, cErrs...)
	}

	if ctx.Err() == nil {
		drives, dErrs := collectMappedDrives()
		info.MappedDrives = drives
		errs = append(errs, dErrs...)
	}

	if ctx.Err() == nil {
		shares, err := collectLocalShares()
		info.Shares = shares
		if err != nil {
			errs = append(errs, apiCollectionError("host.network", "NetShareEnum", err))
		}
	}

	return info, errs
}

func collectInterfaces() ([]model.NetworkInterface, error) {
	const flags = windows.GAA_FLAG_INCLUDE_PREFIX
	size := uint32(16 * 1024)
	var buf []byte

	for {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == nil {
			break
		}
		if !errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
			return nil, err
		}
	}

	var out []model.NetworkInterface
	for cur := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); cur != nil; cur = cur.Next {
		iface := model.NetworkInterface{
			Name:        windows.UTF16PtrToString(cur.FriendlyName),
			Description: windows.UTF16PtrToString(cur.Description),
			DNSSuffix:   windows.UTF16PtrToString(cur.DnsSuffix),
			Operational: cur.OperStatus == windows.IfOperStatusUp,
		}
		if cur.PhysicalAddressLength > 0 && cur.PhysicalAddressLength <= uint32(len(cur.PhysicalAddress)) {
			parts := make([]string, cur.PhysicalAddressLength)
			for i := uint32(0); i < cur.PhysicalAddressLength; i++ {
				parts[i] = fmt.Sprintf("%02X", cur.PhysicalAddress[i])
			}
			iface.MAC = strings.Join(parts, ":")
		}

		for ua := cur.FirstUnicastAddress; ua != nil; ua = ua.Next {
			if ip := ua.Address.IP(); ip != nil {
				iface.IPAddresses = append(iface.IPAddresses, ip.String())
			}
		}
		for dns := cur.FirstDnsServerAddress; dns != nil; dns = dns.Next {
			if ip := dns.Address.IP(); ip != nil {
				iface.DNSServers = append(iface.DNSServers, ip.String())
			}
		}
		out = append(out, iface)
	}
	return out, nil
}

func collectTCPConnections() ([]model.TCPConnection, []model.CollectionError) {
	var out []model.TCPConnection
	var errs []model.CollectionError

	v4, err := readTCPTable(windows.AF_INET)
	if err != nil {
		errs = append(errs, apiCollectionError("host.network", "GetExtendedTcpTable(AF_INET)", err))
	} else {
		out = append(out, v4...)
	}

	v6, err := readTCPTable(windows.AF_INET6)
	if err != nil {
		errs = append(errs, apiCollectionError("host.network", "GetExtendedTcpTable(AF_INET6)", err))
	} else {
		out = append(out, v6...)
	}

	return out, errs
}

func readTCPTable(family uint32) ([]model.TCPConnection, error) {
	const tcpTableOwnerPIDAll = 5
	var size uint32
	r0, _, _ := procGetExtendedTcpTable.Call(0, uintptr(unsafe.Pointer(&size)), 1, uintptr(family), tcpTableOwnerPIDAll, 0)
	if r0 != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) && r0 != 0 {
		return nil, syscall.Errno(r0)
	}
	if size < 4 {
		return nil, nil
	}

	buf := make([]byte, size)
	r1, _, _ := procGetExtendedTcpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 1, uintptr(family), tcpTableOwnerPIDAll, 0)
	if r1 != 0 {
		return nil, syscall.Errno(r1)
	}

	count := binary.LittleEndian.Uint32(buf[:4])
	if count == 0 {
		return nil, nil
	}

	if family == windows.AF_INET {
		rows := unsafe.Slice((*mibTCPRowOwnerPID)(unsafe.Pointer(&buf[4])), count)
		out := make([]model.TCPConnection, 0, len(rows))
		for _, r := range rows {
			out = append(out, model.TCPConnection{
				Protocol:   "TCP",
				LocalAddr:  ipv4FromUint32(r.LocalAddr),
				LocalPort:  ntohs(r.LocalPort),
				RemoteAddr: ipv4FromUint32(r.RemoteAddr),
				RemotePort: ntohs(r.RemotePort),
				State:      tcpStateName(r.State),
				PID:        r.OwningPID,
			})
		}
		return out, nil
	}

	rows := unsafe.Slice((*mibTCP6RowOwnerPID)(unsafe.Pointer(&buf[4])), count)
	out := make([]model.TCPConnection, 0, len(rows))
	for _, r := range rows {
		out = append(out, model.TCPConnection{
			Protocol:   "TCP6",
			LocalAddr:  netip.AddrFrom16(r.LocalAddr).String(),
			LocalPort:  ntohs(r.LocalPort),
			RemoteAddr: netip.AddrFrom16(r.RemoteAddr).String(),
			RemotePort: ntohs(r.RemotePort),
			State:      tcpStateName(r.State),
			PID:        r.OwningPID,
		})
	}
	return out, nil
}

func collectMappedDrives() ([]model.MappedDrive, []model.CollectionError) {
	const (
		resourceConnected = 0x00000001
		resourceTypeDisk  = 0x00000001
	)

	var handle windows.Handle
	r0, _, _ := procWNetOpenEnumW.Call(resourceConnected, resourceTypeDisk, 0, 0, uintptr(unsafe.Pointer(&handle)))
	if r0 != 0 {
		return nil, []model.CollectionError{apiCollectionError("host.network", "WNetOpenEnumW", syscall.Errno(r0))}
	}
	defer procWNetCloseEnum.Call(uintptr(handle))

	var drives []model.MappedDrive
	buf := make([]byte, 16*1024)
	for {
		count := ^uint32(0)
		bufSize := uint32(len(buf))
		r1, _, _ := procWNetEnumResourceW.Call(
			uintptr(handle),
			uintptr(unsafe.Pointer(&count)),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&bufSize)),
		)
		if r1 == uintptr(windows.ERROR_NO_MORE_ITEMS) {
			break
		}
		if r1 == uintptr(windows.ERROR_MORE_DATA) {
			buf = make([]byte, bufSize)
			continue
		}
		if r1 != 0 {
			return drives, []model.CollectionError{apiCollectionError("host.network", "WNetEnumResourceW", syscall.Errno(r1))}
		}

		items := unsafe.Slice((*netResourceW)(unsafe.Pointer(&buf[0])), count)
		for _, item := range items {
			drives = append(drives, model.MappedDrive{
				LocalName:  windows.UTF16PtrToString(item.LocalName),
				RemotePath: windows.UTF16PtrToString(item.RemoteName),
				Provider:   windows.UTF16PtrToString(item.Provider),
			})
		}
	}
	return drives, nil
}

func collectLocalShares() ([]model.NetworkShare, error) {
	const maxPreferredLen = ^uint32(0)
	var buf *byte
	var entriesRead, totalEntries uint32

	r0, _, _ := procNetShareEnum.Call(
		0,
		2,
		uintptr(unsafe.Pointer(&buf)),
		uintptr(maxPreferredLen),
		uintptr(unsafe.Pointer(&entriesRead)),
		uintptr(unsafe.Pointer(&totalEntries)),
		0,
	)
	if r0 == 0 && buf != nil {
		defer windows.NetApiBufferFree(buf)
		rows := unsafe.Slice((*shareInfo2)(unsafe.Pointer(buf)), entriesRead)
		out := make([]model.NetworkShare, 0, len(rows))
		for _, r := range rows {
			out = append(out, model.NetworkShare{
				Name:   windows.UTF16PtrToString(r.Netname),
				Type:   shareTypeName(r.Type),
				Path:   windows.UTF16PtrToString(r.Path),
				Remark: windows.UTF16PtrToString(r.Remark),
			})
		}
		return out, nil
	}

	buf = nil
	entriesRead, totalEntries = 0, 0
	r1, _, _ := procNetShareEnum.Call(
		0,
		1,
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

	rows := unsafe.Slice((*shareInfo1)(unsafe.Pointer(buf)), entriesRead)
	out := make([]model.NetworkShare, 0, len(rows))
	for _, r := range rows {
		out = append(out, model.NetworkShare{
			Name:   windows.UTF16PtrToString(r.Netname),
			Type:   shareTypeName(r.Type),
			Remark: windows.UTF16PtrToString(r.Remark),
		})
	}
	return out, nil
}

func CollectSecurityConfig(ctx context.Context) (*model.SecurityConfig, []model.CollectionError) {
	sec := &model.SecurityConfig{}
	var errs []model.CollectionError

	def, dErrs := collectDefenderConfig(ctx)
	sec.Defender = def
	errs = append(errs, dErrs...)

	fw, fwErrs := collectFirewallProfiles(ctx)
	sec.Firewall = fw
	errs = append(errs, fwErrs...)

	rdp, rdpErrs := collectRDPConfig()
	sec.RDP = rdp
	errs = append(errs, rdpErrs...)

	smb, smbErrs := collectSMBConfig()
	sec.SMB = smb
	errs = append(errs, smbErrs...)

	uac, uacErrs := collectUACConfig()
	sec.UAC = uac
	errs = append(errs, uacErrs...)

	return sec, errs
}

func collectDefenderConfig(ctx context.Context) (*model.DefenderConfig, []model.CollectionError) {
	var errs []model.CollectionError
	if cfg, err := QueryDefenderWMICOM(ctx); err == nil && cfg != nil {
		if paths, pErr := readDefenderExclusions(); pErr == nil {
			cfg.ExclusionPaths = paths
		} else if !errors.Is(pErr, registry.ErrNotExist) {
			errs = append(errs, regCollectionError("host.security", `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths`, pErr))
		}
		return cfg, errs
	} else if err != nil {
		errs = append(errs, classifyPlatformError("host.security", "WMI:MSFT_MpComputerStatus", err))
	}

	// Fallback to Defender registry keys if WMI namespace is unavailable or denied.
	cfg := &model.DefenderConfig{Source: "Registry"}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows Defender\Real-Time Protection`, registry.QUERY_VALUE); err == nil {
		if v, _, err := k.GetIntegerValue("DisableRealtimeMonitoring"); err == nil {
			b := v == 0
			cfg.RealTimeProtection = &b
		}
		if v, _, err := k.GetIntegerValue("DisableBehaviorMonitoring"); err == nil {
			b := v == 0
			cfg.BehaviorMonitor = &b
		}
		if v, _, err := k.GetIntegerValue("DisableIOAVProtection"); err == nil {
			b := v == 0
			cfg.IOAVProtection = &b
		}
		_ = k.Close()
	} else if !errors.Is(err, registry.ErrNotExist) {
		errs = append(errs, regCollectionError("host.security", `HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection`, err))
	}

	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows Defender\Features`, registry.QUERY_VALUE); err == nil {
		if v, _, err := k.GetIntegerValue("TamperProtection"); err == nil {
			b := v != 0
			cfg.TamperProtection = &b
		}
		_ = k.Close()
	}

	if paths, pErr := readDefenderExclusions(); pErr == nil {
		cfg.ExclusionPaths = paths
	}
	return cfg, errs
}

func readDefenderExclusions() ([]string, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths`, registry.QUERY_VALUE)
	if err != nil {
		return nil, err
	}
	defer k.Close()
	return k.ReadValueNames(-1)
}

func collectFirewallProfiles(ctx context.Context) ([]model.FirewallProfile, []model.CollectionError) {
	var errs []model.CollectionError
	if profiles, err := QueryFirewallProfilesCOM(ctx); err == nil && len(profiles) > 0 {
		return profiles, nil
	} else if err != nil {
		errs = append(errs, classifyPlatformError("host.security", "COM:HNetCfg.FwPolicy2", err))
	}

	type regProf struct {
		name string
		key  string
	}
	defs := []regProf{
		{"Domain", `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile`},
		{"Private", `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile`},
		{"Public", `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile`},
	}

	var out []model.FirewallProfile
	for _, d := range defs {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, d.key, registry.QUERY_VALUE)
		if err != nil {
			if !errors.Is(err, registry.ErrNotExist) {
				errs = append(errs, regCollectionError("host.security", d.key, err))
			}
			continue
		}
		prof := model.FirewallProfile{Name: d.name, Source: "Registry"}
		if v, _, err := k.GetIntegerValue("EnableFirewall"); err == nil {
			b := v != 0
			prof.Enabled = &b
		}
		if v, _, err := k.GetIntegerValue("DefaultInboundAction"); err == nil {
			if v == 0 {
				prof.DefaultInboundAction = "Allow"
			} else {
				prof.DefaultInboundAction = "Block"
			}
		}
		if v, _, err := k.GetIntegerValue("DefaultOutboundAction"); err == nil {
			if v == 1 {
				prof.DefaultOutboundAction = "Block"
			} else {
				prof.DefaultOutboundAction = "Allow"
			}
		}
		_ = k.Close()
		out = append(out, prof)
	}
	return out, errs
}

func collectRDPConfig() (*model.RDPConfig, []model.CollectionError) {
	cfg := &model.RDPConfig{}
	var errs []model.CollectionError

	const tsKey = `SYSTEM\CurrentControlSet\Control\Terminal Server`
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, tsKey, registry.QUERY_VALUE); err == nil {
		if v, _, err := k.GetIntegerValue("fDenyTSConnections"); err == nil {
			cfg.Enabled = v == 0
		}
		_ = k.Close()
	} else {
		errs = append(errs, regCollectionError("host.security", tsKey, err))
	}

	const rdpKey = `SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, rdpKey, registry.QUERY_VALUE); err == nil {
		if v, _, err := k.GetIntegerValue("UserAuthentication"); err == nil {
			b := v != 0
			cfg.NLAEnabled = &b
		}
		if v, _, err := k.GetIntegerValue("PortNumber"); err == nil {
			cfg.Port = uint32(v)
		}
		_ = k.Close()
	} else if !errors.Is(err, registry.ErrNotExist) {
		errs = append(errs, regCollectionError("host.security", rdpKey, err))
	}

	return cfg, errs
}

func collectSMBConfig() (*model.SMBConfig, []model.CollectionError) {
	cfg := &model.SMBConfig{}
	var errs []model.CollectionError

	const srvKey = `SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, srvKey, registry.QUERY_VALUE); err == nil {
		if v, _, err := k.GetIntegerValue("SMB1"); err == nil {
			b := v != 0
			cfg.SMB1Enabled = &b
		}
		if v, _, err := k.GetIntegerValue("RequireSecuritySignature"); err == nil {
			b := v != 0
			cfg.ServerRequireSigning = &b
		}
		if v, _, err := k.GetIntegerValue("EnableSecuritySignature"); err == nil {
			b := v != 0
			cfg.ServerEnableSigning = &b
		}
		if v, _, err := k.GetIntegerValue("EncryptData"); err == nil {
			b := v != 0
			cfg.ServerEncryptData = &b
		}
		_ = k.Close()
	} else {
		errs = append(errs, regCollectionError("host.security", srvKey, err))
	}

	const wrkKey = `SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters`
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, wrkKey, registry.QUERY_VALUE); err == nil {
		if v, _, err := k.GetIntegerValue("RequireSecuritySignature"); err == nil {
			b := v != 0
			cfg.ClientRequireSigning = &b
		}
		if v, _, err := k.GetIntegerValue("EnableSecuritySignature"); err == nil {
			b := v != 0
			cfg.ClientEnableSigning = &b
		}
		_ = k.Close()
	} else if !errors.Is(err, registry.ErrNotExist) {
		errs = append(errs, regCollectionError("host.security", wrkKey, err))
	}

	return cfg, errs
}

func collectUACConfig() (*model.UACConfig, []model.CollectionError) {
	cfg := &model.UACConfig{}
	var errs []model.CollectionError

	const uacKey = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, uacKey, registry.QUERY_VALUE)
	if err != nil {
		return cfg, []model.CollectionError{regCollectionError("host.security", uacKey, err)}
	}
	defer k.Close()

	if v, _, err := k.GetIntegerValue("EnableLUA"); err == nil {
		b := v != 0
		cfg.Enabled = &b
	}
	if v, _, err := k.GetIntegerValue("ConsentPromptBehaviorAdmin"); err == nil {
		val := uint32(v)
		cfg.ConsentPromptAdmin = &val
	}
	if v, _, err := k.GetIntegerValue("PromptOnSecureDesktop"); err == nil {
		val := uint32(v)
		cfg.PromptOnSecureDesktop = &val
	}
	if v, _, err := k.GetIntegerValue("FilterAdministratorToken"); err == nil {
		val := uint32(v)
		cfg.FilterAdminToken = &val
	}
	if v, _, err := k.GetIntegerValue("LocalAccountTokenFilterPolicy"); err == nil {
		val := uint32(v)
		cfg.LocalAccountTokenFilterPolicy = &val
	}

	return cfg, errs
}

func ipv4FromUint32(addr uint32) string {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], addr)
	return netip.AddrFrom4(b).String()
}

func ntohs(port uint32) uint16 {
	p := uint16(port)
	return (p>>8)&0xff | (p&0xff)<<8
}

func tcpStateName(state uint32) string {
	switch state {
	case 1:
		return "CLOSED"
	case 2:
		return "LISTEN"
	case 3:
		return "SYN_SENT"
	case 4:
		return "SYN_RCVD"
	case 5:
		return "ESTABLISHED"
	case 6:
		return "FIN_WAIT1"
	case 7:
		return "FIN_WAIT2"
	case 8:
		return "CLOSE_WAIT"
	case 9:
		return "CLOSING"
	case 10:
		return "LAST_ACK"
	case 11:
		return "TIME_WAIT"
	case 12:
		return "DELETE_TCB"
	default:
		return fmt.Sprintf("STATE(%d)", state)
	}
}

func shareTypeName(t uint32) string {
	base := t & 0x0FFFFFFF
	special := t&0x80000000 != 0
	var name string
	switch base {
	case 0:
		name = "Disk"
	case 1:
		name = "PrintQ"
	case 2:
		name = "Device"
	case 3:
		name = "IPC"
	default:
		name = fmt.Sprintf("Type(%d)", base)
	}
	if special {
		name += " (Special)"
	}
	return name
}
