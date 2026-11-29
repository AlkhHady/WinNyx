//go:build windows

package platform

import (
	"os"
	"os/user"
	"runtime"
	"strings"
	"unsafe"

	"github.com/AlkhHady/WinNyx/internal/model"
	"golang.org/x/sys/windows"
)

// EnableVirtualTerminal enables ANSI escape processing on Windows stdout when possible.
// Returns true only when the output is a console supporting virtual terminal sequences
// and NO_COLOR is not set.
func EnableVirtualTerminal() bool {
	if _, noColor := os.LookupEnv("NO_COLOR"); noColor {
		return false
	}

	handle := windows.Handle(os.Stdout.Fd())
	var mode uint32
	if err := windows.GetConsoleMode(handle, &mode); err != nil {
		return false
	}

	if mode&windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0 {
		return true
	}

	if err := windows.SetConsoleMode(handle, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING); err != nil {
		return false
	}
	return true
}

// CurrentExecutionContext collects local host, user, elevation, and integrity context.
func CurrentExecutionContext() model.ExecutionContext {
	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		hostname = "UNKNOWN"
	}

	username := "unknown"
	domain := ""
	if u, err := user.Current(); err == nil && u.Username != "" {
		if parts := strings.SplitN(u.Username, `\`, 2); len(parts) == 2 {
			domain = parts[0]
			username = parts[1]
		} else {
			username = u.Username
		}
	}

	token := windows.GetCurrentProcessToken()
	return model.ExecutionContext{
		Hostname:       hostname,
		Username:       username,
		Domain:         domain,
		IntegrityLevel: currentIntegrityLevel(token),
		Elevated:       token.IsElevated(),
		OS:             runtime.GOOS,
		Arch:           runtime.GOARCH,
	}
}

func currentIntegrityLevel(token windows.Token) string {
	var needed uint32
	_ = windows.GetTokenInformation(token, windows.TokenIntegrityLevel, nil, 0, &needed)
	if needed == 0 {
		return "Unknown"
	}

	buf := make([]byte, needed)
	if err := windows.GetTokenInformation(token, windows.TokenIntegrityLevel, &buf[0], needed, &needed); err != nil {
		return "Unknown"
	}

	label := (*windows.Tokenmandatorylabel)(unsafe.Pointer(&buf[0]))
	if label.Label.Sid == nil {
		return "Unknown"
	}

	count := *(*uint8)(unsafe.Pointer(uintptr(unsafe.Pointer(label.Label.Sid)) + 1))
	if count == 0 {
		return "Unknown"
	}
	ridPtr := unsafe.Pointer(uintptr(unsafe.Pointer(label.Label.Sid)) + 8 + uintptr(count-1)*4)
	rid := *(*uint32)(ridPtr)

	switch {
	case rid < 0x1000:
		return "Untrusted"
	case rid < 0x2000:
		return "Low"
	case rid < 0x3000:
		return "Medium"
	case rid < 0x3100:
		return "MediumPlus"
	case rid < 0x4000:
		return "High"
	case rid >= 0x4000:
		return "System"
	default:
		return "Unknown"
	}
}
