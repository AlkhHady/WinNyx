//go:build !windows

package platform

import (
	"os"
	"os/user"
	"runtime"

	"github.com/AlkhHady/WinNyx/internal/model"
)

// EnableVirtualTerminal reports whether ANSI color sequences should be emitted on stdout.
func EnableVirtualTerminal() bool {
	if _, noColor := os.LookupEnv("NO_COLOR"); noColor {
		return false
	}
	info, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return (info.Mode() & os.ModeCharDevice) != 0
}

// CurrentExecutionContext collects basic execution metadata on non-Windows hosts for unit testing.
func CurrentExecutionContext() model.ExecutionContext {
	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		hostname = "UNKNOWN"
	}

	username := "unknown"
	if u, err := user.Current(); err == nil && u.Username != "" {
		username = u.Username
	}

	return model.ExecutionContext{
		Hostname: hostname,
		Username: username,
		Elevated: os.Geteuid() == 0,
		OS:       runtime.GOOS,
		Arch:     runtime.GOARCH,
	}
}
