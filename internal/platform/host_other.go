//go:build !windows

package platform

import (
	"context"
	"time"

	"github.com/AlkhHady/WinNyx/internal/model"
)

func unsupportedOSErr(collectorID string) model.CollectionError {
	return model.CollectionError{
		Collector: collectorID,
		Code:      "UNSUPPORTED_OS",
		Message:   "Windows host collection requires a Windows environment",
		Timestamp: time.Now().UTC(),
	}
}

func CollectSystemInfo(ctx context.Context) (*model.SystemInfo, []model.CollectionError) {
	return nil, []model.CollectionError{unsupportedOSErr("host.system")}
}

func CollectUsersAndGroups(ctx context.Context) (*model.UserGroupInfo, []model.CollectionError) {
	return nil, []model.CollectionError{unsupportedOSErr("host.users")}
}

func CollectProcesses(ctx context.Context) ([]model.ProcessInfo, []model.CollectionError) {
	return nil, []model.CollectionError{unsupportedOSErr("host.processes")}
}

func CollectServices(ctx context.Context) ([]model.ServiceInfo, []model.CollectionError) {
	return nil, []model.CollectionError{unsupportedOSErr("host.services")}
}

func CollectScheduledTasks(ctx context.Context) ([]model.ScheduledTaskInfo, []model.CollectionError) {
	return nil, []model.CollectionError{unsupportedOSErr("host.tasks")}
}

func CollectSoftware(ctx context.Context) ([]model.SoftwareInfo, []model.CollectionError) {
	return nil, []model.CollectionError{unsupportedOSErr("host.software")}
}

func CollectNetwork(ctx context.Context) (*model.NetworkInfo, []model.CollectionError) {
	return nil, []model.CollectionError{unsupportedOSErr("host.network")}
}

func CollectSecurityConfig(ctx context.Context) (*model.SecurityConfig, []model.CollectionError) {
	return nil, []model.CollectionError{unsupportedOSErr("host.security")}
}
