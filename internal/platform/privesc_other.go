//go:build !windows

package platform

import (
	"context"

	"github.com/AlkhHady/WinNyx/internal/model"
)

func CollectTokenContext(_ context.Context) (*model.TokenContextInfo, []model.CollectionError) {
	return nil, []model.CollectionError{unsupportedOSErr("privesc.token")}
}

func CollectPrivEscServices(_ context.Context) ([]model.ServiceAudit, []model.CollectionError) {
	return nil, []model.CollectionError{unsupportedOSErr("privesc.services")}
}

func CollectPrivEscTasks(_ context.Context) ([]model.TaskAudit, []model.CollectionError) {
	return nil, []model.CollectionError{unsupportedOSErr("privesc.tasks")}
}

func CollectPrivEscRegistry(_ context.Context) (*model.RegistryAudit, []model.CollectionError) {
	return nil, []model.CollectionError{unsupportedOSErr("privesc.registry")}
}

func CollectPathAudits(_ context.Context) ([]model.PathAudit, []model.CollectionError) {
	return nil, []model.CollectionError{unsupportedOSErr("privesc.filesystem")}
}

func CollectPrivEscOSContext(_ context.Context) (*model.PrivEscOSContext, []model.CollectionError) {
	return nil, []model.CollectionError{unsupportedOSErr("privesc.security")}
}
