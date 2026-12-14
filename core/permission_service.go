package core

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/animacaeli/go-rbac/internal/repository"
	"github.com/animacaeli/go-rbac/model"
)

// PermissionService 权限资源管理（§2.3）：状态控制与查询。
//
// Security：多租户模式的状态变更要求平台超管。入口仍须检查 rbac:* 管理权限。
// HTTP 管理接口、内部 Job、CLI 等所有调用方必须先自行完成调用者授权
// （如经 guard.Require("rbac:role:create") 保护），Service 只执行业务规则
// （授权者持权约束等）而非入口鉴权。
// 新增/元数据/废弃由 Registry 同步机制负责（registry.Sync），不经此服务。
type PermissionService struct {
	deps ServiceDeps
}

// NewPermissionService 构造权限服务。
func NewPermissionService(deps ServiceDeps) *PermissionService {
	return &PermissionService{deps: deps}
}

// SetStatus 设置权限状态（启用/手动禁用）。
//
// §6.3 失效矩阵：rbac_permissions 是全局定义表，权限禁用/启用递增**全局**
// epoch——跨全部租户域一次性使旧生成键不可达（单租户 epoch 只能让本域失效，
// 其它租户会继续从缓存放行已禁用权限）。内置 rbac:* 权限允许禁用（运营决策），
// 禁用后相关管理接口将拒绝持权约束检查中依赖它的操作。
func (s *PermissionService) SetStatus(ctx context.Context, operator AuthorizationContext, code string, status uint8) error {
	if err := s.deps.requireOperatorScope(operator); err != nil {
		return err
	}
	if s.deps.TenancyRequired {
		allowed, err := s.deps.Authorizer.IsPlatformAdministrator(ctx, operator)
		if err != nil {
			return err
		}
		if !allowed {
			return ErrPlatformRequired
		}
		operator.TenantID = ""
	}
	ctx = ContextWithTenant(ctx, operator.TenantID)

	if status != model.PermissionStatusEnabled && status != model.PermissionStatusDisabled {
		return fmt.Errorf("rbac: invalid permission status %d", status)
	}
	perm, err := s.deps.Permissions.FindByCode(ctx, code)
	if repository.IsNotFound(err) {
		return fmt.Errorf("%w: %s (not synced to database?)", ErrPermissionNotFound, code)
	}
	if err != nil {
		return err
	}
	if perm.Status == status {
		return s.deps.invalidateGlobalEpoch(ctx) // 重试同步，不重复写入
	}
	return s.deps.mutate(ctx, func(ctx context.Context) error {
		if err := s.deps.Permissions.SetStatus(ctx, perm.ID, status); err != nil {
			return err
		}
		syncErr := s.deps.invalidateGlobalEpoch(ctx)
		return errors.Join(syncErr, s.deps.record(ctx, NewEvent(EventPermissionStatusSet, operator, code, map[string]string{
			"from": strconv.FormatUint(uint64(perm.Status), 10),
			"to":   strconv.FormatUint(uint64(status), 10),
		})))
	})
}

// Get 按权限码查询。
func (s *PermissionService) Get(ctx context.Context, code string) (*model.Permission, error) {
	perm, err := s.deps.Permissions.FindByCode(ctx, code)
	if repository.IsNotFound(err) {
		return nil, fmt.Errorf("%w: %s", ErrPermissionNotFound, code)
	}
	return perm, err
}

// ListAll 返回全部权限（按 code 排序）。
func (s *PermissionService) ListAll(ctx context.Context) ([]model.Permission, error) {
	return s.deps.Permissions.ListAll(ctx)
}
