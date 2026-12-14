package core

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/animacaeli/go-rbac/internal/repository"
	"github.com/animacaeli/go-rbac/model"
	"github.com/animacaeli/go-rbac/registry"
)

// ServiceDeps 汇聚管理服务所需的依赖。由 rbac.New 统一装配。
type ServiceDeps struct {
	Roles           repository.RoleRepo
	Permissions     repository.PermissionRepo
	UserRoles       repository.UserRoleRepo
	RolePermissions repository.RolePermissionRepo
	Grants          repository.UserGrantRepo
	Registry        *registry.Registry
	// Authorizer 用于"授权者必须持有拟授予权限"约束（§2.2）与缓存失效。
	Authorizer *AuthorizationService
	// Events 授权变更事件总线（nil 时事件被丢弃）。
	Events *EventBus
	// GrantorMustHold 默认开启；关闭用于"权限管理员不需要持有全部业务权限"的场景。
	GrantorMustHold bool
	// TenancyRequired 由 App 在启用 tenant 模块后置为 true：管理服务据此
	// 拒绝空租户的 operator（否则会静默落到平台域，误改平台角色/绑定）。
	TenancyRequired bool
	// Transact 协调授权变更与待投递任务的原子提交。默认走原有仓储事务。
	Transact func(context.Context, func(context.Context) error) error
}

func (d ServiceDeps) mutate(ctx context.Context, fn func(context.Context) error) error {
	if d.Transact != nil {
		return d.Transact(ctx, fn)
	}
	return fn(ctx)
}

// requireOperatorScope 校验管理操作 operator 的授权域：
//   - 启用多租户：TenantID 必须提供且符合 core.ValidTenantID（fail closed）；
//   - 单租户：TenantID 必须为空（与 Authorizer 的语义一致，避免写入错域的计数器）。
func (d ServiceDeps) requireOperatorScope(operator AuthorizationContext) error {
	if err := validateSubject(operator.SubjectID.String()); err != nil {
		return err
	}
	if d.TenancyRequired {
		if operator.TenantID == "" {
			return ErrTenantRequired
		}
		if !ValidTenantID(operator.TenantID) {
			return fmt.Errorf("%w: %q", ErrInvalidTenantID, operator.TenantID)
		}
		return nil
	}
	if operator.TenantID != "" {
		return ErrTenantNotSupported
	}
	return nil
}

// grantorAllowed 校验授权者约束：operator 必须持有全部拟授予权限码，
// 超级管理员除外（§2.2）。零权限码（如空角色）不构成提权，直接放行。
func (d ServiceDeps) grantorAllowed(ctx context.Context, operator AuthorizationContext, codes []string) error {
	if !d.GrantorMustHold || len(codes) == 0 {
		return nil
	}
	isSuper, err := d.Authorizer.IsSuperAdministrator(ctx, operator)
	if err != nil {
		return err
	}
	if isSuper {
		return nil
	}
	ok, err := d.Authorizer.HasAllPermissions(ctx, operator, codes...)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%w: %s", ErrGrantorPermissionDenied, strings.Join(codes, ", "))
	}
	return nil
}

// record 分发授权变更事件（事件失败向上传播并标记"提交后失败"哨兵，§2.10/§6.7）。
func (d ServiceDeps) record(ctx context.Context, e Event) error {
	if d.Events == nil {
		return nil
	}
	if err := d.Events.Record(ctx, e); err != nil {
		return fmt.Errorf("%w: %w", ErrAuditFailedAfterCommit, err)
	}
	return nil
}

// invalidateSubject / invalidateSubjects / invalidateEpoch：失效包装。
// 数据库已提交、递增失败时返回 ErrInvalidationFailedAfterCommit（重试同一操作安全）。
// mapRoleWriteError 把仓储写路径的领域错误翻译为服务层哨兵：
// 并发删除导致的 NotFound 不应以 internal/repository 的错误泄漏给调用方。
func (d ServiceDeps) mapRoleWriteError(err error, id uint64) error {
	switch {
	case err == nil:
		return nil
	case repository.IsNotFound(err):
		return fmt.Errorf("%w: id=%d", ErrRoleNotFound, id)
	case errors.Is(err, repository.ErrRoleInUse):
		return fmt.Errorf("%w: %w", ErrRoleInUse, err)
	default:
		return err
	}
}

func (d ServiceDeps) invalidateSubject(ctx context.Context, subjectID SubjectID) error {
	if err := d.Authorizer.SyncSubjectVersion(ctx, subjectID); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidationFailedAfterCommit, err)
	}
	return nil
}

func (d ServiceDeps) invalidateSubjects(ctx context.Context, subjectIDs []string) error {
	if err := d.Authorizer.SyncSubjectVersions(ctx, subjectIDs); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidationFailedAfterCommit, err)
	}
	return nil
}

func (d ServiceDeps) invalidateEpoch(ctx context.Context) error {
	if err := d.Authorizer.SyncEpoch(ctx); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidationFailedAfterCommit, err)
	}
	return nil
}

// invalidateGlobalEpoch：权限表（全局定义）变更后的失效包装。
func (d ServiceDeps) invalidateGlobalEpoch(ctx context.Context) error {
	if err := d.Authorizer.SyncGlobalEpoch(ctx); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidationFailedAfterCommit, err)
	}
	return nil
}

// RoleService 角色管理（§2.4）。方法首个参数 operator 为操作者授权上下文，
// 用于授权者约束与审计事件。
//
// Security：本服务不鉴权 operator——不检查调用者是否持有 rbac:* 管理权限。
// HTTP 管理接口、内部 Job、CLI 等所有调用方必须先自行完成调用者授权
// （如经 guard.Require("rbac:role:create") 保护），Service 只执行业务规则
// （授权者持权约束等）而非入口鉴权。
type RoleService struct {
	deps ServiceDeps
}

// NewRoleService 构造角色服务。
func NewRoleService(deps ServiceDeps) *RoleService { return &RoleService{deps: deps} }

// Create 创建角色（启用状态，非内置）。
func (s *RoleService) Create(ctx context.Context, operator AuthorizationContext, code, name, description string) (*model.Role, error) {
	if err := s.deps.requireOperatorScope(operator); err != nil {
		return nil, err
	}
	ctx = ContextWithTenant(ctx, operator.TenantID)

	code = strings.TrimSpace(code)
	if code == "" || len(code) > model.RoleCodeMaxLength {
		return nil, fmt.Errorf("%w: %q", ErrInvalidRoleCode, code)
	}
	if strings.EqualFold(code, model.BuiltinSuperAdminRoleCode) {
		return nil, fmt.Errorf("%w: %q is reserved for the builtin super administrator", ErrInvalidRoleCode, code)
	}
	if strings.TrimSpace(name) == "" || len(name) > model.NameMaxLength {
		return nil, fmt.Errorf("%w: name required (1-%d chars)", ErrInvalidPermissionDef, model.NameMaxLength)
	}
	if len(description) > model.DescMaxLength {
		return nil, fmt.Errorf("%w: description too long (max %d chars)", ErrInvalidPermissionDef, model.DescMaxLength)
	}
	if existing, err := s.deps.Roles.FindByCode(ctx, code); err == nil && existing != nil {
		return nil, fmt.Errorf("%w: %s", ErrRoleCodeExists, code)
	} else if !errors.Is(err, repository.ErrRecordNotFound) {
		return nil, err
	}

	role := &model.Role{
		Code:        code,
		Name:        name,
		Description: description,
		Status:      model.RoleStatusEnabled,
	}
	err := s.deps.mutate(ctx, func(ctx context.Context) error {
		role.ID = 0 // 外层事务死锁重试时重新生成主键
		if err := s.deps.Roles.Create(ctx, role); err != nil {
			// 并发同 code 的"先查后插"竞态：唯一键兜底，映射为领域错误。
			if repository.IsDuplicate(err) {
				return fmt.Errorf("%w: %s", ErrRoleCodeExists, code)
			}
			return err
		}
		if err := s.deps.record(ctx, NewEvent(EventRoleCreated, operator, code, map[string]string{
			"role_id": strconv.FormatUint(role.ID, 10),
			"name":    name,
		})); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return role, nil
}

// Get 按 ID 查询角色。
func (s *RoleService) Get(ctx context.Context, id uint64) (*model.Role, error) {
	role, err := s.deps.Roles.FindByID(ctx, id)
	if errors.Is(err, repository.ErrRecordNotFound) {
		return nil, fmt.Errorf("%w: id=%d", ErrRoleNotFound, id)
	}
	return role, err
}

// FindByCode 按角色代码查询。
func (s *RoleService) FindByCode(ctx context.Context, code string) (*model.Role, error) {
	role, err := s.deps.Roles.FindByCode(ctx, code)
	if errors.Is(err, repository.ErrRecordNotFound) {
		return nil, fmt.Errorf("%w: code=%s", ErrRoleNotFound, code)
	}
	return role, err
}

// List 按过滤条件查询角色。
func (s *RoleService) List(ctx context.Context, f repository.RoleFilter) ([]model.Role, error) {
	return s.deps.Roles.List(ctx, f)
}

// Update 修改角色展示元数据（name/description）。code 与 status 不可经此修改。
// 内置角色允许更新展示信息，但不可删除/禁用（§2.4）。
func (s *RoleService) Update(ctx context.Context, operator AuthorizationContext, id uint64, name, description string) error {
	if err := s.deps.requireOperatorScope(operator); err != nil {
		return err
	}
	ctx = ContextWithTenant(ctx, operator.TenantID)

	role, err := s.Get(ctx, id)
	if err != nil {
		return err
	}
	if strings.TrimSpace(name) == "" || len(name) > model.NameMaxLength {
		return fmt.Errorf("%w: name required (1-%d chars)", ErrInvalidPermissionDef, model.NameMaxLength)
	}
	if len(description) > model.DescMaxLength {
		return fmt.Errorf("%w: description too long (max %d chars)", ErrInvalidPermissionDef, model.DescMaxLength)
	}
	return s.deps.mutate(ctx, func(ctx context.Context) error {
		if err := s.deps.Roles.UpdateProfile(ctx, id, name, description); err != nil {
			return s.deps.mapRoleWriteError(err, id)
		}
		return s.deps.record(ctx, NewEvent(EventRoleUpdated, operator, role.Code, map[string]string{
			"role_id": strconv.FormatUint(id, 10),
			"name":    name,
		}))
	})
}

// SetStatus 启用/禁用角色。内置角色受保护（§7.3）。
// 状态变化后批量递增关联用户版本号（§6.3 失效矩阵）。
func (s *RoleService) SetStatus(ctx context.Context, operator AuthorizationContext, id uint64, status uint8) error {
	if err := s.deps.requireOperatorScope(operator); err != nil {
		return err
	}
	ctx = ContextWithTenant(ctx, operator.TenantID)

	role, err := s.Get(ctx, id)
	if err != nil {
		return err
	}
	if role.IsBuiltin {
		return fmt.Errorf("%w: cannot disable/enable builtin role %s", ErrBuiltinRoleProtected, role.Code)
	}
	if status != model.RoleStatusEnabled && status != model.RoleStatusDisabled {
		return fmt.Errorf("rbac: invalid role status %d", status)
	}
	if role.Status == status {
		return s.deps.invalidateEpoch(ctx) // 幂等重试也应修复副本
	}
	return s.deps.mutate(ctx, func(ctx context.Context) error {
		if err := s.deps.Roles.SetStatus(ctx, id, status); err != nil {
			return s.deps.mapRoleWriteError(err, id)
		}
		syncErr := s.deps.invalidateEpoch(ctx)
		return errors.Join(syncErr, s.deps.record(ctx, NewEvent(EventRoleStatusChanged, operator, role.Code, map[string]string{
			"role_id": strconv.FormatUint(id, 10),
			"from":    strconv.FormatUint(uint64(role.Status), 10),
			"to":      strconv.FormatUint(uint64(status), 10),
		})))
	})
}

// Delete 删除角色：内置角色受保护；正在被分配给用户的角色拒绝删除（§2.4）。
// 删除时在同一事务清理关联行（§5.3）。
func (s *RoleService) Delete(ctx context.Context, operator AuthorizationContext, id uint64) error {
	if err := s.deps.requireOperatorScope(operator); err != nil {
		return err
	}
	ctx = ContextWithTenant(ctx, operator.TenantID)

	role, err := s.Get(ctx, id)
	if err != nil {
		return err
	}
	if role.IsBuiltin {
		return fmt.Errorf("%w: cannot delete builtin role %s", ErrBuiltinRoleProtected, role.Code)
	}
	n, err := s.deps.Roles.CountUsers(ctx, id)
	if err != nil {
		return err
	}
	if n > 0 {
		return fmt.Errorf("%w: %d subject(s)", ErrRoleInUse, n)
	}
	return s.deps.mutate(ctx, func(ctx context.Context) error {
		if err := s.deps.Roles.DeleteWithAssociations(ctx, id); err != nil {
			return s.deps.mapRoleWriteError(err, id)
		}
		return errors.Join(s.deps.invalidateEpoch(ctx), s.deps.record(ctx, NewEvent(EventRoleDeleted, operator, role.Code, map[string]string{
			"role_id": strconv.FormatUint(id, 10),
		})))
	})
}

// SetPermissions 将角色权限集合整体替换为给定权限码集合（差量事务）。
//
// Retry 语义：整体替换为幂等操作——ErrInvalidationFailedAfterCommit 后
// 重试同一请求是安全的（结果一致；仅多一条审计事件）。
//
// 校验链：
//   - 角色存在；内置角色禁止权限分配（§7.3）
//   - 每个权限码必须在 Registry 注册（§2.2：只能引用已注册权限）
//   - 每个权限必须处于启用状态
//   - 授权者必须持有全部拟授予权限（§2.2，默认开启；超管除外）
//
// 提交成功后批量递增拥有该角色的用户版本号（§6.3）。
func (s *RoleService) SetPermissions(ctx context.Context, operator AuthorizationContext, roleID uint64, permissionCodes []string) error {
	if err := s.deps.requireOperatorScope(operator); err != nil {
		return err
	}
	ctx = ContextWithTenant(ctx, operator.TenantID)

	role, err := s.Get(ctx, roleID)
	if err != nil {
		return err
	}
	if role.IsBuiltin {
		return fmt.Errorf("%w: cannot assign permissions to builtin role %s", ErrBuiltinRoleProtected, role.Code)
	}

	permIDs, err := s.resolveEnabledPermissionIDs(ctx, permissionCodes)
	if err != nil {
		return err
	}
	if err := s.deps.grantorAllowed(ctx, operator, permissionCodes); err != nil {
		return err
	}

	return s.deps.mutate(ctx, func(ctx context.Context) error {
		if err := s.deps.RolePermissions.SetPermissions(ctx, roleID, permIDs); err != nil {
			return s.deps.mapRoleWriteError(err, roleID)
		}
		// 角色级失效走 epoch（P0-2）：权威值已同事务递增，此处同步 Redis 副本。
		syncErr := s.deps.invalidateEpoch(ctx)
		return errors.Join(syncErr, s.deps.record(ctx, NewEvent(EventRolePermissionsChanged, operator, role.Code, map[string]string{
			"role_id":    strconv.FormatUint(roleID, 10),
			"codes":      strings.Join(permissionCodes, ","),
			"code_count": strconv.Itoa(len(permissionCodes)),
		})))
	})
}

// PermissionsOfRole 返回角色当前关联的权限（展示用，含禁用/废弃状态）。
func (s *RoleService) PermissionsOfRole(ctx context.Context, roleID uint64) ([]model.Permission, error) {
	if _, err := s.Get(ctx, roleID); err != nil {
		return nil, err
	}
	return s.deps.RolePermissions.PermissionsOfRole(ctx, roleID)
}

// SubjectsOfRole 返回角色关联的用户标识（§2.4 查询角色关联用户）。
func (s *RoleService) SubjectsOfRole(ctx context.Context, roleID uint64) ([]string, error) {
	if _, err := s.Get(ctx, roleID); err != nil {
		return nil, err
	}
	return s.deps.UserRoles.SubjectIDsOfRole(ctx, roleID, repository.Window{Limit: maxPageSize})
}

// resolveEnabledPermissionIDs 将权限码解析为启用状态的权限 ID。
// 逐条校验：Registry 已注册 + 数据库存在 + 状态启用。
func (s *RoleService) resolveEnabledPermissionIDs(ctx context.Context, codes []string) ([]uint64, error) {
	if len(codes) == 0 {
		return nil, nil
	}
	unique := make(map[string]struct{}, len(codes))
	for _, c := range codes {
		if !s.deps.Registry.Has(c) {
			return nil, fmt.Errorf("%w: %s is not registered", ErrPermissionNotFound, c)
		}
		unique[c] = struct{}{}
	}
	distinct := make([]string, 0, len(unique))
	for c := range unique {
		distinct = append(distinct, c)
	}
	// 排序保证确定性行为（map 迭代顺序随机，会传导到 SetPermissions 的入参顺序）。
	sort.Strings(distinct)
	perms, err := s.deps.Permissions.FindByCodes(ctx, distinct)
	if err != nil {
		return nil, err
	}
	byCode := make(map[string]model.Permission, len(perms))
	for _, p := range perms {
		byCode[p.Code] = p
	}
	ids := make([]uint64, 0, len(distinct))
	for _, c := range distinct {
		p, ok := byCode[c]
		if !ok {
			return nil, fmt.Errorf("%w: %s is registered but missing from database (run SyncPermissions)", ErrPermissionNotFound, c)
		}
		if p.Status != model.PermissionStatusEnabled {
			return nil, fmt.Errorf("%w: %s", ErrPermissionDisabled, c)
		}
		ids = append(ids, p.ID)
	}
	return ids, nil
}
