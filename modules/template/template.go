// Package template 实现角色模板模块（§2.4）：开发人员预设常用角色配置，
// 创建角色时复制模板权限（Snapshot / Copy 模式）。
//
// 语义边界（§2.4 冻结决策）：
//   - 模板在代码中声明，CreateFromTemplate 复制当前模板权限快照
//   - 后续模板变化不自动影响已创建角色（初期不实现自动同步）
//   - 授权者持权约束照常生效（模板只是权限集合的预设，不绕过 §2.2）
//
// 用法：
//
//	tpl := template.New(
//	    template.Define("ops_lead", "运营主管", "用户与订单管理",
//	        "user:list", "order:list", "order:export"),
//	)
//	app, _ := rbac.New(rbac.WithDB(db), rbac.WithModules(tpl))
//	role, err := tpl.CreateFromTemplate(ctx, operator, "ops_lead", "ops_42", "运营主管-42")
package template

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/animacaeli/go-rbac"
	"github.com/animacaeli/go-rbac/core"
	"github.com/animacaeli/go-rbac/internal/delivery"
	"github.com/animacaeli/go-rbac/model"
)

// Module 是角色模板模块（实现 rbac.Module）。
// 服务经 app 惰性获取：tenant 等模块可能在 Register 期替换仓储与服务。
type Module struct {
	templates  map[string]Definition
	duplicates []string
	app        *rbac.App
}

var _ rbac.Module = (*Module)(nil)

// Definition 是一条角色模板声明。
type Definition struct {
	Code            string
	Name            string
	Description     string
	PermissionCodes []string
}

// Define 构造模板定义。
func Define(code, name, description string, permissionCodes ...string) Definition {
	return Definition{Code: code, Name: name, Description: description, PermissionCodes: permissionCodes}
}

// New 构造模板模块。模板定义在构造期完成校验与深拷贝：
// 调用方后续修改传入的切片不会再影响已注册模板。
func New(defs ...Definition) *Module {
	m := &Module{templates: make(map[string]Definition, len(defs))}
	for _, d := range defs {
		d.PermissionCodes = append([]string(nil), d.PermissionCodes...)
		if prev, dup := m.templates[d.Code]; dup && (prev.Name != d.Name || prev.Description != d.Description || !slices.Equal(prev.PermissionCodes, d.PermissionCodes)) {
			// 同名模板重复声明且内容不同：静默 last-wins 会让"模板内容取决于
			// 声明顺序"，在 Register 期报错。
			m.duplicates = append(m.duplicates, d.Code)
		}
		m.templates[d.Code] = d
	}
	return m
}

// Name 返回模块名。
func (m *Module) Name() string { return "template" }

// Dependencies 声明依赖的模块名（当前无模块间依赖）。
func (m *Module) Dependencies() []string { return nil }

// Register 校验模板引用的权限码均已在 Registry 注册（fail fast，§3.3），
// 并捕获 Core 角色服务。不做数据库操作。
func (m *Module) Register(app *rbac.App) error {
	m.app = app
	reg := app.Registry()
	if len(m.templates) == 0 {
		return fmt.Errorf("rbac/modules/template: no templates defined")
	}
	if len(m.duplicates) > 0 {
		return fmt.Errorf("rbac/modules/template: template code declared twice with different definitions: %v", m.duplicates)
	}
	for code, def := range m.templates {
		if strings.TrimSpace(code) == "" {
			return fmt.Errorf("rbac/modules/template: template code must not be empty")
		}
		if strings.TrimSpace(def.Name) == "" {
			return fmt.Errorf("rbac/modules/template: template %s missing name", code)
		}
		for _, perm := range def.PermissionCodes {
			if !reg.Has(perm) {
				return fmt.Errorf("rbac/modules/template: template %s references unregistered permission %s", code, perm)
			}
		}
	}
	return nil
}

// Migrations 模板 v1 为代码声明形态，无数据库迁移（§5.6 表结构推迟至
// 模板需要经管理接口维护时引入）。
func (m *Module) Migrations() []rbac.Migration { return nil }

// CreateFromTemplate 按模板创建角色并复制模板权限（Snapshot / Copy，§2.4）。
// 创建与复制在同一事务中完成。重复执行仅接受与模板完全一致的角色。
// 如需替换现有角色权限，应单独授权后调用 ApplyToRole。
// 授权者持权约束照常生效：operator 必须持有模板全部权限（超管除外）。
func (m *Module) CreateFromTemplate(ctx context.Context, operator core.AuthorizationContext, templateCode, roleCode, roleName string) (*model.Role, error) {
	if m.app == nil {
		return nil, fmt.Errorf("rbac/modules/template: module not registered")
	}
	tpl, ok := m.templates[templateCode]
	if !ok {
		return nil, fmt.Errorf("rbac/modules/template: unknown template %s", templateCode)
	}
	ctx = core.ContextWithTenant(ctx, operator.TenantID)
	var result *model.Role
	err := m.app.ApplyMutation(ctx, delivery.Mutation{Apply: func(ctx context.Context) error {
		role, err := m.app.Roles().Create(ctx, operator, roleCode, roleName, tpl.Description)
		if errors.Is(err, core.ErrRoleCodeExists) {
			existing, findErr := m.app.Roles().FindByCode(ctx, strings.TrimSpace(roleCode))
			if findErr != nil {
				return errors.Join(err, findErr)
			}
			if existing.IsBuiltin || existing.Code != strings.TrimSpace(roleCode) || existing.Name != roleName || existing.Description != tpl.Description || existing.Status != model.RoleStatusEnabled {
				return err
			}
			perms, findErr := m.app.Roles().PermissionsOfRole(ctx, existing.ID)
			if findErr != nil {
				return findErr
			}
			codes := make([]string, 0, len(perms))
			for _, perm := range perms {
				codes = append(codes, perm.Code)
			}
			if !slices.Equal(sortedCopy(codes), slices.Compact(sortedCopy(tpl.PermissionCodes))) {
				return err
			}
			result = existing
			return nil
		}
		if err != nil {
			return err
		}
		if err := m.app.Roles().SetPermissions(ctx, operator, role.ID, sortedCopy(tpl.PermissionCodes)); err != nil {
			return err
		}
		result = role
		return nil
	}})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// ApplyToRole 显式替换已有角色的权限集合，保留名称和说明。调用方必须单独
// 授权角色权限变更，向操作者展示差异，并使用可信授权域中的角色 ID。
func (m *Module) ApplyToRole(ctx context.Context, operator core.AuthorizationContext, templateCode string, roleID uint64) error {
	if m.app == nil {
		return fmt.Errorf("rbac/modules/template: module not registered")
	}
	tpl, ok := m.templates[templateCode]
	if !ok {
		return fmt.Errorf("rbac/modules/template: unknown template %s", templateCode)
	}
	return m.app.Roles().SetPermissions(ctx, operator, roleID, sortedCopy(tpl.PermissionCodes))
}

// Templates 返回全部模板定义（按 code 排序，切片为深拷贝）。
func (m *Module) Templates() []Definition {
	out := make([]Definition, 0, len(m.templates))
	for _, def := range m.templates {
		def.PermissionCodes = append([]string(nil), def.PermissionCodes...)
		out = append(out, def)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Code < out[j].Code })
	return out
}

func sortedCopy(in []string) []string {
	out := make([]string, len(in))
	copy(out, in)
	sort.Strings(out)
	return out
}
