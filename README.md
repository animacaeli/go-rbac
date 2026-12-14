# go-rbac

面向 Go Web 后台项目的模块化 RBAC 权限基础设施库。

**v1.0.0** · [升级与生产接入](docs/upgrade-v1.md) · [版本记录](CHANGELOG.md)

依赖 Go 1.26+ 和 MySQL 8.0 或 8.4。默认直接查询数据库，Redis 7 按需启用。

- 经典 RBAC 模型：User → Role → Permission，多角色权限取并集，支持用户额外授权（含到期与撤销）
- 身份无法验证、没有权限或权限无法确认时拒绝请求。Redis 读取异常时按数据库判定。
- 版本化 SQL 迁移（`io/fs` embed + `schema_migrations`），幂等可重复执行
- **权限缓存（§6）**：版本号 + 全局 epoch 两级失效、写前复核、singleflight 击穿防护；
  不使用 Redis 也可正常运行（默认 NoopCache），Redis 适配器开箱即用
- 授权变更审计（Audit 模块）、角色模板（Template 模块）、菜单（Menu 模块）、
  数据权限（DataScope 模块）、多租户隔离（Tenant 模块）按需启用
- 适配器：Gin 与 net/http（标准库零依赖），核心不绑定任何框架
- [历史设计文档](docs/go-rbac-design.md) 供理解设计取舍，当前行为见 [v1 接入约定](docs/upgrade-v1.md)

## 快速开始（Gin）

```bash
docker compose up -d   # 可选：本地起一个 MySQL 8
go get github.com/animacaeli/go-rbac@v1.0.0
```

```go
// 1. 声明业务权限（权限码格式：模块:操作，仅小写字母/数字/下划线/冒号）
permissions := registry.NewRegistry()
if err := permissions.Register(
    registry.New("user:list", "用户列表", "用户管理"),
    registry.New("order:export", "导出订单", "订单管理"),
); err != nil { return err }

// 2. 组装（New 无副作用：不迁移、不触库）
app, err := rbac.New(
    rbac.WithDB(db),                          // 必需，DSN 建议 parseTime=true&loc=UTC
    rbac.WithPermissionRegistry(permissions), // 可选
    // rbac.WithSubjectStatusChecker(...),    // 可选：账号状态检查
)
if err != nil { return err }
// 3. 可信初始化流程。生产服务集中迁移后只需调用 CheckSchema
if err := app.Migrate(ctx); err != nil { return err }
if _, err := app.SyncPermissions(ctx); err != nil { return err }

// 4. 超管种子（唯一入口：管理接口不可授予超管角色）
if err := app.SeedSuperAdmin(ctx, "10001"); err != nil { return err }

// 5. 路由只声明权限码
guard := ginadapter.New(app.Authorizer(), mySubjectResolver)
api.GET("/users", guard.Require("user:list"), userController.List)
api.GET("/orders/export", guard.Require("order:export"), orderController.Export)

// 6. 启动期交叉校验：拼写错误直接启动失败，而非运行时永远 403
return app.ValidatePermissionCodes(guard.DeclaredCodes()...)
```

业务项目只需要提供：用户认证、身份解析器（`core.SubjectResolver`）、权限声明、数据库。
完整可运行示例见 [examples/gin-basic](examples/gin-basic)。示例只在本机演示，使用请求头模拟身份。生产环境必须从认证结果取得主体 ID 和租户归属。

```bash
export RBAC_DSN='root:rootpass@tcp(127.0.0.1:3306)/go_rbac?parseTime=true&loc=UTC&charset=utf8mb4'
export RBAC_SUPER_ADMIN=10001
go run ./examples/gin-basic

curl -H 'X-Subject-ID: 10001' localhost:8080/api/whoami          # 超管
curl -H 'X-Subject-ID: 20001' localhost:8080/api/users           # 角色授权 → 200
curl -H 'X-Subject-ID: 20001' localhost:8080/api/orders/export   # 未持有 → 403
curl localhost:8080/api/users                                    # 未认证 → 401
```

## 管理接口

```go
// 角色管理（内置角色受保护：不可删除/禁用/经管理接口授予）
app.Roles().Create(ctx, operator, "ops", "运营专员", "描述")
app.Roles().SetStatus(ctx, operator, roleID, model.RoleStatusDisabled)
app.Roles().SetPermissions(ctx, operator, roleID, []string{"user:list", "order:export"})
app.Roles().Delete(ctx, operator, roleID) // 正在被使用的角色拒绝删除

// 用户角色
app.UserRoles().Assign(ctx, operator, "10001", roleID)
app.UserRoles().Revoke(ctx, operator, "10001", roleID)

// 用户额外授权（临时授权）：完整生命周期，撤销/过期记录保留可审计
expiry := time.Now().Add(24 * time.Hour)
app.Grants().Grant(ctx, operator, "10001", "order:export", &expiry, "临时项目需要")
app.Grants().Revoke(ctx, operator, "10001", "order:export")
```

批量查询可用 `UserRoles().ListSubjectsPage`、`ListRolesPage` 和
`Grants().ListPage`、`ListActivePage`。传入 `rbac.PageRequest{Limit: 100}`，
使用 `Items` 获取结果，只有 `HasMore` 为真时才按 `NextOffset` 继续查询。
默认页长 100，上限 1,000。旧的非分页列表最多返回 1,000 条。

**授权者持权约束（默认开启，§2.2）**：授权者必须持有拟授予的权限，超级管理员除外。
该约束阻止权限越权扩散，可用 `rbac.WithGrantorConstraint(false)` 关闭。

**超级管理员（§7.3）**：内置受保护角色（`super_admin`，`is_builtin=1`），仅能通过
`SeedSuperAdmin` 种子初始化；`HasPermission` 对超管恒真，`GetPermissions` 返回空集合，
前端应以 `IsSuperAdministrator` 单独判断。

## 运行模式

| 模式 | 实现 | 默认 | 适用 |
|---|---|---|---|
| **Simple** | NoopCache，每次鉴权回源数据库 | **是** | 小型项目、默认接入：零缓存一致性面，行为最直观 |
| **Cached** | 注入 Redis 等缓存后自动进入 | 否 | 有性能要求的生产环境：版本号 + epoch 两级失效等完整机制 |

默认 `rbac.New(rbac.WithDB(db), ...)` 即 Simple；`rbac.WithCache(rediscache.New(cli))` 后自动切换为 Cached——两种模式语义等价（§6 一致性边界除外），可随时升级。

## 权限缓存（§6）

不注入缓存时默认 NoopCache（每次回源数据库，行为正确只是慢）。注入 Redis 后获得
完整的一致性机制：

```go
import rediscache "github.com/animacaeli/go-rbac/cache/redis"
import "github.com/redis/go-redis/v9"

cli := redis.NewClient(&redis.Options{Addr: "127.0.0.1:6379"})
app, err := rbac.New(
    rbac.WithDB(db),
    rbac.WithCache(rediscache.New(cli)), // 可选：rbac.WithCacheTTL(10 * time.Minute)
)
```

### 版本号权威来源（数据库）

授权变更与权威版本号递增在**同一数据库事务**内提交（`rbac_counters` 表）。
Redis 中的 epoch / 主体版本只是该权威值的**缓存副本**：

- 计数器缺失或解析失败时，从数据库读取权威版本并用 SetIntMax 单调回填。
- 变更事务提交后同步缓存，失败时尝试删除副本。若删除也失败，旧缓存可能在
  条目有效期内继续被读取。返回的错误保留两次失败。严格撤权场景应使用主库直读。
- 缓存同步和审计投递分别尝试，调用方可用 errors.Is 分别判断提交后的失败。

失效边界（§6.3 冻结）：

| 变更操作 | 失效方式 | 粒度 |
|---|---|---|
| 用户角色变更 / 额外授权 / 撤销 / 到期 | 该主体 subject version | 精确 |
| 角色权限变更 / 角色禁用删除 | 该授权域 epoch | 该域冷启动 |
| 权限禁用/启用 / 权限同步 | **全局 epoch（跨全部租户）** | 全系统冷启动 |

角色级 epoch 失效意味着一次角色权限修改使整个授权域（单租户 = 全系统，多租户 = 该租户）权限缓存冷启动——**这是刻意的性能取舍而非正确性问题**：低频管理操作换取消除逐用户 fan-out 的部分成功窗口，对典型 DevOps 平台可接受。单域缓存规模使冷启动代价不可接受时再引入角色级版本号（设计文档 §6.3 触发条件）。

`rbac_permissions` 是**全局定义表**（不随租户隔离），因此权限禁用/启用与权限同步使用全局 epoch：平台管理员禁用某权限后，所有租户的旧生成键同时不可达。单租户 epoch 只能让本域失效，会让其它租户继续从缓存放行已禁用权限（第八轮审核 P0）。全局 epoch 参与生成键合成 `epoch + globalEpoch`，两者均单调不减，任一递增都会严格增大生成键。

已知边界：Redis 可读但不可写的窄窗口内（如只读副本），副本可能落后于
权威值直至 TTL；`ErrInvalidationFailedAfterCommit` 语义见下文重试分级。

机制要点（详见设计文档 §6）：

- **两级失效**：用户级版本号递增（授权变更精确失效）+ epoch 递增
  （角色级事件走授权域 epoch、权限表事件走全局 epoch）；生成键为
  `perm:v{(epoch+globalEpoch)<<32|version}`，旧数据只可能落在旧生成键下，
  新读者不可达
- **不变性（承重墙）**：权威版本号与授权变更在**同一数据库事务**内递增（原子）；
  Redis 副本只允许经 `SetIntMax` 单调前进，永不回退、永不相对递增
- **写前复核**：回填缓存前复核生成键未变，已变则丢弃结果重走流程
- **击穿防护**：singleflight 合并同主体并发回源
- **临时授权**：缓存 TTL 不超过最近一条授权到期时间，查询层始终校验 expires_at
- **故障语义**：Redis 无法读取时回源数据库。变更已提交但同步失败时返回
  ErrInvalidationFailedAfterCommit。状态变更重试即使状态相同也会同步当前权威版本。
  业务提交和缓存同步之间存在可见性窗口，跨缓存层不保证严格线性一致。
- 缓存副本无 TTL，生产建议使用 noeviction 或 volatile-*。权限条目有 TTL。

**缓存诊断**：`app.CacheDiagnostics(ctx, ac)` 返回运行模式、授权域 epoch /
全局 epoch / 版本计数器状态、当前生成键与权限条目存在性、本进程失效递增
尝试/失败计数——排障"为什么权限没失效"的第一现场。命中率/耗时经
`core.CountingMetrics` 注入采集。批量化读取（Redis `MGET`）由可选的
`cache.IntBatchReader` 接口提供，未实现时自动退回逐键读取。

身份标识语义（迁移 0004）：

- `subject_id` 按**二进制**比较（`utf8mb4_0900_bin`），大小写/重音敏感。身份是
  外部不透明标识，不继承数据库语言排序规则的等价关系；缓存键与权威计数器键
  保持原样，与库表比较规则一致。不同拼写是不同主体（旧版 ci 语义下会被合并）。
- `tenant_id` 是受限 ASCII slug（`[A-Za-z0-9_.-]`，保留名 `default`/`!global`），
  库表 ci 语义与缓存/计数器域统一按小写规范化（`Scope()` /
  `repository.TenantScope`）。
- 权限码由注册中心校验，只允许小写，无大小写歧义。

## 可选模块

```go
import (
    "github.com/animacaeli/go-rbac/modules/audit"
    "github.com/animacaeli/go-rbac/modules/template"
)

auditModule := audit.New()
tplModule := template.New(template.Define(
    "ops_lead", "运营主管", "用户与订单管理", "user:list", "order:export",
))
app, err := rbac.New(
    rbac.WithDB(db),
    rbac.WithPermissionRegistry(permissions),
    rbac.WithModules(auditModule, tplModule),
)
if err != nil { return err }
// 在可信初始化流程完成迁移与权限同步，并由管理入口校验权限后调用
role, err := tplModule.CreateFromTemplate(ctx, operator, "ops_lead", "ops_42", "运营主管-42")
if err != nil { return err }
logs, err := audit.NewQuery(auditModule).List(ctx, audit.Filter{Subject: role.Code})
```

模板创建与权限复制同事务提交。已有角色完全匹配时重复创建会返回原角色。
若角色发生变化，返回 `ErrRoleCodeExists` 并保留已有权限。需要覆盖时，
先单独授权、展示差异，再执行 `tplModule.ApplyToRole(ctx, operator, "ops_lead", role.ID)`。

未启用 Outbox 时，可选择以下审计失败策略。

| 策略 | 失败时的行为 |
|---|---|
| Strict（默认） | 操作返回 `ErrAuditFailedAfterCommit`。业务数据已提交，审计可能缺失。 |
| LogOnly | 仅记录错误日志，调用方不会收到审计投递失败提示。 |

### 事务投递与故障恢复（v0.7 起可选）

```go
auditMod := audit.New()
app, err := rbac.New(rbac.WithDB(db), rbac.WithModules(auditMod), rbac.WithOutbox())
if err != nil { return err }
if err := app.Migrate(ctx); err != nil { return err }

// 在应用管理的定时任务中执行，每次限制处理数量
processed, err := app.ProcessOutbox(ctx, 100)
if err != nil { slog.Error("RBAC 投递失败", "confirmed", processed, "err", err) }
```

`WithOutbox` 让核心角色、用户角色、额外授权、权限同步与状态变更，以及管理员
初始化，在变更事务内保存待投递的事件和缓存同步任务。任务入库失败时一起回滚。
提交后立即尝试投递，失败返回 `ErrOutboxPending`，并保留原始审计或失效错误。
此时业务写入已提交，只重试投递。菜单与数据范围模块的独立写入不产生这类事件。

- 库不启动后台任务。用无租户的可信任务上下文每隔几秒调用 `ProcessOutbox`，
  监控 `OutboxStatus` 的积压、最早创建时间、尝试次数。进程中断后租约最长 30 秒，
  已知失败按 1 到 64 秒退避。确认成功后删除任务。缓存补偿前仍可能读到旧权限。
- 允许多实例消费，按至少一次投递。内置审计按 `Event.ID` 去重，自定义消费者也必须去重。
  与 `WithLogOnly` 不可共用。`admin.seeded` 记录可信初始化调用，重复调用也会记录。
- 同一数据库的写入方和消费者要使用一致的身份模式、缓存配置和审计目标。切换前先暂停写入，
  等旧任务全部确认。若仍有其他通道的任务，`CheckSchema` 会拒绝启动。
- 启用前先迁移。审计迁移 `0002` 为旧日志保留空事件 ID，扩容详情字段并添加唯一索引。
  新增 `outbox/0001` 仅在显式开启时执行。大表请先在预发布环境评估 DDL 锁与空间。

### Menu（§2.7）/ DataScope（§2.8）

```go
menuM := menu.New()
ds := datascope.New()
app, _ := rbac.New(..., rbac.WithModules(audit.New(), menuM, ds))

// 声明菜单（幂等）：目录无权限关联=所有人可见；页面关联权限后需持有（OR 语义）
_ = menuM.Declare(ctx,
    menu.Item{Code: "biz", Name: "业务", Type: menu.TypeDirectory},
    menu.Item{Code: "biz_users", Parent: "biz", Name: "用户", Type: menu.TypePage,
        Path: "/users", Component: "UserList", Permissions: []string{"user:list"}},
)
tree, _ := menuM.ResolveVisibleMenus(ctx, ac) // 主体可见菜单树

// 数据范围：多角色取最宽；未配置默认 SELF（deny-by-default）；超管恒 ALL
_ = ds.SetRoleScope(ctx, operator, roleID, "order", datascope.ScopeDepartmentAndChildren)
scope, _ := ds.ResolveDataScope(ctx, ac, "order") // 业务自行应用到查询
_ = ds.RemoveRoleScope(ctx, roleID, "order")      // 清除（回落 SELF）
```

菜单与数据范围在多租户下的隔离语义：

- 菜单是**全局定义**（前端导航），可见性按主体在**当前租户**持有的权限解析
- 数据范围按租户隔离：`ResolveDataScope` 只聚合当前授权域的角色，`SetRoleScope`
  只允许改写本域角色（跨租户引用返回 NotFound）
- 受控菜单是 fail-closed 的：只要菜单存在任何权限关联（即使关联权限已被禁用/
  废弃），非超管就必须持有其中一条**启用**权限才可见；权限下线不会让菜单
  退化为全员可见
- `Declare` 在单事务内完成 upsert + 权限关联，父子环与自引用在声明期拒绝

前端隐藏菜单只是体验优化，后端必须独立鉴权（§2.7）。

### Multi-Tenant（§2.9）

```go
tenantMod := tenant.New() // 默认允许各租户独立编号
app, err := rbac.New(rbac.WithDB(db), rbac.WithModules(tenantMod))
if err != nil { return err }
if err := app.Migrate(ctx); err != nil { return err }
if err := tenantMod.SeedSuperAdminInTenant(ctx, "acme", "acme-admin"); err != nil { return err }

// 请求入口从可信上下文解析租户、主体，验证其关系
ctx = core.ContextWithTenant(ctx, tenantID)
```

多租户请求必须提供 `AuthorizationContext.TenantID`。角色、绑定和额外授权按租户隔离。
自 v0.6 起，默认忽略平台域的同名账号并拒绝平台种子。只有所有租户使用统一、
不可伪造的全局主体 ID 时，才能显式使用 `tenant.New(tenant.WithGlobalSubjectIDs())`，
并在可信初始化阶段调用 `app.SeedSuperAdmin(ctx, "platform-admin")`。
平台超管可管理所有租户，租户超管仅在本域有效。多租户下 `Permissions().SetStatus`
必须传入平台超管，`SyncPermissions` 与 `menu.Declare` 只在无租户的部署上下文执行。

`app.Migrate(ctx)` 在迁移后自动检查结构。集中迁移时，每个实例应在接流量前调用
`app.CheckSchema(ctx)`，任何错误都应阻止启动。共享 Redis 的不同数据库分别配置
`rbac.WithCacheNamespace("prod-a")`，格式与租户 ID 相同。多租户缓存按身份模式
自动隔离。切换版本、命名空间或身份模式时应停止旧实例、暂停写入，统一切换后恢复，
避免两套缓存同时服务。回切时使用新的命名空间，防止重用旧版本。

租户标识格式受结构性校验（`core.ValidTenantID` / `tenant.TenantOf`）：
长度 1..64、字符集 `[A-Za-z0-9_.-]`，且不得使用保留名 `default`（平台域）
与 `!global`（全局计数器域）。非法标识在校验入口即 fail closed——字符集
限制同时保护 `rbac:{scope}:subject:...` 键结构不被注入。

## 错误语义（§2.6）

| 情况 | HTTP 状态 |
|---|---|
| 未认证（身份解析失败） | 401 |
| 已认证但无权限 / 账号非活跃 | 403 |
| 鉴权服务异常（fail closed） | 503（默认，可定制） |
| 正常授权 | 继续执行 |

401 / 403 / 503 响应体可通过 `ginadapter.WithUnauthorizedHandler` 等注入定制。

## 数据库

- MySQL 8.0+ / InnoDB / `utf8mb4_0900_ai_ci`；`DATETIME(3)` + 应用层 UTC
- 六张核心表：`rbac_roles` / `rbac_permissions` / `rbac_user_roles` /
  `rbac_role_permissions` / `rbac_user_grants` / `rbac_counters`。版本记录由 `schema_migrations` 保存。
- 表前缀固定 `rbac_`；核心表初始无 tenant_id，启用 tenant 模块后由迁移 0001 加列并重建唯一键（§5.5），核心的授权域/缓存域自 Phase 1 起已按 scope 预留
- `app.Migrate(ctx)` 执行 Core → 扩展模块注册顺序的版本化迁移；生产环境建议在发布流程统一执行
- 迁移器在单连接上持有 MySQL `GET_LOCK`（多实例并发启动自动串行化），
  所有迁移 SQL 用 `information_schema` + 动态 DDL 实现可重入：部分失败后
  直接重跑即可，不需要手工清理

### 操作重试语义分级

收到 `ErrInvalidationFailedAfterCommit` 或 `ErrAuditFailedAfterCommit` 时，业务数据已提交。
先用 `errors.Is` 检查 `ErrOutboxPending`。有待确认任务时，只重试投递。未启用 Outbox 时按下表核对。

| 操作 | 处理建议 |
|---|---|
| SetPermissions / SetStatus / Assign / AssignBatch | 核对当前状态及后续变更后决定是否重试。重复设置相同状态可修复缓存版本。 |
| Grant | 重放会更新历史记录和审计条数，先核对有效期及现有授权。 |
| Revoke | 撤销额外授权时，`ErrGrantNotFound` 表示没有可撤销的记录。仍需检查返回错误是否含同步失败。 |
| Create / Delete | 按业务标识核对目标状态，避免重复创建或删除。 |

未启用 Outbox 时，审计失败需要独立处置，重复调用无法重建原始审计历史。启用时请仅补投原任务。

## 管理接口安全责任边界

管理服务校验操作人标识、租户、持权约束及内置角色保护，部分全局操作还会复核平台管理员身份。
所有入口（HTTP、任务、CLI）必须先校验调用者是否持有对应的 `rbac:*` 管理权限。

```go
api.POST("/admin/roles", guard.Require("rbac:role:create"), roleHandler.Create)
```

`SeedSuperAdmin` / `tenant.SeedSuperAdminInTenant` 同样不鉴权，只能用于可信
初始化流程（部署脚本/初始化 Job），绝不可暴露给业务请求。多租户下管理**读**
接口（`Get/List/...`）从 `ctx` 读取授权域：HTTP 适配器已把解析结果写入
request context，内部 Job 需自行 `core.ContextWithTenant`，缺失即 fail closed。

启用 tenant 模块后，管理服务的 `operator.TenantID` 是**必填**的：空租户会
静默落到平台域（误改平台角色/绑定），因此服务层直接返回 `ErrTenantRequired`；
单租户模式传入非空租户返回 `ErrTenantNotSupported`。这与 `Authorizer` 的
授权域校验语义一致，且防止计数器键被非法 scope 前缀污染。两者都只接受
`is_builtin=1` 的超管载体角色：库中存在同名非内置角色时直接报错，不会
静默把普通角色当成超管种子。

审计查询（`audit.NewQuery(...).List`）的租户边界：默认只能查询当前请求上下文
所属租户；`Filter.Tenant` 只能等于该租户，越界（含平台域 `""`）返回
`audit.ErrTenantScopeViolation`。平台管理员跨租户查询必须显式构造
`audit.NewQuery(m, audit.WithCrossTenantAccess(operator))`，并挂在已完成平台级授权的
管理端点上。多租户模式会再次核验平台身份，查询器须按请求构造。HTTP 适配器在解析
租户后已把槽位写入 request context，下游可直接使用。

**发布门禁**：`cache/redis` 的失效矩阵套件（14 行场景：角色/权限/用户禁用、
计数器淘汰与损坏、递增失败与恢复、临时授权到期、并发编辑、租户隔离、
超管边界）在真实 MySQL + 真实 Redis 上运行，CI 与 release 流水线均以此为门禁。

## 路线图

- [x] **Phase 1 核心 RBAC**：模型 / 迁移 / Registry + 同步 / 角色与授权管理服务 /
      授权服务（含超管）/ Gin 中间件 / 启动期校验 / 内置 `rbac:*` 权限码 / NoopCache
- [x] **Phase 2 缓存与管理能力**：Redis Adapter、版本号 + epoch 两级失效（写前复核、
      singleflight）、失效矩阵全覆盖测试、临时授权过期、角色模板、权限批量操作、
      Audit 模块（事件总线 + Strict/LogOnly 策略）、CountingMetrics、§9.4 性能基线
      （命中路径 P99 < 1ms、冷聚合 P99 < 50ms、1k 用户批量失效 < 100ms、
      500 权限幂等同步 < 2s，实测见 CI / `make bench`）
- [x] **Phase 3 高级模块**：Menu（OR 语义 + 可见树解析）、DataScope（四枚举取最宽、
      默认 SELF）、Multi-Tenant（§5.5 迁移契约测试 = 第一验收项：升级/全新双路径 +
      双租户隔离/跨租户拒绝/平台与租户超管边界/缓存域隔离）、net/http 适配器、
      CUSTOM 数据范围与 Outbox 评估（结论见 [docs/phase3-evaluation.md](docs/phase3-evaluation.md)，
      CUSTOM 仍延后，事务投递已在 v0.7 提供）
- [x] **Phase 4 稳定性与生态**：godoc 文档与示例、接入示例（basic / redis /
      tenant）、MySQL 8.0 + 8.4 LTS 兼容矩阵（[5.7 评估](docs/db-compatibility.md)）、并发授权与主从延迟边界测试、§9.3 安全
      套件（含 Redis 故障矩阵）、pkg.go.dev 定名查重（保留 go-rbac）、
      CHANGELOG 与 tag 触发的发布流水线

### 发布流程

版本记录在 [CHANGELOG.md](CHANGELOG.md)（Keep a Changelog 格式）。
发布 = 在 CHANGELOG 落定版本区段后打 tag：

```bash
git tag -a "$VERSION" -m "$VERSION"  # VERSION 为已通过 CI 的版本号，含 v 前缀
git push origin "refs/tags/$VERSION"
```

## 开发

常用命令见 `make help`。**集成测试会重建测试表并清空 Redis 测试库，请使用一次性 MySQL 和 Redis 实例。**

```bash
make check             # 本地提交前检查（与 CI 一致：gofmt / vet / golangci-lint / 单元测试）
make cover-integration # 单元 + 集成合并覆盖率（库代码口径）
make test-integration  # 集成测试（自动用 docker compose 拉起 MySQL 8，无需手动设 DSN）
make vuln              # govulncheck 漏洞检测
make cover             # 单元测试 + 覆盖率汇总
make mocks             # 重新生成测试替身（mockery v3 → test/mocks）
make hooks             # 安装 git hooks（首次 clone 后执行一次）
```

Git hooks（`make hooks` 安装）：

- **pre-commit**（秒级拦截）：暂存内容涉及 Go 代码时执行 gofmt 检查、
  `go mod tidy` 幂等检查、`go vet`
- **pre-push**（分钟级完整检查）：build / vet / golangci-lint / govulncheck /
  `go test -race`；未安装的工具自动跳过（CI 中强制执行）

CI（`.github/workflows/ci.yml`）：lint（golangci-lint）、单元测试矩阵
（最低支持版 + stable，含竞态检测与覆盖率）、集成测试矩阵（MySQL 8.0 +
8.4 LTS × Redis 7）、govulncheck 漏洞检测，push / PR 自动触发。
集成 job 中的 Redis 是**真实 Redis 7**：缓存失效矩阵/一致性套件、tenant
隔离套件（独立 DB 2）与 `RealRedisSuite`（Lua `SetIntMax`、MGET、故障语义）
都会实际使用 `RBAC_TEST_REDIS_ADDR`；CI 与发布工作流共用 `test/verify-integration.sh`。任何集成测试跳过或关键套件缺失都会阻止发布。

> 注：设计文档 §4.7 的内置权限码 `rbac:user:assign-role` 含连字符，与 §2.2/§2.3
> 冻结的权限码字符集（小写字母/数字/下划线/冒号）冲突，实现规范化为
> `rbac:user:assign_role`。

## License

[MIT](LICENSE)
