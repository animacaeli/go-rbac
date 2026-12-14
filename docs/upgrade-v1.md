# go-rbac v1.0.0 升级与生产接入

## 版本选择

```bash
go get github.com/animacaeli/go-rbac@v1.0.0
go mod tidy
go test -race ./...
```

模块路径保持不变。最低 Go 语言版本为 1.26，建议使用对应分支最新安全补丁。本次验证使用 Go 1.26.12、1.27.5、MySQL 8.0 与 8.4、Redis 7。数据库使用 InnoDB、utf8mb4，DSN 设置 `parseTime=true&loc=UTC`。未配置缓存时直接查询数据库。

v1 维护面包括 `rbac.New`、业务侧配置选项、授权与管理服务、业务实现的解析器和缓存接口、公开错误、内置模块接入及 HTTP 适配器。用带字段名的结构体字面量，用 `errors.Is` 判断返回错误。新增可选配置和方法属于兼容扩展。仓储、模块装配钩子、`internal/`、生成的测试替身、原始缓存键和迁移器内部实现只供库内部使用。不要在业务代码中直接写表或构造 Redis 键。

## 先按现有部署核对

| 当前使用方式 | 升级前要做的事 |
|---|---|
| 单租户 | 保留空的 `TenantID`。所有管理写操作传入真实的非空操作者。给定时任务分配可追踪的服务身份。 |
| 多租户，主体 ID 只在本租户唯一 | 使用 `tenant.New()`。已有平台绑定在租户内不再生效。按需通过可信初始化任务创建各租户的管理员。 |
| 多租户，共用统一身份系统 | 确认每个主体 ID 在所有租户中都代表同一身份且永不复用，核对存量平台绑定后再选用 `tenant.New(tenant.WithGlobalSubjectIDs())`。 |
| 跨租户审计 | 按请求构造 `audit.NewQuery(m, audit.WithCrossTenantAccess(operator))`。调用方先授权。多租户模式还会核对请求租户和平台管理员身份。 |
| 角色模板 | `CreateFromTemplate` 只创建或返回完整匹配的角色。现有角色不同会返回 `ErrRoleCodeExists`。独立授权、展示将新增和移除的权限后，才调用 `ApplyToRole` 替换。 |
| Redis | 为各独立数据库设置不同的 `WithCacheNamespace`。同一数据库的全部实例保持命名空间、身份模式、缓存配置一致。多租户键新增身份模式前缀。 |
| 审计 | 执行 `audit/0002` 迁移。原记录的 `event_id` 为空，新事件使用随机事件 ID。不要依赖 ID 的格式或字典顺序。 |
| 需要故障补偿 | 开启 `WithOutbox()`、严格审计或幂等事件消费者，执行 `outbox/0001` 并部署处理任务。保留默认配置时没有补投队列。 |

## 升级步骤

1. 在独立环境恢复备份，记录角色、用户绑定、授权、审计数量和关键授权样本。保存旧版本、配置和可恢复的数据库备份。审核表结构变更对锁与存储空间的影响。
2. 暂停授权写入。若正在使用 Outbox，使用原配置处理至 `OutboxStatus(ctx).Pending == 0`。切换租户结构、身份策略或缓存键空间前，先停止旧版本服务，防止两个版本分别使用旧缓存。
3. 由发布任务按目标配置调用一次 `app.Migrate(ctx)`。可以直接从 v0.5.0 迁移，已应用的迁移会跳过。迁移完成后会自动调用 `CheckSchema`。MySQL DDL 会隐式提交，错误后先检查具体状态与原因，再重跑迁移。
4. 使用完整的业务权限注册表运行 `SyncPermissions`。未声明的权限可能被标记为废弃。平台种子、权限同步、全局菜单声明仅在无租户的可信初始化任务中调用，不挂到业务路由。启用多租户时，老数据留在空域，需要业务方确认归属后再分配到具体租户。
5. 所有服务实例在接收流量前调用 `app.CheckSchema(ctx)`，再用 `ValidatePermissionCodes` 核对路由。任一步失败即停止启动。结构检查会核对迁移记录、租户模式和关键索引，无法验证外部身份系统是否真正全局唯一，也无法判断两个独立数据库是否误用了同一个 Redis 命名空间。
6. 按下方清单验证，恢复流量后观察错误、同步失败与队列积压。新旧配置使用独立的缓存命名空间，避免继承历史缓存和无过期时间的版本副本。

## 身份与权限

请求的主体、租户和两者的归属关系必须由认证系统验证。示例程序默认只监听本机地址，其中的身份请求头只供本机演示。HTTP、CLI、任务入口都需要自行校验管理权限。服务层的内置角色保护、持权检查、平台身份检查不能代替入口授权。

启用租户时，写入使用 `operator.TenantID`，查询使用 `core.ContextWithTenant(ctx, id)`。两者必须来自同一可信来源。空租户不能用于普通管理查询。主体 ID 区分大小写，租户名只接受受限 ASCII，大小写归一。租户管理员无法修改全局权限状态，也不能读取其他租户的审计记录。平台管理员在全局身份模式下可在任意租户生效。

## 故障与操作

| 观察到的结果 | 处理方式 |
|---|---|
| `ErrSchemaMismatch` | 保持实例未就绪，核对数据库、模块、索引和旧通道任务。处理前不要手工删除迁移记录。 |
| `ErrOutboxPending` | 业务已提交，投递未确认。只重试处理任务，避免重放业务变更。 |
| `ErrInvalidationFailedAfterCommit` | 区分缓存故障和数据库故障，检查 `CacheDiagnostics`。缓存不可写且旧值仍可读时，在补偿前可能使用旧权限。严格撤权场景优先使用 Simple 模式和主库读取。 |
| `ErrAuditFailedAfterCommit` | 使用 Outbox 时按原事件 ID 补投。未启用时核对业务状态和外部操作记录，重复调用会生成新事件。 |
| `ErrCounterOverflow` | 停止依赖异常版本的判定，检查权威计数器。不要只重置 Redis 或复用旧缓存空间。 |

Outbox 以至少一次方式投递，涵盖核心角色、绑定、额外授权、权限同步与状态、管理员初始化。菜单与数据范围模块的独立操作不在该范围内。业务进程或独立任务使用无租户上下文定期调用 `ProcessOutbox(ctx, 100)`，检查返回错误，跟踪 `Pending`、`Ready`、`Oldest` 和 `MaxAttempts`，对持续积压告警。不要将任务内容直接写入业务日志。任务载荷可能包含身份与授权详情，按审计数据保护数据库访问和备份。

```go
func processRBAC(ctx context.Context, app *rbac.App, logger *slog.Logger) {
    ticker := time.NewTicker(2 * time.Second)
    defer ticker.Stop()
    for {
        select {
        case <-ctx.Done():
            return
        case <-ticker.C:
            batch, cancel := context.WithTimeout(ctx, 20*time.Second)
            n, err := app.ProcessOutbox(batch, 100)
            cancel()
            if err != nil {
                logger.Error("RBAC 补投未完成", "confirmed", n, "err", err)
            }
        }
    }
}
```

## 验收与回退

- 验证原有授权仍可使用，撤销后拒绝访问，过期授权不会继续放行。核对新旧审计记录和事件 ID。
- 验证不同租户下的同名主体互不继承。确认普通租户管理员无法更改全局状态，平台绑定只在指定模式生效。
- 验证缓存故障、审计故障和进程重启。恢复后队列应排空，同一事件 ID 只能有一条内置审计记录。
- 回退时暂停写入并先处理待投递任务。核对旧应用与现有表结构是否兼容。已做租户迁移的数据库禁止切回单租户仓储。必要时恢复升级前的备份并核对增量变更，使用全新的缓存命名空间。仅替换二进制文件无法撤销 DDL。

开发和发布验证使用一次性实例。集成测试会重建测试表和清空 Redis 测试库。设置专用的 `RBAC_TEST_MYSQL_DSN` 和 `RBAC_TEST_REDIS_ADDR` 后，运行 `bash test/verify-integration.sh`。脚本要求真实 Redis、迁移、租户、授权和安全套件全部运行，跳过任意集成测试会失败。
