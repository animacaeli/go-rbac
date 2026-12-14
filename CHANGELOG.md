# Changelog

本项目的所有显著变更记录在此。
格式遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，
版本遵循 [语义化版本](https://semver.org/lang/zh-CN/)。从 v1.0.0 开始，业务接入的稳定接口在同一主版本内保持兼容。

## [Unreleased]

（无）

## [1.0.0] - 2026-12-15

首个稳定版本。Go 模块路径保持为 `github.com/animacaeli/go-rbac`。升级前请阅读 [v1 升级与生产接入](https://github.com/animacaeli/go-rbac/blob/v1.0.0/docs/upgrade-v1.md)。

### 主要变化

- 角色模板创建和权限复制同事务提交。创建失败不会遗留空角色。重复创建时，若角色已变化，返回 `ErrRoleCodeExists`。独立授权后可用 `ApplyToRole` 明确替换权限。
- 新增角色成员、主体角色和额外授权分页接口。使用 `PageRequest`、`HasMore` 和 `NextOffset` 读取超过 1,000 条的列表。
- 管理写入要求非空、长度合法的操作者标识。多租户读操作拒绝空域和无效租户。示例服务默认只监听本机。
- CI 和发版均验证 MySQL 8.0、8.4 与 Redis 7，集成测试跳过或关键套件缺失会阻止发布。

### 从 v0.5.x 升级

- 多租户默认隔离主体。仅统一身份系统可启用 `tenant.WithGlobalSubjectIDs()`。跨租户审计需提供经认证的平台操作人。
- 先执行迁移，启动时运行 `CheckSchema`。审计模块增加唯一事件 ID。使用 Redis 时按数据库隔离缓存命名空间，避免新旧实例混用缓存。
- 默认保留直接查询数据库的 Simple 模式。可选 `WithOutbox()` 为审计和缓存同步提供事务补偿，需要另行安排 `ProcessOutbox` 任务。
- 已覆盖从 v0.5.0 升级、重复迁移、并发编辑、停用后撤销、投递失败与重启恢复。v0.7.0 用户本次无需额外 DDL。

```bash
go get github.com/animacaeli/go-rbac@v1.0.0
```

## [0.7.0] - 2026-12-15

- 可选 `rbac.WithOutbox()` 同事务保存授权变更、审计事件与缓存同步任务。新增 `ProcessOutbox` 和 `OutboxStatus`，支持多实例补投与积压监控。
- 投递失败时通过 `errors.Is(err, rbac.ErrOutboxPending)` 识别已提交的写入。定时处理任务即可，避免重复执行授权操作。
- 升级前执行迁移。审计模块增加可空的唯一事件 ID 并扩大详情字段。启用 Outbox 还需要新表、严格审计或幂等事件消费者和定时处理任务。
- 批量分配角色按 250 个主体分块写入，仅新关联递增版本，保持整批原子性。Simple 模式和无需缓存写回的回源跳过到期时间查询。
- 新增回滚、重启补投、并发消费、失败恢复去重、租户隔离与多批次写入测试。

## [0.6.0] - 2026-12-15

- 多租户默认按租户隔离身份。跨租户平台管理员需要统一的主体 ID 和显式的 `tenant.WithGlobalSubjectIDs()`。
- 限制全局权限状态变更和跨租户审计查询。多租户跨域查询请使用 `audit.WithCrossTenantAccess(operator)`。
- 平台管理员初始化时同步全局版本。租户缓存键按身份模式隔离，新增 `rbac.WithCacheNamespace`。
- 新增 `App.CheckSchema` 检查迁移、身份列与唯一索引。Migrate 自动执行，集中迁移的服务应在启动时显式调用。
- 升级请先阅读 README 多租户章节，避免新旧缓存同时服务。本次不新增 DDL。

## [0.5.1] - 2026-12-15

- 并发编辑、分配和删除角色时锁定角色行，避免整体替换产生意外的权限并集。
- 支持回收已停用或已废弃权限的历史授权，修复同一租户大小写不同导致的错误拒绝。
- 相同状态重试会重新同步版本。同步错误和审计错误分别保留，可通过 errors.Is 判断。
- 缓存回源按生成版本合并，写回时重新计算剩余有效期。共享查询最长执行 10 秒。
- 菜单声明使用同一个事务连接。修正三项性能基准，Simple 模式跳过无意义的缓存同步。
- 更新 Go 依赖，建议使用 Go 1.26.12 或 1.27.5 及各自分支更新的修复版本重新构建。
- 此版本无新增数据库迁移。提交后同步和审计仍存在失败窗口，需要持续监控。

## [0.5.0] - 2026-11-09

汇总 v0.4.0 之后的第八至第十轮复审修复（含此前未发布的第三/五/六/七轮收尾）。
核心变化：缓存一致性协议升级为「主体版本 + 授权域 epoch + 全局 epoch」，
身份标识改为二进制比较，多租户隔离与失效链路全面补齐。

**升级注意（pre-1.0 行为变更）**：

- 执行 `app.Migrate`：新增 0003/0004（计数器键列宽与二进制、`subject_id`
  二进制排序规则、授权到期索引）。
- `subject_id` 大小写/重音敏感（不再被数据库 ci 规则合并）；升级后缓存与
  计数器冷启动一次，业务侧建议统一身份大小写。
- 启用 tenant 后管理写接口必须提供 `operator.TenantID`；单租户模式拒绝
  非空租户。
- 审计查询默认只能访问当前租户；跨租户/平台域需显式
  `audit.NewQuery(m, audit.WithCrossTenantAccess())`。
- `datascope.RemoveRoleScope` 参数顺序改为 `(ctx, roleID, resource)`；
  `UserRoleRepo` 新增批量方法、移除 `CountersRepo.Bump`。
- 计数器越界（主体版本 ≥ 2^32、epoch+全局 epoch > 2^31-1）返回
  `ErrCounterOverflow`（fail closed）。

### Security

- Gin 拒绝路径未 `Abort`：自定义 401/403/503 处理器只写响应时，受保护的业务
  handler 仍会执行（fail open）。
- 多租户：角色禁用/删除缺 epoch 同事务递增；权限表（全局定义）失效只作用于
  单租户，其它租户继续从缓存放行已禁用权限。
- DataScope 未按租户隔离（可跨租户读取/改写数据范围）。
- 审计查询可被显式 `Filter.Tenant` 越界到其它租户。
- 菜单关联权限被禁用/废弃后退化为全员可见。

（按轮次的详细修复见下。）

### Fixed（第十轮复审）

- **计数器求和溢出（P2）**：`validateCounters` 原先先做 `epoch+globalEpoch`
  再比较上限，MaxInt64 附近会溢出为负数从而绕过检查。改为先校验负数与
  单项上限，再用 `epoch > maxEpochSum-globalEpoch` 做安全求和；新增
  MaxInt64+1 / maxEpochSum+0 / maxEpochSum+1 / MaxInt64+MaxInt64 用例。
- **真实 Redis 集成覆盖（P2）**：新增 `RealRedisSuite`（`RBAC_TEST_REDIS_ADDR`
  门控），在真实 Redis 7 上验证 `SetIntMax` Lua（2^53/int64 上限、损坏值
  自愈、并发乱序收敛到最大值）、`GetInts` MGET（缺失/零值/损坏）与连接
  故障语义（所有原语返回错误、不 panic）。tenant 隔离套件在提供地址时
  改用真实 Redis（独立 DB 2，避免与 cache/redis 的 DB 0 并行互清），
  未提供时保留 miniredis 本地回退。
- **CI 门禁**：新增 "Real Redis primitives" 步骤，真实 Redis 套件被跳过时
  构建失败，避免"启动了 Redis 服务却没有测试它"。


### Fixed（第九轮复审）

- **审计查询租户边界（P1-01）**：默认查询器只允许当前请求上下文的租户；
  `Filter.Tenant` 越界（含平台域空串）返回 `audit.ErrTenantScopeViolation`。
  跨租户/平台域查询必须显式使用 `audit.NewQuery(m, audit.WithCrossTenantAccess())`，
  挂在已完成平台级授权的管理端点。库不再信任调用方随意传入的租户参数。
- **租户超管种子校验（P1-02）**：`SeedSuperAdminInTenant` 在任何数据库操作前
  调用 `TenantOf`（长度/字符集/保留名 `default`、`!global`），非法标识不再
  进入写库流程。
- **身份标识二进制比较（P1-03，含迁移 0003/0004）**：`subject_id` 不再继承
  `utf8mb4_0900_ai_ci` 的等价关系（忽略大小写/重音），改为
  `utf8mb4_0900_bin`；`rbac_counters.k` 同步改为二进制（迁移 0003 在加宽
  列宽时一并保持二进制，避免迁移重跑时回退到 ai_ci 撞主键）。缓存/计数器键
  不再做主体大小写折叠——身份是外部不透明标识，避免"数据库认为相等、
  Redis 键不同"导致的撤销不完整。**行为变更**：大小写/重音不同的 subject
  现在是不同主体；升级后缓存与计数器冷启动一次。
- **生成键数值边界（P2-01）**：主体版本必须 < 2^32、epoch+全局 epoch
  <= 2^31-1；越界返回 `ErrCounterOverflow`（fail closed），不产生截断/溢出
  后的潜在碰撞。Redis `SetIntMax` 的 Lua 改为十进制字符串精确比较（原
  `tonumber` 在 2^53 以上失真），并拒绝负数写入；新增 2^53/int64 边界测试。
- **`audit.NewQuery(nil)`（P2-02）**：先判空再访问 `m.db`，未注册/空模块
  返回可在 `List` 阶段报错的 Query，而不是构造期 panic。
- **文档版本漂移（P2-03）**：README 与根包注释统一引用 v0.4.0-design；
  设计文档 Phase 3/4 任务与状态表不再把已实现功能标为待实现；补充
  `utf8mb4_0900_bin` 的 MySQL 兼容性说明。

### API 调整（pre-1.0，补充）

- `audit.NewQuery` 新增可变选项 `audit.WithCrossTenantAccess()`；新增
  `audit.ErrTenantScopeViolation`。`Filter.Tenant` 默认只能等于 ctx 租户。
- 根包新增 `ErrCounterOverflow` 别名。
- 迁移 0003/0004（`rbac_counters.k` 列宽与二进制；`rbac_user_roles.subject_id` /
  `rbac_user_grants.subject_id` 改为 `utf8mb4_0900_bin`）。


### Fixed（第八轮外部审核）

安全/一致性（均已用真实 MySQL + Redis 复现并补回归测试）：

- **Gin 适配器在自定义错误处理器下 fail open**：`resolve` / `finish` 只写响应
  不 `Abort`，而 Gin 的 `Next()` 循环仅由 `Abort` 中断——自定义 handler（如
  `c.Status(403)`）会让受保护的业务处理器继续执行。现在 Guard 在调用任何
  响应处理器前统一 `Abort`，并在文档与测试中固化该契约
- **多租户禁用角色不失效**：tenant 仓储的 `SetStatus` / `DeleteWithAssociations`
  缺少 epoch 同事务递增，`SyncEpoch` 只是复制未变化的权威值——禁用角色后旧
  权限仍从缓存放行至 TTL。已补齐同事务递增并新增租户套件回归
- **权限表失效只作用于单租户**：`rbac_permissions` 是全局定义表，权限禁用/
  启用与 `SyncPermissions` 原先只递增 operator 所在域的 epoch，其它租户继续
  放行已禁用权限。新增**全局 epoch**（保留 scope `!global`，参与生成键合成
  `(epoch+globalEpoch)<<32|version`）与 `SyncGlobalEpoch`，权限表写路径改为
  同事务递增全局 epoch
- **DataScope 未做租户隔离**：`ResolveDataScope` 的 JOIN 没有租户条件（同一
  subject_id 跨租户时会取到别家的最宽范围）；`SetRoleScope` / `RoleScopes` /
  `RemoveRoleScope` 按全局 role_id 操作，可跨租户改写。三处全部按授权域过滤，
  `RemoveRoleScope` 参数顺序调整为 `(ctx, roleID, resource)`
- **菜单可见性 fail open**：关联权限被禁用/废弃后，联表丢行导致"曾受控"菜单
  退化为全员可见。改为按"关联总数（含禁用）> 0 即受控、须持有至少一条启用
  关联权限"，并对禁用父菜单的整棵子树做剔除

正确性/健壮性：

- 迁移器在单连接上使用 `GET_LOCK` 串行化（多实例并发启动安全）；tenant 迁移
  与新增 core 迁移改为 `information_schema` + 动态 DDL 的幂等实现，部分失败
  后直接重跑即可（此前会永久卡在 1060 duplicate column）
- 新增 core 迁移 0003：`rbac_counters.k` 191 → 255（长租户 + 长主体的主体版本
  键可达 209 字符，原列宽会 1406 回滚整个授权变更）；新增授权到期覆盖索引
  `idx_subject_expires`
- 仓储"记录不存在"只翻译 `gorm.ErrRecordNotFound`：数据库故障/超时不再被
  伪装成 404；`UpdateProfile` / `SetStatus` 的 0 行更新会复核存在性
- 角色删除的"未被使用"复核移入事务（返回 `ErrRoleInUse`），消除服务层
  先查后删的 TOCTOU；`rbac_role_data_scopes` 之外的关联清理保持原语义
- `AssignBatch` / `AssignRoleToSubjects` 改为仓储层单事务（全成或全败），
  版本递增与写入同事务；`Assign` 用 `RowsAffected` 而非 `LastInsertId` 判断新建
- 审计查询在 ctx 携带租户槽位时强制按 `tenant_id` 过滤；`NewQuery` 在模块未
  注册时返回错误而非 nil panic；Offset 负数归零
- `singleflight` 改为 `DoChan` + `context.WithoutCancel`：首个调用者的取消不再
  拖垮所有等待者，调用方仍可自行放弃
- `SyncPermissions` 的审计事件不再静默丢弃（Strict 传播 `ErrAuditFailedAfterCommit`），
  并按 ctx 注入租户
- 超管种子仅接受 `is_builtin=1` 载体角色；`RoleService.Create` 拒绝保留 code
  `super_admin`；tenant 种子改走租户仓储（版本递增同事务）并同步缓存副本
- 权限码大小写冲突检测：库表排序规则大小写不敏感而匹配是精确的，冲突数据
  会让 `SyncPermissions` 陷入"插入被吞 + 永久废弃"死循环，现在显式报错
- 租户标识结构性校验：长度 1..64、字符集 `[A-Za-z0-9_.-]`、保留名
  `default` / `!global` 不可用（防止缓存/计数器键注入与跨域共享）
- 管理服务在启用 tenant 后强制要求 `operator.TenantID`（空租户会静默写入
  平台域）；单租户模式拒绝非空租户，与 Authorizer 语义对齐
- Redis 批量计数器读（MGET）在 Cluster 跨 slot 失败时自动退回逐键读取，
  避免 Cached 模式在 Cluster 部署下退化为每次鉴权 3 次数据库读
- 缓存/计数器键对 `subject_id` 与 `tenant_id` 做小写规范化：库表排序规则
  大小写不敏感，旧的"两种拼写各自持有版本副本"会让只同步一种拼写的撤销
  在另一种拼写下陈旧到 TTL（矩阵新增第 14 行回归）
- 迁移锁按数据库名隔离（MySQL GET_LOCK 为服务器级，同实例多库不再互相阻塞）
- 列表查询硬上限、`CountersRepo.Bump` 死代码清理（计数器表/Redis 计数器的
  无 TTL 与增长属已知边界：删除计数器会让旧生成键复活，需 tombstone/保留期
  设计，见 README）

### API 调整（pre-1.0）

- `UserRoleRepo` 新增 `AssignMany` / `AssignRoleToSubjects`；移除未使用的
  `CountersRepo.Bump`
- `datascope.RemoveRoleScope` 参数顺序改为 `(ctx, roleID, resource)`
- 新增公开接口 `cache.IntBatchReader`（可选，Redis 适配器实现 MGET 批量读）
- 根包补齐 `ErrTenantRequired` / `ErrInvalidTenantID` /
  `ErrInvalidationFailedAfterCommit` / `ErrAuditFailedAfterCommit` 别名
- 新增 `App.TenancyEnabled` / `App.SyncSubjectVersion`（扩展模块用）
- `CacheDiagnostics` 增加全局 epoch 字段


### Changed（Breaking，DB 权威版本号——外部审核第三轮 P0）

- **版本号权威来源从 Redis 迁移到数据库**（`rbac_counters` 表，迁移 0002）：
  授权变更与版本递增在同一事务提交；Redis 计数器降级为权威值的缓存副本
  （丢失/损坏 → DB 回填真实值，不存在重置碰撞；同步失败 → 删副本回退 DB，
  正确性不受影响）。**提交后失效失败不再产生旧权限放行窗口**——
  副本落后只影响缓存命中率，不影响正确性
- `PermissionCache` 接口：新增 `SetInt`，移除 `InitCounter`/`DeleteByPattern`
  （基线清洗协议随 DB 权威化整体删除）
- **角色级变更改用 epoch 原子失效**（P0-2）：权限分配/角色禁用/删除/权限
  禁用/同步一次递增全域 epoch，消除逐用户 fan-out 的部分成功窗口
  （1k 用户批量失效不再是热点，全域冷启动一次可接受）
- `Event` 增加 `ID`（幂等消费去重用）；`ErrInvalidationFailedAfterCommit` /
  `ErrAuditFailedAfterCommit` 文案去除"safe to retry"绝对承诺，
  README 增加按操作分级的重试语义表
- 审计策略语义澄清：Strict ≠ 事务性审计（README 对照表）

### Added

- 矩阵门禁第 13 行：双实例共享 DB/Redis 的并发计数器恢复（P1-1）——
  从 DB 权威值收敛、无陈旧命中（真实 MySQL + Redis，3 遍稳定）

### Fixed（外部评审第七轮 P1-01）

- **内置角色绑定可经 Revoke 撤销**（§7.3 安全承诺破口）：Assign 有
  `role.IsBuiltin` 保护但 Revoke 没有——超管角色绑定可被移除。
  已补齐：Revoke 前查角色，内置即返回 `ErrBuiltinRoleProtected`
  （未来任何新内置角色自动获得一致保护，非仅超管）。测试覆盖四场景：
  普通角色正常撤销 / 超管撤销被拒 / 不存在角色 `ErrRoleNotFound` /
  跨租户域过滤不可见即拒；集成级验证撤销被拒后超管身份不受影响

### Fixed（外部评审第六轮）

- **P0 三项主张核实结果：均不成立**（当前 HEAD `562d42d` 编译/vet 通过，
  方法名已全量更名 Sync*，Redis 适配器已实现 SetIntMax Lua 脚本）——
  评审者看的是第五轮修复前的旧快照
- **§4 采纳**：`recoverCountersFromDB` 的"先删再写"两步竞态（删除与回填
  之间的并发同步可看到空键）——已删除 Delete 前置步骤，Lua 的
  `tonumber(cur)` 解析失败分支本身就是原子的损坏值替换；新增专项测试
  `TestSetIntMax_CorruptValue_AtomicSelfHeal`（损坏键上的并发写入收敛到
  最大真值）
- **§6 采纳**：README 残留"提交后才递增"旧措辞已更正为"同事务递增"；
  设计文档 §6 开头新增组件职责表（MySQL 权威 / Redis 单调副本 /
  SyncSubjectVersion / SyncEpoch / SetIntMax 六行）
- **§5 核实**：七操作同事务验证通过（grep 证据：base 10 处 +
  tenant 4 处 BumpCounterTx 全部在 `tx` 闭包内）

### Fixed（第六轮自审）

- **Simple 模式查询放大**：DB 权威协议落地后，NoopCache 的 GetInt 恒返回
  "缺失"（ok=false），导致 Simple 模式每次鉴权触发 2 次权威计数器恢复 +
  2 次写回复核兜底 = **+4 次 DB 查询**（8 次 vs 原有 4 次）。Simple 模式的
  性能契约是"仅原有聚合查询"——现 NoopCache 短路整个计数器协议直接回源，
  回归测试断言 Simple 模式零计数器查询

### Docs（外部审核第五轮第三、四条）

- **设计文档 §6 整体重写**（v0.3.0-design → v0.4.0-design）：旧版仍描述
  "事务提交后 Redis 递增 / INCR / SETNX 基线"协议，与数据库权威实现不符。
  新 §6：权威计数器同事务递增、Redis 忠实副本（SetIntMax 单调写唯一原语）、
  禁止模式表（INCR / 无条件 SET / SETNX 0 及各自造成的真实缺陷）、
  失效边界表（用户级 subject version / 角色级全域 epoch + 性能取舍声明）、
  故障语义与一致性边界按权威协议重述
- README 失效边界表明确化（含全域冷启动的取舍声明）
- 审计事务性 Outbox 方案定稿（docs/phase3-evaluation.md 新增第三节）：
  业务变更与 Outbox 事件同事务提交 + Worker 投递 + Event.ID 幂等消费；
  P1 优先级，不阻塞缓存一致性

### Fixed（外部审核第五轮 P0）

- **副本同步弃用 INCR，改用权威真值 + `SetIntMax` 单调写回（P0-1）**：
  旧实现的并发窗口——操作 A 的 INCR 失败并删副本后，操作 B 的
  INCR-from-missing 从 1 重建副本，与权威值产生持久偏差，且读者看到
  "在场且合法"的计数器不会触发恢复，可能命中旧生成键。新语义：提交后
  读 `rbac_counters` 真值，以 Lua 原子单调写同步（仅当前值缺失/损坏/
  更小时写入，永不回退）；任一步失败删副本回退 DB。
  `PermissionCache` 接口移除 `Incr`/`SetInt`，新增 `SetIntMax`（Breaking）
- **恢复路径同样使用 `SetIntMax`（P0-2）**：恢复与更新同步乱序并发时
  副本只会前进——适配器单测直接复现 [10,11,9,12,8] 乱序并发收敛到 12
  （真实 Lua 语义）；矩阵行 7/8 重写为偏差场景（副本删除后恢复=真值
  而非 1；恢复×再变更 epoch 单调前进）

### Fixed（第三轮自审）

- `IncrEpoch` 重建碰撞洞（第三轮审核发现）：epoch 键被淘汰后经**失效路径**
  （而非读路径）重建时，INCR-from-missing 得 1 与历史 epoch=1 时代的
  (1, vN) 生成键碰撞且读者信任在场计数器——修复为先 SETNX 探测、
  新建即全域清洗再递增（读路径的重建清洗无法覆盖此入口）；
  回归测试覆盖新建清洗与在场不清洗两分支

### Security（外部审核问题 1，P0）

- **Redis 计数器丢失/损坏不再导致旧权限复活**：三层修复——
  1. `GetInt` 值损坏改为返回错误（缓存状态不可信），不再静默当作 0
  2. 基线协议：计数器缺失（首写或被 allkeys-* 淘汰）→ 旁路缓存读写；
     flight 内 `InitCounter`（SETNX 0）重建基线，**若为新建（键曾丢失）
     先以 `DeleteByPattern` 清洗全域/该主体权限条目**，使重建值不可能
     命中历史生成键（重建到任何固定值都与历史碰撞——清洗后命名空间从零开始）
  3. 失效自愈：`IncrSubjectVersion` 递增后删除新生成键旧条目
- 已知残余窗口：SETNX 与清洗完成之间（毫秒级）的理论陈旧读；运维第一道
  防线为 `noeviction`/`volatile-*` 淘汰策略（计数器是唯一无 TTL 键族），README 已文档化
- 端到端回归：epoch 键淘汰 + 陈旧条目存活 → 必须读库真相（真实 Redis 验证）

### Added（外部审核问题 2/3/四/五）

- `ErrInvalidationFailedAfterCommit` / `ErrAuditFailedAfterCommit` 哨兵：
  数据库已提交、缓存失效/审计写入失败时明确标记；各管理操作幂等，
  **重试同一操作安全**（重试成功即补做失效）——半成功状态从"含糊报错"
  变为"可操作恢复"
- **缓存诊断**：`app.CacheDiagnostics(ctx, ac)`——运行模式（simple/cached）、
  epoch/版本计数器状态、当前生成键与权限条目存在性、失效递增尝试/失败计数；
  README 新增"运行模式"（Simple 默认 / Cached 可选）与排障指引
- **失效矩阵发布门禁**（12 行）：角色/权限/用户禁用、计数器淘汰与损坏、
  递增失败哨兵与重试、Redis 恢复收敛、临时授权到期、并发角色编辑一致性、
  租户隔离与超管边界——真实 MySQL + 真实 Redis，CI 与 release 均运行
- 模块依赖解析：`Module.Dependencies()` + 拓扑排序（存在性/循环/重名/nil
  检查），注册顺序不再需要人工保证
- 配置校验：`ErrInvalidOption`（nil 注册中心 / 负 TTL / 非法模块），配置错误
  转为明确错误而非运行时 panic
- 租户专项：管理面（List/SetPermissions/Grants）按域过滤的直传 ID 越域测试
- 安全文档：全部管理服务 godoc 增加 Security 注（不鉴权 operator）；
  种子入口标注"仅限可信初始化流程"

### Changed（Breaking，pre-1.0 收口）

- `cache.PermissionCache` 接口扩展：新增 `InitCounter`（返回是否新建）与
  `DeleteByPattern`——基线恢复协议所需。**自定义缓存实现需补齐这两个方法**
  （内置 NoopCache / Redis 适配器已实现）
- `repository/` 迁移至 `internal/repository/`：以 Go 语言机制强制 §3.4
  "Repository 接口 v1 保持内部"的冻结决策（外部无法导入实现）；
  `App.PermissionsRepository` / `App.ReplaceRepositories` 保留导出，
  仅供库内模块（modules/*）装配使用
- `registry.Sync` 重构为 `registry.Diff`（纯函数，返回 `SyncPlan` 差量计划）+
  仓储 `ApplySync` 应用：registry 不再依赖存储接口，依赖方向修正为
  repository → registry；Diff 可纯函数表驱动测试
- 删除 `middleware/` 骨架包：适配器自包含规则（§3.3 逃生舱）使其永远没有
  库内使用方；自定义集成（如 gRPC）出现真实需求时再随用例编写

### Added

- `make cover-integration`：单元 + 集成合并覆盖率（库代码口径，当前 70.4%，
  消除"集成不计入"导致的覆盖率失真）；CI 增加 `make mocks-check`
  （生成代码与接口定义一致性校验）；App 装配级单测

### Fixed（CI 并发压力实测）

- `Grant`/`Revoke` 死锁重试：Revoke（单条 UPDATE，同样持唯一索引 next-key 锁）
  此前无重试，Grant 重试上限 3 次在双写者×25 轮相邻 subject 风暴下被穿——
  Revoke 补齐重试，上限统一提至 5 次（base/tenant 双实现）

### Fixed（复审补充）

- `App.Roles().List` 的公共可用性被 internal 迁移打断（参数
  `repository.RoleFilter` 不可外部命名）：新增 `rbac.RoleFilter` 类型别名恢复
- 死锁重试助手在 gormrepo 与 tenant 的重复实现合并为
  `internal/repository` 共享实现（"自包含"规则仅适用于 adapter/cache
  逃生舱包，tenant 本就依赖 internal）
- Makefile 中 sed 未转义点导致的路径二次改坏（`./interna./internal/...`）

### Fixed

- 并发创建同 code 角色的"先查后插"竞态：唯一键冲突现在映射为
  `ErrRoleCodeExists`（base/tenant 双仓储翻译 1062 → 内部哨兵）
- `SetPermissions` 差量事务增加死锁有界重试（与 Grant 同语义）
- 租户超管种子并发幂等（INSERT IGNORE）
- subject 大小写语义文档化（README 缓存章节）

- §6.5 审计发现（两层修复）：
  1. 仓储层 `NearestGrantExpiry` 用 `*time.Time` 扫描 `MIN(expires_at)`，
     空集 NULL 产生 "unsupported Scan" 错误——"无到期授权"与基础设施故障
     不可区分；改用 `sql.NullTime`（base 与 tenant 双实现）
  2. 授权层：到期时间读取失败时不再按"永久"写缓存（丢失 TTL 上限，
     临时授权可能在到期后被缓存放行至整个 TTL 结束），改为跳过写缓存
     并附回归测试

- 并发授权在 REPEATABLE READ 下因唯一索引间隙锁死锁（MySQL 1213）：
  Grant 事务增加有界重试（base/tenant 双实现；并发压力测试在 CI 捕获）
- CI 共享 runner 上性能基线偶发超时：命中路径阈值按环境放宽
  （本地 / RBAC_TEST_PERF_STRICT=1 保持 1ms，CI 放宽到 10ms 捕获数量级回归）
- release workflow 的发布正文经 shell 变量展开吞掉反引号代码段：
  改用 --notes-file 传递

## [0.4.0] - 2026-11-05

Phase 4：稳定性与生态（设计文档 §8）。

### Added

- 适配器多租户支持：`ginadapter.WithTenantResolver` /
  `httpadapter.WithTenantResolver`——受保护请求先解析租户再授权，
  租户缺失 fail closed（§2.9）
- datascope 的 `ResolveDataScope` 在租户部署下按授权域解析
- 接入示例：`examples/gin-redis`（Redis 缓存 + 观测）、
  `examples/gin-tenant`（多租户 + 菜单 + 数据范围全链路）
- godoc 示例（根包 / gin 适配器）与 `core` 包文档
- 测试补全：并发授权变更压力（-race）、§6.4 主从延迟边界文档化测试、
  §9.3 安全套件（含 Redis 故障矩阵）
- MySQL 8.4（LTS）进入 CI 集成矩阵；5.7 评估结论：
  不支持（`docs/db-compatibility.md`）
- 发布流程：tag 触发的 release workflow（`.github/workflows/release.yml`）

### Fixed

- datascope 误用 v1 语义的 `AuthorizationContext.Validate` 导致租户部署下
  解析被拒；该语义保留在 Validate（向后兼容），租户判断归授权服务策略

### 项目定名

pkg.go.dev 查重（§1/Phase 4）：已存在
[github.com/crmspy/go-rbac](https://pkg.go.dev/github.com/crmspy/go-rbac) 与
[github.com/DoWithLogic/go-rbac](https://github.com/DoWithLogic/go-rbac)，
但 Go 生态以 import path 为唯一键，`github.com/animacaeli/go-rbac` 无冲突；
两者均为小型库，未占据"go-rbac"事实标准位（该位置是 gorbac/Casbin）。
**结论：保留 go-rbac。**

## [0.3.0] - 2026-11-05

Phase 3：高级权限模块（设计文档 §8）。

### Added

- **Menu 模块**（§2.7）：菜单表迁移；代码声明式 `Declare`（幂等）；
  权限可选关联（OR 语义）；`ResolveVisibleMenus` 按主体解析可见树
- **DataScope 模块**（§2.8）：四种枚举范围、多角色取最宽合并、
  未配置默认 SELF（deny-by-default）、超管恒 ALL
- **Multi-Tenant 模块**（§2.9）：§5.5 迁移契约（加列 → 回填 → 重建三唯一键）
  及其验收测试（升级/全新双路径）；租户隔离仓储（ctx 授权域过滤，
  缺失 fail closed）；跨租户角色引用结构性拒绝；平台/租户超管边界；
  缓存 key 按授权域隔离；`SeedSuperAdminInTenant` 租户超管种子
- **core 租户策略**：`ErrTenantRequired`（启用租户后 TenantID 缺失即
  fail closed）；失效操作按 ctx 授权域递增版本/epoch
- **adapter/http**：net/http 标准库零依赖适配器
- 评估文档 `docs/phase3-evaluation.md`：CUSTOM 数据范围与组织架构接口
  （含 DepartmentResolver 形状与触发条件）、Outbox（维持 §6.7 延后定位）

### Fixed

- 失效键硬编码 default 域导致的租户缓存不失效（撤销即时生效用例暴露）
- menu/datascope upsert 未翻译 `gorm.ErrRecordNotFound`

## [0.2.0] - 2026-11-05

Phase 2：缓存与管理能力（设计文档 §6/§8）。

### Added

- **权限缓存一致性机制**（§6）：版本号 + 全局 epoch 两级失效
  （生成键 `perm:v{epoch<<32|version}`，与 §6.1 key 形状一致）；
  §6.2 不变性以代码强制（提交后递增）；写前复核丢弃重走；singleflight
  击穿防护；超管哨兵缓存（命中路径零 DB 查询）；§6.5 临时授权 TTL 上限
- **cache/redis**：Redis 适配器（GetInt/Incr、JSON 值、故障语义 §6.6）
- `PermissionCache` 接口扩展 `GetInt`/`Incr`
- **PermissionService**：权限启停（§6.3 权限禁用 → INCR epoch）
- **Audit 模块**：core.EventBus + 11 种事件 → `rbac_audit_logs`，
  Strict（默认）/LogOnly 失败策略，查询服务
- **Template 模块**：Snapshot/Copy 角色模板，注册期 fail fast
- 批量操作（一用户多角色 / 一角色多用户）、`core.CountingMetrics`
- §9.4 性能基线全部达标并进入测试：命中路径 P99 < 1ms、冷聚合 < 50ms、
  1k 用户批量失效 < 100ms、500 权限幂等同步 < 2s
- §6.3 失效矩阵在真实 Redis+MySQL 的端到端验证

## [0.1.0] - 2026-11-04

Phase 1：核心 RBAC（设计文档 §8）。

### Added

- 五张核心表 GORM 模型与版本化 SQL 迁移（io/fs embed +
  schema_migrations，语句拆分器，Core → 模块注册顺序）
- 权限注册中心：格式校验（拒绝通配符）、幂等同步（含废弃标记）、
  内置 `rbac:*` 管理权限码
- 授权服务：角色并集 ∪ 额外授权、字面匹配、超管语义（恒真/空集合）、
  账号非活跃 403 哨兵、fail closed 全路径
- 管理服务：角色（内置保护、in-use 保护）、用户角色、额外授权
  （生命周期事务）、授权者持权约束（默认开启）
- Gin 中间件：Require/RequireAny/RequireAll、错误响应定制、
  启动期权限码交叉校验
- Module Registry、NoopCache、middleware 骨架、`examples/gin-basic`
- 单元测试（testify + mockery）与 MySQL 集成测试；工程骨架
  （Makefile、git hooks、CI：lint / 测试矩阵 / 集成 / govulncheck）
