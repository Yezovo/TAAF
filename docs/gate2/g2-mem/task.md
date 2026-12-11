# Gate 2 自适应记忆（G2-Mem）Tasks

## 文件清单

| 操作 | 文件 | 职责 |
|---|---|---|
| 修改 | `security/permission.go` | 新增 `DomainMemory = "memory"` 与 6 个独立动作常量、键前缀规范化、`FilterMemoryScope`、`IntersectMemoryScopes`、`ScopeAllowsMemoryAction`、`DiffRevokedMemoryGrants` |
| 修改 | `security/taint.go` | `DefaultTaintRules` 增补「带污点写入持久化事实默认触发人工审批」规则 |
| 修改 | `security/security_test.go` | 新增 `DomainMemory` 单动作/键前缀撤权差集、交集与污点持久化写规则单测 |
| 新建 | `memory/types.go` | 全量 `memory` 包契约类型（模式/需求/决策、作用域、事实、快照、`WorkingMemoryIngress`、`MutationPayloadBinding`[含 `InitiatedAtSeq` 与固定绝对 `ExpiresAt`]、`MemoryMutationBinding`、`ScopeAuthorityState` 三分量、`AuthoritySyncRequest`、`ScopeHeadPointer`、`AtomicCommitGuard`、`PendingMutationRecord`/`Token`/`Resolution`、`PersistentFactStore` 与独立子接口 `MemoryArtifactStore`、记忆产物与模型档位类型、错误码）；零前向依赖 |
| 新建 | `memory/scope.go` | 规范化 `(PrincipalID, CanonicalWorkspace)` 解析（最长存在祖先 `EvalSymlinks` + `ScopeKey` SHA-256）与键前缀校验 |
| 新建 | `memory/matcher.go` | `AdaptiveMemoryMatcher`（默认 `AllowPersistentMemory=false`、正向匹配 `NONE`/`WORKING`/`PERSISTENT` 与降级）、`SelectExplicit`、`FixedPersistentMatcher`（A3 对照组） |
| 新建 | `memory/working_store.go` | `WorkingMemoryStore`（按 `RootRunID` 硬隔离、进程内挂起存活、`StopAccess()`/`Purge()` 两阶段分离、每进程随机 `ProcessSessionNonce`、内存产物 `wmart-*` 卸载/读取并产出 `WorkingMemoryIngress`） |
| 新建 | `memory/matcher_working_test.go` | 模块级单测：三模式正向匹配与降级、作用域隔离、工作记忆 `StopAccess`/`Purge` 分离、`wmart-*` 入站元数据与跨进程 nonce 失配 |
| 新建 | `memory/filelock_windows.go` | Windows（`//go:build windows`）经 `kernel32.dll` `LockFileEx`/`UnlockFileEx` 实现跨进程作用域锁 |
| 新建 | `memory/filelock_unix.go` | Linux/Darwin（`//go:build linux \|\| darwin`）经 `syscall.Flock` 实现跨进程作用域锁 |
| 新建 | `memory/filelock_unsupported.go` | 非支持平台（`//go:build !windows && !linux && !darwin`）故障安全桩返回 `ErrFileLockUnsupportedPlatform` |
| 新建 | `memory/fact_store.go` | `LocalFileFactStore`：独立 `PublishID` 快照（`state-<Seq>-<PublishID>.json`）+ 两步暂存指针（`.head.tmp-<PublishID>` 写盘 `Sync` → 单次 `os.Rename` 切 `head.json`）、三方授权按分量合并、逐键 `L3→L4→L6` 鉴权先审后返、五阶段 `PendingMutations`（独占 `ExecutionToken`、阶段 2 重算 `PayloadDigest`[含 `InitiatedAtSeq` 与固定 `ExpiresAt`]、`BeforeScopeLock`/`BeforeCommitGuard`/`BeforeFinalRename`/`AfterHeadBeforeResponse` 钩子、发布前孤儿清理与新 `PublishID` 中止发布、严格 `(OperationID, BindingDigest)` 核实）、`PurgeScope(CutoffSeq)` 护新事实与墓碑防复活 |
| 新建 | `memory/fact_store_test.go` | 模块级故障与边界单测：跨进程按分量授权合并（A 撤写→B 改无关分量仍 0 写）、阶段 2 持有效令牌与旧摘要仅改单字段（含仅调大 `InitiatedAtSeq`）零发布、暂存指针同步后 `BeforeCommitGuard`/`BeforeFinalRename` 触发取消/接管/时钟越界零变更、预写中止清理孤儿快照后重开仍为 `Aborted` 且下次合法变更可提交、同 ID 恢复查态冻结、拒绝凭事实哈希 `CONFIRM_COMMITTED`、跨任务/重开存储冲突拦截、迟到清库护新事实、读审计失败 0 字节 |
| 新建 | `memory/artifact_store.go` | 跨重启持久化记忆产物 `memart-*` 落盘与 `ReadMemoryArtifact`（多来源逐一校验、`L3→L4→L6` 鉴权先审后返、历史 `RevocationEvents` 仅按 `persistent_read`/整域动作过滤） |
| 新建 | `memory/artifact_store_test.go` | 模块级单测：跨重启未撤权对照可读、仅撤写权旧 `memart-*` 仍可读、撤读权后重授仍永久失效、多来源任一失效拒读、源事实删除/过期后同键重建旧引用仍失效、读审计失败 0 字节 |
| 新建 | `memory/context_pruner.go` | `MemoryContextPruner`：联合模型实际窗口、单次注入上限与任务剩余预算三项约束确定性裁剪、大对象卸载至 `wmart-*`/`memart-*`、返回 `WorkingMemoryIngress` 与不可靠估算 `reliable=false` |
| 新建 | `memory/model_tier.go` | `ModelTierSelector`：能力矩阵硬过滤（工具调用、JSON 模式、上下文窗口、档位）与淘汰依据追踪 |
| 新建 | `memory/pruner_tier_test.go` | 模块级单测：三项预算裁剪与确定性平局规则、大对象卸载、自动注入产出 `WorkingMemoryIngress`、不可靠估算 0 注入、模型档位硬过滤与无合规模型拒绝 |
| 修改 | `runtime/checkpoint.go` | 新增 `FencedCommitExecutor`（`WithVerifiedFence`）接口与 `ResolveAuthoritativeTaskDeadline(ctx, runDeadline)`（两者皆有时严格取较早者） |
| 修改 | `runtime/checkpoint_store.go` | `MemoryCheckpointStore` 与 `FileCheckpointStore` 实现 `WithVerifiedFence`（连续持有 `runLock → parentCancelLock` 校验租约、`!ParentCancelled` 与 `!ResumeForbidden` 后执行 `fn()`） |
| 修改 | `runtime/authority.go` | 新增 `LockedAuthorityExecutor`（`WithLockedAuthority`）与 `MutableAuthorityProvider.RegisterScopeSync`。作用域持久化更新与进程本地授权各自维护指定分量，执行时求交。子任务窄 Provider 保留委派边界。 |
| 新建 | `runtime/g2_mem_locks_test.go` | 模块级竞态单测：双独立 `MutableAuthorityProvider`（A 撤写→B 更新 `SystemCeiling` 仍 0 写；A 撤读→B 0 读）、`WithVerifiedFence` 连续持锁防取消/接管、`ResolveAuthoritativeTaskDeadline` 取较早截止 |
| 修改 | `registry/types.go` | 新增零外部依赖纯值结构 `WorkingMemoryIngressRef`，在 `ToolOutput` 新增 `WorkingMemoryIngresses []WorkingMemoryIngressRef`（`json:"-"`，永不落盘且不引入 `registry → memory` 依赖环；不修改 `ComponentDescriptor` 与冻结哈希 `reg-b8218308dfcd9b95`） |
| 修改 | `runtime/types.go` | 在既有 `Message` 结构体新增 `EphemeralWorkingMemory bool`（`omitempty`）；在 `ApprovalTicket` 与 `PendingToolIntent` 新增 `MemoryBinding *memory.MemoryMutationBinding`（`omitempty`）；在 `SecurityKernelConfig` 新增 `KernelPrimitives`、`WorkingMemoryGuard`、`MemoryMutationBinder`、`ModelProviderSelector`、`MemoryContextInjector`；新增 `MemoryMetrics` |
| 修改 | `runtime/approval.go` | 扩展 `ApprovalCoordinator` 支持签发票据时绑定不可变 `MemoryBinding`（覆盖 `InitiatedAtSeq`、固定绝对 `ExpiresAt`、载荷摘要与 `WorkingSources`）并纳入审批审计与完整性校验 |
| 新建 | `runtime/model_catalog.go` | `ModelProviderCatalog`（`ModelID → ModelProvider` 注册与 `ResolveProvider` 返回实际出站 `ModelProvider` 与 `ModelSelectionDecision`） |
| 新建 | `runtime/working_guard.go` | `WorkingMemoryCheckpointGuard`（三入口 `RecordIngress`、字面量复制抽离绑定 `WorkingMemorySourceRef`、全 6 检查点出口脱敏、同进程还原与跨重启混合载荷失效）与 `WorkingMemoryRedactingAuditSink`（全审计入口 `Append` 前脱敏，同时实现 `security.DurableAuditSink` 转发 `IsDurable()` 并转发 `FindByEventID` 保留文件审计持久化与重启检索能力） |
| 新建 | `runtime/g2_mem_guard_test.go` | 模块级单测：显式读取/自动注入/`wmart-*` 三入口追踪与脱敏、混合载荷检查点与审计 0 明文、同进程审批还原、跨重启缺失任一来源失效、文件审计包装后保留 `IsDurable()`/合法派发与重启 `FindByEventID` 检索而内存审计包装后仍拒非幂等外写 |
| 修改 | `runtime/pep.go` | 接入 `DomainMemory` 动作与键前缀校验、`ApprovalTicket.MemoryBinding` 精确防篡改核验（含 `InitiatedAtSeq` 与固定 `ExpiresAt`）、读路径关键审计失败阻断、上下文透传已验证绑定 `WithBoundMemoryMutation` / `BoundMemoryMutationFromContext` |
| 修改 | `runtime/managed_loop.go` | 接入 `KernelPrimitives` 权威查找、签票前与直通前按「L2 捕获 → 释放 L2 调 `MemoryMutationBinder`(L3) → 重入 L2 复验调用身份/取消/期限」边界固化 `InitiatedAtSeq`/固定 `ExpiresAt`/`MemoryBinding`、将 `registry.ToolOutput.WorkingMemoryIngresses` 转为 `memory.WorkingMemoryIngress` 登记、`buildCheckpointLocked` 全 6 出口投影、`ModelProviderSelector` 实际出站 Provider/ModelID 绑定、`MemoryContextInjector` 注入守卫与不可靠估算 0 模型调用 |
| 修改 | `runtime/recovery.go` | `hydrateInstanceFromCheckpoint` 共用 `KernelPrimitives` 查找并按最新委派重收窄、批准恢复透传原票据 `MemoryBinding`（绝不重算新 `InitiatedAtSeq` 或新 `ExpiresAt`）、跨重启混合载荷返回 `MEM_WORKING_SOURCE_EXPIRED_ON_RESTART`（0 写入）、对接未决记忆变更核实状态 |
| 新建 | `runtime/g2_mem_runtime_test.go` | 模块级集成单测：Binder 暂停期间触发父取消后不签发票据且 0 工具派发、待批期间经历删除/清库/TTL 过期后再批准仍使用原绑定且 0 变更、三入口挂起去正文+审计脱敏+混合载荷重启 0 写、`KernelPrimitives` 启动与恢复查找及重收窄、`ModelProviderSelector` 原默认模型不合规时仅合规 Provider 被调用、不可靠上下文估算 0 模型调用 |
| 修改 | `assembly/types.go` | `AssemblerOptions` 新增 `ModelProviderCatalog`、`AssemblyTierReq`、`ExecutionTierReq`、`MemoryTokenReserve`；`AssemblyDecisionTrace` 新增 `ModelSelection` |
| 修改 | `assembly/assembler.go` | 组装期与执行模型硬过滤并绑定实际 `ModelProvider` 与 `Spec.ModelParams.ModelID`；无合规模型直接失败且 0 模型调用 |
| 修改 | `assembly/assembler_test.go` | 增量单测：原默认模型不合规时仅合规 Provider 收到调用、无合规模型 0 调用、记录完整淘汰依据 |
| 修改 | `orchestrator/types.go` | 编排配置、请求与子任务派发新增 `MemoryConfig`、`ModelCatalog`、`MemoryGrant`、`MemoryMetrics` 与 `ResolvePendingMemoryMutationRequest` |
| 新建 | `orchestrator/memory_session.go` | 独立自包含的 `memorySessionState`（模式匹配、`ModeNone` 零实例化/零存储 I/O、作用域权威授权同步绑定、实现 `runtime.MemoryMutationBinder` 在签票前固化 `InitiatedAtSeq` 与固定 `ExpiresAt`、`BuildAtomicCommitGuard`[严格取运行/会话记录与 `ctx.Deadline()` 较早者]、工作记忆统一 `StopAccess`/`Purge` 与 `ResolvePendingMutation` 核心逻辑）；不前向依赖 T9b 对 `OrchestrationSession` 的字段改动 |
| 新建 | `orchestrator/memory_primitives.go` | 独立 `sys.mem.*` 内核原语注册表（与冻结 30 工具池物理隔离；持久变更 handler 仅在批准/绑定后的执行段运行，强制从 `ctx` 读取已绑定的 `MemoryMutationBinding` 并执行五阶段存储提交）与 `art-*`/`wmart-*`/`memart-*` 统一只读路由 |
| 新建 | `orchestrator/memory_primitives_test.go` | 模块级单测：`ModeNone` 零 I/O、`sys.mem.*` 读取已绑定参数执行五阶段提交与防重放、`art-*`/`wmart-*`/`memart-*` 路由与 `memorySessionState.ResolvePendingMutation` 核实 |
| 修改 | `orchestrator/main_agent.go` | 主代理与子任务挂载独立 `KernelPrimitives`、子任务默认零记忆权限与显式 `MemoryGrant` 最小委派 |
| 修改 | `orchestrator/orchestrator.go` | 在 `OrchestrationSession` 挂载 `memorySessionState` 与由 `runtime.AfterDeadline` 驱动的根任务截止触发器（`rootDeadlineStop`，会话结束时解除）、接入保留 `IsDurable()`/`FindByEventID` 的 `WorkingMemoryRedactingAuditSink` 包装全会话审计、`WorkingMemoryGuard`、`MemoryMutationBinder`、`MemoryContextInjector`、`ModelProviderCatalog`、在正常完成/失败/到期路径接入统一工作记忆停访清理并公开 `(o *Orchestrator) ResolvePendingMemoryMutation` 权威入口 |
| 修改 | `orchestrator/suspend.go` | 所有挂起恢复入口透传 `KernelPrimitives`、`WorkingMemoryGuard`、`MemoryMutationBinder` 与按最新授权重收窄的 `scopedAuthProvider`，并在恢复达到终态时执行统一工作记忆收口 |
| 修改 | `orchestrator/reassembly.go` | 接力重组装入口透传 `KernelPrimitives`、`WorkingMemoryGuard`、`MemoryMutationBinder`、`MemoryContextInjector`、`ModelProviderCatalog` 与重收窄后的 `scopedAuthProvider` |
| 修改 | `orchestrator/cancel.go` | 提供统一的会话终止工作记忆收口入口（覆盖取消与任务到期：立即 `StopAccess()`，无滞留即 `Purge()`，有滞留等最后执行器确认退出后再 `Purge()`） |
| 新建 | `orchestrator/g2_mem_test.go` | 覆盖 Spec `AC1`–`AC8` 及全部边界/并发竞态/跨进程/跨重启验收的端到端确定性离线测试套件 |

---

## T1: 安全域扩展、撤权差集与污点持久化写规则

**文件：** `security/permission.go`、`security/taint.go`、`security/security_test.go`
**依赖：** 无
**步骤：**
1. 在 `security/permission.go` 新增 `DomainMemory = "memory"` 及 6 个独立动作常量：`ActionMemoryWorkingRead`、`ActionMemoryWorkingWrite`、`ActionMemoryPersistentRead`、`ActionMemoryPersistentWrite`、`ActionMemoryPersistentDel`、`ActionMemoryPersistentPurge`。
2. 实现记忆键前缀规范化函数及四个纯函数：
   - `FilterMemoryScope(scope registry.AuthorizationScope) registry.AuthorizationScope`（仅保留 `DomainMemory` 授权项并规范化键前缀）；
   - `IntersectMemoryScopes(scopes ...registry.AuthorizationScope) registry.AuthorizationScope`（复用既有三方交集语义计算记忆域有效权限）；
   - `ScopeAllowsMemoryAction(scope registry.AuthorizationScope, action, key string) bool`（精确按动作与键前缀判定）；
   - `DiffRevokedMemoryGrants(oldEff, newEff registry.AuthorizationScope) []MemoryRevocationDiff`（精确识别按动作或整域撤销的键前缀差集、以及从通配无限制收窄到有限前缀时的 `UnrestrictedNarrowed` + `RetainedPrefixes`，保证仅撤销写权绝不产出读撤权事件）。
3. 在 `security/taint.go` 的 `DefaultTaintRules` 中增补默认规则：带任意非空污点执行 `DomainMemory` / `ActionMemoryPersistentWrite` 默认返回 `TaintRequireApproval`（不破坏既有 Gate 1 / `G2-Sec` 污点规则）。
4. 在 `security/security_test.go` 新增单测：覆盖 6 动作独立授权与撤销、单动作撤权互不影响（撤写不撤读、撤读不撤写）、键前缀精确收窄差集计算、通配收窄保留前缀，以及带污点持久化写触发审批。

**验证：** 运行 `go test -race -v -count=1 ./security/...` 与 `go test -race -v -count=1 -run "TestCSVDiffReportsProvenanceAndPreservesAggregateCompatibility" ./bench/fixtures/...`，期望全部 PASS 且 30 工具冻结快照哈希严格保持 `reg-b8218308dfcd9b95`。

---

## T2: `memory/` 核心类型契约、规范作用域、策略匹配器与易失工作记忆

**文件：** `memory/types.go`、`memory/scope.go`、`memory/matcher.go`、`memory/working_store.go`、`memory/matcher_working_test.go`
**依赖：** T1
**步骤：**
1. 新建 `memory/types.go`：一次性声明 `memory/` 全部对外类型、接口与结构化错误码（零第三方依赖，通过结构化匹配 `Clock` 接口解耦 `runtime/`），包括：
   - `MemoryMode`（`NONE`/`WORKING`/`PERSISTENT`）、`ModeSelectionPolicy`（`ADAPTIVE`/`EXPLICIT`/`FIXED_PERSISTENT`）、`MemoryRequirements`、`MemoryMatchRequest`、`MemoryMatchDecision`；
   - `PersistentScope`、`StructuredFact`、`FactReadSnapshot`、`WorkingMemoryIngress`（`PlaintextLiterals` 标注 `json:"-"`）、`WorkingMemorySourceRef`；
   - `MutationPayloadBinding`（含 `ScopeKey`、`Action`、`OperationID`、`Key`、`ContentSHA256`、`ExpectedVersion`、`ExpectedEpoch`、`InitiatedAtSeq`、`PurgeCutoffSeq`、固定 UTC `ExpiresAt` 与确定性 `PayloadDigest()`）及 `MemoryMutationBinding`（含 `PayloadBinding()` 与 `BindingDigest()`）；
   - `AuthorityComponent`、`ScopeAuthorityState`（分分量持久保存 `ParentMemory`/`UserMemory`/`SystemMemory`/`AuthoritySeq`/`EffectiveMemory`）、`AuthoritySyncRequest`、`ScopeHeadPointer`；
   - `AtomicCommitGuard func(ctx context.Context, persistedAuth ScopeAuthorityState, publishFn func(authTaskDeadline *time.Time) error) error`、`KeyReadAuthorizer`、`ReadAuditFunc`；
   - `PendingMutationRecord`（含 `PayloadDigest`、`InitiatedAtSeq`、`ExpiresAt`）、`PendingMutationToken`、`PendingMutationResolutionKind`、`PendingMutationResolution`（**不含 `ExpectedFactSHA`**）；
   - `FactWriteRequest` / `FactDeleteRequest` / `ScopePurgeRequest`（**均不含可替换的 `TaskDeadline` 字段**；`FactWriteRequest` 携带固化后的 `InitiatedAtSeq` 与 `EffectiveExpiresAt`）、`MutationOutcome`、`RevocationEvent`、`PersistentFactStore` 接口（事实读写、授权同步与五阶段未决变更）与独立的 `MemoryArtifactStore` 接口（`PutMemoryArtifact`/`ReadMemoryArtifact`，便于 T3a 完整实现 `PersistentFactStore` 而无任何对 T3b 的前向编译依赖）；
   - 记忆产物（`MemoryArtifactSource`、`MemoryArtifactRecord`、`MemoryArtifactPutRequest`、`MemoryArtifactReadRequest`）、上下文裁剪与模型档位（`ModelCapabilityProfile`、`ModelTierRequirements`、`ModelSelectionDecision`）类型。
2. 新建 `memory/scope.go`：实现 `ResolvePersistentScope(principalID, workspaceDir string) (PersistentScope, error)`（拒绝空主体/空目录/非法路径，经最长存在祖先 `filepath.EvalSymlinks` 与大小写/斜杠规范化生成 `CanonicalWorkspace` 与 `ScopeKey = sha256(principalID + "\x00" + canonicalWorkspace)`）及键/前缀合法性校验。
3. 新建 `memory/matcher.go`：实现 `MatchMemoryMode(req MemoryMatchRequest) (MemoryMatchDecision, error)`：
   - `AllowPersistentMemory` 默认 `false`；
   - `SelectAdaptive`：无记忆需求 → `ModeNone`；仅需任务内暂存或子任务共享 → `ModeWorking`；需要跨任务事实且 `AllowPersistentMemory == true` → `ModePersistent`（同时启用独立工作记忆）；需要跨任务事实但 `AllowPersistentMemory == false` → 明确降级为 `ModeWorking` 并标记 `DowngradedFromCross=true`；
   - `SelectExplicit`：请求 `ModePersistent` 且 `AllowPersistentMemory == false` 故障安全拒绝；
   - `SelectFixedPersistent`（`G2-Eval` A3 对照组）：仅当 `AllowPersistentMemory == true` 时固定返回 `ModePersistent`。
4. 新建 `memory/working_store.go`：实现 `WorkingMemoryStore`：
   - 每实例构造时生成高熵随机 `ProcessSessionNonce`；
   - 按 `RootRunID` 硬隔离键值对与单调版本号；支持进程内挂起/恢复期间存活；
   - 两阶段终止：`StopAccess(rootRunID)` 立即拒绝后续读写与 `wmart-*` 读取（不释放数据供尚未退出执行器收尾观测），`Purge(rootRunID)` 彻底清空键值与 `wmart-*`；
   - `PutWorkingArtifact` / `ReadWorkingArtifact` 管理仅存内存的 `wmart-*`，读取时返回对应 `WorkingMemoryIngress`（含键、版本、SHA-256、`ProcessNonce` 与 `PlaintextLiterals`），进程重启后不存在。
5. 新建 `memory/matcher_working_test.go`：验证三种自适应模式正向选择、未显式允许持久化的降级与拒绝、跨主体/跨工作区 `ScopeKey` 隔离、工作记忆 `RootRunID` 隔离、`StopAccess` 与 `Purge` 分离、以及 `wmart-*` 产出 `WorkingMemoryIngress` 与跨实例 `ProcessSessionNonce` 失配。

**验证：** 运行 `go test -race -v -count=1 ./memory/...`，期望全部 PASS。

---

## T3a: 跨平台作用域文件锁与 `LocalFileFactStore` 事务发布引擎

**文件：** `memory/filelock_windows.go`、`memory/filelock_unix.go`、`memory/filelock_unsupported.go`、`memory/fact_store.go`、`memory/fact_store_test.go`
**依赖：** T2
**步骤：**
1. 新建跨平台 OS 作用域锁实现：
   - `memory/filelock_windows.go`（`//go:build windows`）：经 `kernel32.dll` `LockFileEx`/`UnlockFileEx` 实现支持 `ctx` 取消的独占文件锁；
   - `memory/filelock_unix.go`（`//go:build linux || darwin`）：经标准导出 `syscall.Flock` 实现支持 `ctx` 取消的独占文件锁；
   - `memory/filelock_unsupported.go`（`//go:build !windows && !linux && !darwin`）：故障安全返回 `ErrFileLockUnsupportedPlatform`。
2. 新建 `memory/fact_store.go` 实现 `LocalFileFactStore`：
   - **独立 `PublishID` 与两步暂存指针**：每次发布分配独立随机 `PublishID`，先落盘并 `Sync()` 候选快照 `state-<StateSeq>-<PublishID>.json`（计算 `StateSHA256`）及暂存指针 `.head.tmp-<PublishID>`，再以单次 `os.Rename(.head.tmp-<PublishID>, head.json)` 切换权威指针；加载状态仅读取 `head.json → StateFile` 并校核 `StateSHA256`，绝不扫描目录文件名。
   - **跨进程三方授权按分量合并（`SyncAuthorityUpdate`）**：在 `L3 scopeLock` 内读取磁盘最新 `ScopeAuthorityState`（可选校验 `ExpectedAuthoritySeq` 拒过时 CAS），仅替换 `req.Component` 对应分量，其余两分量严格保留磁盘最新值，重算 `EffectiveMemory`、计算 `DiffRevokedMemoryGrants` 追加至不可变 `RevocationEvents`、发布新快照，并通过 `req.ApplyLocalAuthFn(updated)` 在 `L4` 内同步刷新调用方本地记忆视图。
   - **逐键鉴权与先审后返（`ReadFactWithProof` / `QueryFactsWithProof`）**：在 `L3 scopeLock` 内读取最新有效事实（过滤已过 `ExpiresAt` 事实），逐键调用 `AuthorizeKey(ctx, key, state.AuthorityState)`（`L4` 校验 `localChain ∩ ScopeAuthorityState.EffectiveMemory`），随后调用 `AuditRead`（`L6`，审计失败直接返回空结果与错误、0 字节泄露），原子返回 `(FactReadSnapshot, ReadRevocationSeq)`。
   - **五阶段 `PendingMutations` 与最终发布边界**：
     - 阶段 1（`BeginPendingMutation`）：`L3` 查 `CommittedOps`（验 `BindingDigest` + `PayloadDigest` 去重返已提交）/ `AbortedOps`（拒重放）/ `PendingMutations`（异 ID 冲突返 `MEM_PENDING_MUTATION_CONFLICT`；同 ID 核对摘要后绝不签发令牌继续冻结返 `MEM_MUTATION_UNCERTAIN`）；经 `CommitGuard` 校验后发布 `PendingMutations[opID]` 与内部不外泄 `PendingExecTokens[opID]`，仅向本次登记调用方返回 `PendingMutationToken`；
     - 阶段 2（`WriteFact`/`DeleteFact`/`PurgeScope`）：支持四处测试钩子（`BeforeScopeLock`、`BeforeCommitGuard`、`BeforeFinalRename`、`AfterHeadBeforeResponse`；其中 **`BeforeFinalRename` 在持有权威锁期间触发，仅用于推进可控 `FakeClock` 验证时间越界，绝不等待同样需要该锁的并发操作**）；在 `L3` 内校验 `ExecutionToken`、`req.BindingDigest == pending.BindingDigest`、`req.InitiatedAtSeq == pending.InitiatedAtSeq` 并**基于实际提交参数现场重算 `PayloadDigest`** 与 `pending.PayloadDigest` 比对；按已核验的 `pending.InitiatedAtSeq` 校验墓碑与清库屏障（`PurgeScope(CutoffSeq)` 仅清理 `UpdatedMutationSeq <= CutoffSeq` 保护发起后新增事实）及 CAS；分配 `PublishID_1` 完成候选快照与 `.head.tmp-<PublishID_1>` 的写盘与 `Sync()` → 触发 `BeforeCommitGuard` → 进入 `CommitGuard(ctx, state.AuthorityState, publishRenameFn)`（持 `L3→L4→L5` 并传入权威 `authTaskDeadline`）→ 触发 `BeforeFinalRename` → 复验 `clock.Now()` 未越过 `authTaskDeadline`、固定 `EffectiveExpiresAt` 与依赖事实 `ExpiresAt` 且 `ctx.Err() == nil` → 执行单次 `os.Rename(.head.tmp-<PublishID_1>, head.json)`；
     - 阶段 3（提交前失败收口）：`os.Rename` 前失败时仍在 `L3` 内核对 `head.json` 未引用 `PublishID_1`、删除孤儿候选快照与 `.head.tmp-<PublishID_1>`，并对可收口失败以全新 `PublishID_2` 发布 `PendingMutations[opID] → AbortedOps[opID]`（删 `PendingExecTokens[opID]`，零事实变更）；
     - 阶段 4/5（`InspectOperation` / `ListPendingMutations` / `ResolvePendingMutation`）：查询永不外泄 `ExecutionToken`；`CONFIRM_COMMITTED` 仅接受磁盘 `CommittedOps[opID]` 匹配 `(OperationID, BindingDigest)`；`ABORT_NOT_APPLIED` 要求 `!CommittedOps` + `VerifyFenceDeadFn` + 故障安全 `AuditResolveFn` + 写入 `AbortedOps[opID]`。
3. 新建 `memory/fact_store_test.go`（**本任务使用替身 `AtomicCommitGuard` 聚焦存储发布协议，真实 `WithVerifiedFence` 的取消与租约接管留给 T5 与 T10**）：模块级覆盖按分量授权合并（A 撤写→B 更新无关分量仍 0 写）、阶段 2 持有效令牌与旧摘要仅改单字段（分别改 `Key`/`Value`/`ExpectedVersion`/`CutoffSeq`/`EffectiveExpiresAt` 与**仅调大 `InitiatedAtSeq`**）均零发布、暂存指针同步后 `BeforeCommitGuard` 替身守卫拒发布与 `BeforeFinalRename` 推进可控 `FakeClock` 越界（TTL/依赖事实 TTL/权威截止）均零变更、预写中止清理孤儿快照后重开存储为 `Aborted` 且下一次合法提交成功、同 ID 恢复查态冻结、`CONFIRM_COMMITTED` 拒绝同值未提交事实、跨任务/重开存储未决冲突拦截、迟到清库保护发起后新增事实、读审计失败 0 字节及并发写 CAS 竞态。

**验证：** 运行 `go test -race -v -count=1 ./memory/...`，并交叉构建验证四平台锁文件标签：`$env:GOOS="linux"; $env:GOARCH="amd64"; go build ./memory/...; $env:GOARCH="arm64"; go build ./memory/...; $env:GOOS="darwin"; $env:GOARCH="arm64"; go build ./memory/...; Remove-Item Env:GOOS, Env:GOARCH; go build ./memory/...`，期望全部 PASS 且跨平台编译零错误。

---

## T3b: 跨重启版本化记忆产物存储与动作过滤复验

**文件：** `memory/artifact_store.go`、`memory/artifact_store_test.go`
**依赖：** T3a
**步骤：**
1. 新建 `memory/artifact_store.go` 在 `LocalFileFactStore` 上实现 `MemoryArtifactStore`（`PutMemoryArtifact` 与 `ReadMemoryArtifact`）：
   - 在 `<scope>/artifacts/<artifactID>.json`（元信息，含多个 `MemoryArtifactSource{Key, Version, ScopeEpoch, ContentSHA256, BoundReadRevocationSeq}`、来源污点与正文 `ContentSHA256`）与 `<artifactID>.blob` 持久化 `memart-*` 产物，重开存储后可完整检索；
   - `ReadMemoryArtifact` 在 `L3 scopeLock` 内加载最新作用域状态：
     1. 进入 `L4` 逐一校验每个来源键当前满足 `ActionMemoryPersistentRead`（`localChain ∩ ScopeAuthorityState.EffectiveMemory`）；
     2. 逐一扫描 `state.RevocationEvents`：**严格按动作过滤，仅匹配 `ev.Action == security.ActionMemoryPersistentRead || ev.Action == "*" || ev.WholeDomain`** 且 `ev.Seq > src.BoundReadRevocationSeq` 且覆盖 `src.Key` 的事件，命中即返回 `MEM_ARTIFACT_REVOKED`（仅撤销 `persistent_write`/`persistent_delete`/`persistent_purge` 绝不触发失效）；
     3. 逐一核对来源事实当前存活（未删、未过期）且 `Version == src.Version && ScopeEpoch == src.ScopeEpoch && ContentSHA256 == src.ContentSHA256`；
     4. 校验 `.blob` 完整性 SHA-256；
     5. 经 `L6 AuditRead` 写读审计（审计失败直接返回 0 字节与错误），全部通过后返回正文与记录。
2. 新建 `memory/artifact_store_test.go`：模块级验证跨重启未撤权对照 `memart-*` 可读完整内容、仅撤写权后旧 `memart-*` 仍可读、撤读权（期间不访问）→ 重启 → 重授读权后有效事实可直接读取但旧 `memart-*` 返回结构化失效与 0 内容、多来源产物任一来源撤读权/删除/过期均整引用失效、旧事实删除或过期后重建同键事实旧引用仍失效、以及读审计失败返回 0 字节。

**验证：** 运行 `go test -race -v -count=1 ./memory/...`，期望全部 PASS。

---

## T4: 三项上下文记忆预算裁剪与模型档位能力矩阵硬过滤

**文件：** `memory/context_pruner.go`、`memory/model_tier.go`、`memory/pruner_tier_test.go`
**依赖：** T2、T3b
**步骤：**
1. 新建 `memory/context_pruner.go` 实现 `MemoryContextPruner`：
   - 联合计算三项有效预算上限：`min(modelMaxContext - fixedOverheadTokens, singleInjectionMaxTokens, remainingTaskTokens)`；当任一输入不可靠或保守估算无法成立时返回 `reliable=false`（调用方阻断当次模型调用，0 注入）；
   - 按确定性排序（显式优先级降序 → 最近更新时间降序 → 键名字典序升序）逐条准入，超限时裁剪低优先条目；对超过单条阈值的超大条目执行受控卸载（工作记忆卸载至 `WorkingMemoryStore` 生成 `wmart-*`，持久化事实卸载至 T2 拆出的独立子接口 `MemoryArtifactStore` 生成 `memart-*` 并保留来源快照版本与 `ReadRevocationSeq`）；
   - 汇总全部入选条目的合并 `security.TaintState`，并对每个入选的 `ModeWorking` 条目产出完整 `WorkingMemoryIngress`（供调用方登记到 `WorkingMemoryCheckpointGuard`）。
2. 新建 `memory/model_tier.go` 实现 `ModelTierSelector`：
   - 依据 `ModelTierRequirements`（`RequireToolCalling`、`RequireJSONMode`、`MinContextWindow`、要求档位与允许集合）对候选 `ModelCapabilityProfile` 执行硬过滤；
   - 按确定性顺序选择满足全部能力约束的最低合规档位模型，并输出 `ModelSelectionDecision{SelectedModelID, Candidates, EliminatedReasons}`；无任何合规模型时返回明确错误 `MEM_NO_ELIGIBLE_MODEL_TIER`。
3. 新建 `memory/pruner_tier_test.go`：验证三项预算分别成为瓶颈时的确定性裁剪与平局顺序、超大工作记忆与持久化事实卸载为 `wmart-*`/`memart-*`、入选工作记忆产出完整 `WorkingMemoryIngress`、不可靠估算返回 `reliable=false`、以及模型档位硬过滤与无合规模型拒绝。

**验证：** 运行 `go test -race -v -count=1 ./memory/...`，期望全部 PASS。

---

## T5: 运行时权威锁包裹、跨进程授权同步与权威截止取较早值

**文件：** `runtime/checkpoint.go`、`runtime/checkpoint_store.go`、`runtime/authority.go`、`runtime/g2_mem_locks_test.go`
**依赖：** T1、T3a
**步骤：**
1. 在 `runtime/checkpoint.go` 新增：
   - `FencedCommitExecutor` 接口：`WithVerifiedFence(ctx context.Context, runID, holderID string, fencingToken int64, fn func() error) error`；
   - 公共辅助函数 `ResolveAuthoritativeTaskDeadline(ctx context.Context, runDeadline *time.Time) *time.Time`：**当运行/会话权威记录截止时间与 `ctx.Deadline()` 均存在时，严格返回较早者**；仅其一存在时返回该非空截止；均无时返回 `nil`。
2. 在 `runtime/checkpoint_store.go` 为 `MemoryCheckpointStore` 与 `FileCheckpointStore` 实现 `WithVerifiedFence`：在连续持有 `runLock(runID) → parentCancelLock(parentRunID)`（**L5**）期间校验租约持有者、围栏令牌、`!ParentCancelled` 与 `!ResumeForbidden`，全部通过后在持锁状态下直接执行 `fn()`，绝不先释放锁再回调。
3. 在 `runtime/authority.go` 新增：
   - `LockedAuthorityExecutor` 接口：`WithLockedAuthority(ctx context.Context, runID string, fn func(chain security.AuthorityChain) error) error`；
   - 在 `MutableAuthorityProvider` 上实现 `WithLockedAuthority`（持有 **L4 `auth.mu.RLock`** 期间执行 `fn`）与 `RegisterScopeSync(scope memory.PersistentScope, store memory.PersistentFactStore)`（仅由作用域/根级 `MutableAuthorityProvider` 注册；子任务窄 `scopedAuthProvider` 不注册）；
   - 更新 `SetUserGrant` / `SetParentDelegatable` / `SetSystemCeiling`。如已绑定作用域存储，按 `ScopeKey` 字典序调用 `store.SyncAuthorityUpdate`，先取 **L3 `scopeLock`**，再取 **L4 `auth.mu.Lock`**，仅替换指定分量。进程本地仅更新本次明确请求的分量，读取与提交均使用本地权限和磁盘作用域权限的交集。这样可以同时保留调用方更窄的本地上限和磁盘中的最新撤权。无绑定作用域时沿用纯内存更新。
4. 新建 `runtime/g2_mem_locks_test.go`：
   - 用两个独立 `MutableAuthorityProvider` 实例 A 与 B 绑定同一 `LocalFileFactStore` 验证：(a) A 撤读权后 B 立即读取增量为 0；(b) A 撤写权后 B（持旧内存 `UserGrant`）调用 `SetSystemCeiling` 更新无关授权分量，磁盘与双方写入仍被拒（0 发布）；
   - 将真实 `FileCheckpointStore.WithVerifiedFence` + `MutableAuthorityProvider.WithLockedAuthority` 接入 `LocalFileFactStore.WriteFact` 的 `CommitGuard`，在暂存指针同步后、尚未持 L5 的 `BeforeCommitGuard` 同步点分别并发触发真实 `MarkParentCancelled` 与真实 `ClaimLatest` 租约接管，断言零事实发布且自动收口至 `AbortedOps`；
   - 验证 `ResolveAuthoritativeTaskDeadline` 在运行记录早于 `ctx`、`ctx` 早于运行记录、单方为空与双方为空四种组合下均返回较早者。

**验证：** 运行 `go test -race -v -count=1 -run "TestG2MemLocks|TestCheckpointStore|TestAuthority" ./runtime/...`，期望全部 PASS。

---

## T6: 工具边界入站载体、运行时模型目录与工作记忆三入口/全审计脱敏守卫

**文件：** `registry/types.go`、`runtime/types.go`、`runtime/model_catalog.go`、`runtime/working_guard.go`、`runtime/g2_mem_guard_test.go`
**依赖：** T2、T4
**步骤：**
1. 在 `registry/types.go` 新增零外部依赖纯值结构体 `WorkingMemoryIngressRef`（字段：`Channel`、`WorkingKey`、`WorkingVersion`、`ContentSHA256`、`ProcessNonce` 及标注 `json:"-"` 的 `PlaintextLiterals`），并在 `registry.ToolOutput` 追加 `WorkingMemoryIngresses []WorkingMemoryIngressRef`（`json:"-"`，永不落盘且彻底避免 `registry → memory → registry` 依赖环；严禁改动 `ComponentDescriptor` 与冻结注册表哈希 `reg-b8218308dfcd9b95`）。
2. 在 `runtime/types.go` 增量扩展（保持全部既有检查点与事件序列化向后兼容）：
   - 在既有 `runtime.Message` 结构体新增 `EphemeralWorkingMemory bool`（`json:"ephemeral_working_memory,omitempty"`）；
   - 在 `ApprovalTicket` 与 `PendingToolIntent` 新增 `MemoryBinding *memory.MemoryMutationBinding`（`omitempty`）；
   - 定义 `MemoryMutationBinder func(ctx context.Context, runID string, tc ToolCall, desc registry.ComponentDescriptor, workingRefs []memory.WorkingMemorySourceRef) (*memory.MemoryMutationBinding, error)`；
   - 在 `SecurityKernelConfig` 新增 `KernelPrimitives *registry.Registry`、`WorkingMemoryGuard *WorkingMemoryCheckpointGuard`、`MemoryMutationBinder MemoryMutationBinder`、`ModelProviderSelector` 与 `MemoryContextInjector`；
   - 新增 `MemoryMetrics`（记录工作/持久读、写、注入、模型调用增量与存储 I/O 计数）。
3. 新建 `runtime/model_catalog.go` 实现 `ModelProviderCatalog`：注册 `(ModelCapabilityProfile, ModelProvider)` 对，经 `memory.ModelTierSelector` 硬过滤并返回实际出站 `ModelProvider` 实例与 `ModelSelectionDecision`（无合规模型时拒绝返回）。
4. 新建 `runtime/working_guard.go` 实现：
   - `WorkingMemoryCheckpointGuard`（纯 L6 叶锁，构造时绑定当前进程的 `*memory.WorkingMemoryStore` 与 `rootRunID`）：
     - `RecordIngress(ing memory.WorkingMemoryIngress)` 与 `RecordToolIngress(ref registry.WorkingMemoryIngressRef)`（将 `registry.WorkingMemoryIngressRef` 转为内部 `memory.WorkingMemoryIngress` 并统一登记 `sys.mem.working_read`、自动上下文注入与 `wmart-*` 三条入口）；
     - `ExtractAndBindWorkingSources(args map[string]any) (scrubbedArgs map[string]any, refs []memory.WorkingMemorySourceRef, err error)`：自动识别显式来源引用或模型复制到参数中的工作记忆明文字面量，抽取绑定 `WorkingMemorySourceRef` 并在待持久化参数中替换为无明文占位；
     - `ResolveWorkingSources(scrubbedArgs map[string]any, refs []memory.WorkingMemorySourceRef) (restored map[string]any, err error)`：基于绑定的 `WorkingMemoryStore` 与 `rootRunID`，同进程核对 `ProcessSessionNonce`、键存活、版本号与 `ContentSHA256` 还原参数；跨重启因新进程 `ProcessSessionNonce` 失配或工作记忆为空，缺失任一必要来源（含混合载荷单字段）即返回 `MEM_WORKING_SOURCE_EXPIRED_ON_RESTART`；
     - `ScrubCheckpoint(ckpt *Checkpoint)`：统一投影全部 6 类检查点字段（`Messages`[实际 `[]runtime.Message`]、`PendingToolCalls`、`PendingApproval`、`PendingIntent.Args`、`ExecutedTools`、`FinalText`/`ErrorMessage`），保留恢复所需状态、摘要与 `TaintState`，确保序列化后字节流零工作记忆明文；
     - `ScrubAuditEvent(ev security.AuditEvent) security.AuditEvent`：清除 `Reason` 与递归清除 `Details` 中全部工作记忆明文。
   - `WorkingMemoryRedactingAuditSink`：同时实现 `security.AuditSink`、`security.DurableAuditSink` 及按 `EventID` 检索转发：
     - `Append` 前调用 `guard.ScrubAuditEvent(ev)` 再转发底层存储；`Snapshot` 转发底层；
     - `IsDurable() bool` 严格转发 `security.IsDurableAuditSink(inner)`（包装 `FileAuditSink` 返回 `true`，包装 `MemoryAuditSink` 返回 `false`），确保既有 G2-Sec 非幂等外部写派发守卫不被误判；
     - `FindByEventID(eventID string) (security.AuditEvent, bool)` 转发至底层 `FindByEventID`（支持 `FileAuditSink` 重启同步检索；无该方法的内存实现回退扫描 `Snapshot("")`）。
5. 新建 `runtime/g2_mem_guard_test.go`：验证三条入口分别登记后的 6 出口检查点脱敏与审计事件脱敏（序列化 JSON 全文检索工作记忆明文计数为 0）、同进程混合载荷审批还原与哈希核对、跨进程重启（新 `ProcessSessionNonce`）混合载荷单字段缺失即返回 `MEM_WORKING_SOURCE_EXPIRED_ON_RESTART`、`ModelProviderCatalog` 路由至实际合规 Provider，以及 **`WorkingMemoryRedactingAuditSink` 包装 `FileAuditSink` 后保留 `IsDurable()==true`、非幂等外部写合法派发与重启后 `FindByEventID` 检索，而包装 `MemoryAuditSink` 后仍被 `SEC_DURABLE_AUDIT_REQUIRED` 拒绝**。

**验证：** 运行 `go test -race -v -count=1 ./registry/...`、`go test -race -v -count=1 -run "TestCSVDiffReportsProvenanceAndPreservesAggregateCompatibility" ./bench/fixtures/...` 与 `go test -race -v -count=1 -run "TestG2MemGuard|TestWorkingMemory|TestModelProviderCatalog" ./runtime/...`，期望全部 PASS 且冻结快照哈希保持 `reg-b8218308dfcd9b95`。

---

## T7: 运行时审批前绑定固化、PEP、托管循环与检查点恢复接入

**文件：** `runtime/approval.go`、`runtime/pep.go`、`runtime/managed_loop.go`、`runtime/recovery.go`、`runtime/g2_mem_runtime_test.go`
**依赖：** T5、T6
**步骤：**
1. 修改 `runtime/approval.go`：支持在 `ApprovalCoordinator` 签发 `ApprovalTicket` 时附带不可变 `MemoryBinding *memory.MemoryMutationBinding`（覆盖 `ScopeKey`/`Action`/`Key`/`ContentSHA256`/`ExpectedVersion`/`ExpectedEpoch`/`InitiatedAtSeq`/`PurgeCutoffSeq`/固定 UTC `ExpiresAt`/`WorkingSources`/`OperationID`），将该绑定摘要纳入 `TICKET_ISSUED` 审计事件并在 `cloneApprovalTicket` 中深拷贝。
2. 修改 `runtime/pep.go`：
   - 扩展权限校验支持 `DomainMemory` 6 动作与目标键前缀校验；
   - 提供可信上下文辅助函数 `WithBoundMemoryMutation(ctx, *memory.MemoryMutationBinding)` 与 `BoundMemoryMutationFromContext(ctx)`，供内核把已核验绑定安全透传给持久变更 handler（不污染 `registry` 包）；
   - 审批批准核验时强制校对 `ApprovalTicket.MemoryBinding` 完整性与防篡改（含 `BindingDigest`、`PayloadDigest`、`InitiatedAtSeq` 与固定 `ExpiresAt`）；
   - 读路径（`sys.mem.working_read`、`sys.mem.fact_read`、`sys.mem.fact_query`、`sys.orch.read_artifact`）关键审计写入失败时故障安全阻断内容返回（0 字节）。
3. 修改 `runtime/managed_loop.go`：
   - `resolveToolDescriptor` / `resolveToolHandler` 支持在业务 `Registry` 之外查找 `SecurityKernelConfig.KernelPrimitives`（物理隔离于冻结 30 工具池）；
   - **签发审批票据前及直通执行前固化可信绑定（严格 L2 锁边界，绝不持 L2 访问 L3 事实库）**：当 `desc` 为 `DomainMemory` 持久化变更工具（`persistent_write`/`persistent_delete`/`persistent_purge`）时：
     1. 在持有 `L2 ManagedInstance.mu` 内捕获当前调用快照（`runID`、`tc` 深拷贝、`desc`、`holderID`、`fencingToken`），并经纯 L6 的 `WorkingMemoryGuard.ExtractAndBindWorkingSources(tc.Args)` 抽取并脱敏工作记忆来源；
     2. **释放 `L2 ManagedInstance.mu`**，调用 `SecurityKernelConfig.MemoryMutationBinder(ctx, runID, tcCopy, desc, workingRefs)` 访问事实库（安全获取 `L3 scopeLock`）固化 `InitiatedAtSeq`、固定绝对 UTC `ExpiresAt` 与完整 `MemoryMutationBinding`；
     3. **重新获取 `L2 ManagedInstance.mu`** 并复验：(a) 调用身份未变（仍处于 `StateRunning`、当前调用 `CallID` 与 `fencingToken` 未变）；(b) 未取消（`ctx.Err() == nil` 且未触发父取消/租约失活）；(c) 未超过任务期限（`m.deadline.IsZero() || m.clock.Now().Before(m.deadline)`）；任一复验失败则立即按取消/超时终止，**绝不签发审批票据、也绝不派发工具**；
     4. 复验全部通过后：走审批挂起时调用 `m.approvals.IssueTicket` 将不可变 `MemoryBinding` 固化写入 `ApprovalTicket.MemoryBinding` 与脱敏后的检查点；直通执行时直接经 `WithBoundMemoryMutation(ctx, binding)` 传入 handler；
   - 工具返回处理处若 `ToolOutput.WorkingMemoryIngresses` 非空且 `WorkingMemoryGuard != nil`，立即经 `RecordToolIngress` 登记所有入站来源；
   - 每次模型出站循环严格按序执行：(a) 若配置 `ModelProviderSelector`，先选定并绑定本次实际出站 `activeProvider` 与 `callParams.ModelID`（无合规模型直接失败，原默认 Provider 调用增量为 0）；(b) 若配置 `MemoryContextInjector`，基于 `activeProvider` 的实际上下文窗口与剩余预算注入记忆上下文，返回 `reliable == false` 时阻断当次调用（模型调用增量为 0），否则立即登记返回的 `workingIngresses` 到 `WorkingMemoryGuard`、合并 `taint` 并标记注入的 `runtime.Message.EphemeralWorkingMemory = true`；(c) 由同一 `activeProvider` 执行 `ModelBudgetGuard.AdmitModelCall` 与 `activeProvider.Invoke`；
   - `buildCheckpointLocked` 在计算检查点摘要前调用 `WorkingMemoryGuard.ScrubCheckpoint(&ckpt)`，保证所有落盘检查点零工作记忆明文。
4. 修改 `runtime/recovery.go`：
   - `hydrateInstanceFromCheckpoint` 复用 `SecurityKernelConfig.KernelPrimitives` 查找 `sys.mem.*` 权威描述符与处理器，并按最新 `AuthorityProvider` 重新收窄策略；
   - 批准恢复含 `ApprovalTicket.MemoryBinding` 的待批持久变更时：**严格沿用原票据中已固化的 `MemoryBinding`（原 `InitiatedAtSeq` 与原固定 `ExpiresAt`，绝不重新读取新 `MutationSeq` 或重算新过期时间！）**；若含 `WorkingSources`，先经 `WorkingMemoryGuard.ResolveWorkingSources` 还原参数并复核 `MemoryBinding.ContentSHA256`（跨重启缺失任一来源直接返回 `MEM_WORKING_SOURCE_EXPIRED_ON_RESTART` 且持久层 0 写入），再经 `WithBoundMemoryMutation(ctx, ticket.MemoryBinding)` 交给批准后的执行段。
5. 新建 `runtime/g2_mem_runtime_test.go`：模块级验证：
   - **Binder 暂停期间触发父取消（L2 释放与重入复验）**：在 `MemoryMutationBinder` 内用同步点暂停，期间发布父取消并放行 Binder，断言返回后**不签发任何审批票据（票据数为 0）、不派发任何工具（工具执行次数为 0）**且实例进入取消态；
   - **待批期间经历删除、清库或 TTL 过期后再批准**：签票前固化原 `InitiatedAtSeq`/`ExpiresAt` 并挂起 → 待批期间分别执行删键、清库或可控时钟推进越过 `ExpiresAt` → 迟到批准恢复仍使用原 `MemoryBinding`，实跑 `LocalFileFactStore` 断言零变更；
   - 自动注入与 `wmart-*` 各自触发挂起去正文 + 审计脱敏 + 混合载荷重启 0 写入；
   - `KernelPrimitives` 首次启动与检查点恢复共用权威查找及恢复重收窄；
   - `ModelProviderSelector` 在原默认模型不合规时仅合规 Provider 收到预算预占与 `Invoke`；
   - 不可靠上下文估算时模型调用增量为 0。

**验证：** 运行 `go test -race -v -count=1 ./runtime/...`，期望全部既有及新增测试 PASS。

---

## T8: 动态组装模型档位硬过滤与出站 Provider 绑定

**文件：** `assembly/types.go`、`assembly/assembler.go`、`assembly/assembler_test.go`
**依赖：** T4、T6、T7
**步骤：**
1. 修改 `assembly/types.go`：`AssemblerOptions` 新增 `ModelProviderCatalog *runtime.ModelProviderCatalog`、`AssemblyTierReq *memory.ModelTierRequirements`、`ExecutionTierReq *memory.ModelTierRequirements`、`MemoryTokenReserve int`；`AssemblyDecisionTrace` 新增 `ModelSelection *memory.ModelSelectionDecision`（`omitempty`）。
2. 修改 `assembly/assembler.go`：
   - 当配置 `ModelProviderCatalog` 时，在组装模型调用前按 `AssemblyTierReq`（含 `RequireJSONMode: true` 与上下文窗口要求）解析实际组装 `assemblyProvider` 与 `modelID`，记录选择与淘汰依据；若无合规模型，在调用前直接返回错误（组装模型调用次数为 0）；
   - 按 `ExecutionTierReq`（含已选工具数、是否需工具调用、上下文窗口含 `MemoryTokenReserve`）解析执行期 `executionModelID` 并绑定至生成 `ExecutionSpec.ModelParams.ModelID`；
   - 未配置 `ModelProviderCatalog` 时保持既有行为 100% 兼容。
3. 扩展 `assembly/assembler_test.go`：验证原默认模型不支持 JSON 模式或工具调用时被硬过滤淘汰，仅合规 Provider 收到组装与执行调用；无合规模型时组装与执行模型调用次数均为 0；`AssemblyDecisionTrace.ModelSelection` 准确记录淘汰原因。

**验证：** 运行 `go test -race -v -count=1 ./assembly/...`，期望全部 PASS。

---

## T9a: 编排器会话记忆管理、独立 `sys.mem.*` 原语与统一产物路由

**文件：** `orchestrator/types.go`、`orchestrator/memory_session.go`、`orchestrator/memory_primitives.go`、`orchestrator/memory_primitives_test.go`
**依赖：** T5、T7、T8
**步骤：**
1. 修改 `orchestrator/types.go`：在 `OrchestratorConfig`、`OrchestrationRequest`、`SubtaskDispatchSpec` 与 `OrchestrationResult` 增补 `MemoryConfig`（含 `Policy`、`ExplicitMode`、`AllowPersistentMemory` 默认 `false`、`Requirements`、`PersistentStore`、`ContextBudget`、`Clock`）、`ModelCatalog`、`SubtaskDispatchSpec.MemoryGrant`（默认零记忆权限）、`MemoryMetrics` 与 `ResolvePendingMemoryMutationRequest`。
2. 新建 `orchestrator/memory_session.go`（实现独立自包含的 `memorySessionState`，不前向依赖 T9b 对 `OrchestrationSession` 的改动）：
   - `newMemorySessionState`：执行模式匹配；当选定 `ModeNone` 时**绝不构造 `WorkingMemoryStore`、绝不打开/创建/读写 `PersistentFactStore` 目录或锁文件（0 记忆存储 I/O）**；当选定 `ModeWorking` 时仅初始化进程内 `WorkingMemoryStore`；当选定 `ModePersistent` 时同时初始化 `WorkingMemoryStore`、`PersistentFactStore` 与 `MemoryArtifactStore`，并将作用域/根级 `MutableAuthorityProvider` 经 `RegisterScopeSync` 绑定至当前 `(PersistentScope, PersistentFactStore)`；
   - `BindMemoryMutation`（实现 `runtime.MemoryMutationBinder`）：供 T7 在签发审批票据前及直通执行前固化绑定——读取 `store.CurrentStateMeta` 获取当前 `MutationSeq` 作为 `InitiatedAtSeq`（清库同时固化 `CutoffSeq`），经会话可控 `Clock` 将相对 `TTL` 固化为绝对 UTC `ExpiresAt`，计算 `ContentSHA256`、`PayloadDigest` 与 `BindingDigest`；
   - `BuildAtomicCommitGuard(auth, ckptStore, runID, holderID, fencingToken, action, key, runDeadline)`：在 `L3 scopeLock` 回调内依次获取 **L4 `auth.WithLockedAuthority`**（校验 `localChain ∩ persistedAuth.EffectiveMemory`）→ **L5 `ckptStore.WithVerifiedFence`**，并调用 `runtime.ResolveAuthoritativeTaskDeadline(ctx, authoritativeRunOrSessionDeadline)` **严格取运行/会话权威记录截止时间与 `ctx.Deadline()` 较早者**传入 `publishFn(authTaskDeadline)`；
   - 工作记忆统一两阶段收口方法（`StopWorkingAccess()` / `PurgeWorking()`）；
   - `ResolvePendingMutation(ctx, ckptStore, auditSink, req) (memory.MutationOutcome, error)`：构造 L5 `VerifyFenceDeadFn` 与故障安全审计回调并委派至 `store.ResolvePendingMutation`。
3. 新建 `orchestrator/memory_primitives.go`：
   - 构建独立 `KernelPrimitives` 注册表（与冻结 30 工具业务注册表物理隔离），注册 `sys.mem.working_read`、`sys.mem.working_write`、`sys.mem.fact_read`、`sys.mem.fact_query`、`sys.mem.fact_write`、`sys.mem.fact_delete`、`sys.mem.scope_purge`；
   - **`sys.mem.fact_write`/`fact_delete`/`scope_purge` 仅负责批准/绑定后的执行段**：强制通过 `runtime.BoundMemoryMutationFromContext(ctx)` 取出已由 T7 固化核验的 `MemoryMutationBinding`（缺失即故障安全报错，绝不在 handler 内重新生成 `InitiatedAtSeq` 或新 `ExpiresAt`）→ 写 `MEM_MUTATION_INTENT` 审计 → `BeginPendingMutation` 获取独占 `ExecutionToken` → 阶段 2 经 `BuildAtomicCommitGuard` 原子提交；
   - `sys.mem.working_read` 与 `wmart-*` 读取通过 `registry.ToolOutput.WorkingMemoryIngresses` 回传纯值 `registry.WorkingMemoryIngressRef`；
   - 扩展 `sys.orch.read_artifact` 统一路由 `art-*`（既有会话产物）、`wmart-*`（校验工作记忆 `working_read` 权限、回传 `WorkingMemoryIngressRef` 并标 `TrustUntrustedData`）与 `memart-*`（经 `MemoryArtifactStore.ReadMemoryArtifact` 逐来源复验读权、仅读/整域动作过滤的历史 `RevocationEvents` 与读审计，标 `TrustUntrustedData`）。
4. 新建 `orchestrator/memory_primitives_test.go`：模块级验证 `ModeNone` 零目录创建与零存储 I/O、`BindMemoryMutation` 固化绑定后由 `sys.mem.*` 执行段消费五阶段提交与防重放、`buildAtomicCommitGuard` 严格取运行记录与 `ctx` 较早截止、`art-*`/`wmart-*`/`memart-*` 路由，以及 `memorySessionState.ResolvePendingMutation` 核实解除（宿主公开入口 `Orchestrator.ResolvePendingMemoryMutation` 在 T9b 接线后再测）。

**验证：** 运行 `go test -race -v -count=1 -run "TestMemoryPrimitives|TestMemorySession" ./orchestrator/...`，期望全部 PASS。

---

## T9b: 编排器全生命周期接线（启动、子任务委派、挂起恢复、接力重组装、正常终态/到期/取消收口）

**文件：** `orchestrator/main_agent.go`、`orchestrator/orchestrator.go`、`orchestrator/suspend.go`、`orchestrator/reassembly.go`、`orchestrator/cancel.go`、`orchestrator/memory_primitives_test.go`
**依赖：** T9a
**步骤：**
1. 修改 `orchestrator/main_agent.go`：
   - 主代理与子任务分别挂载独立 `KernelPrimitives`（按模式裁剪：`ModeNone` 不挂载任何 `sys.mem.*` 原语，`ModeWorking` 仅挂 `sys.mem.working_*`，`ModePersistent` 挂工作+持久原语），确保冻结 30 工具池零变更；
   - 子任务委派默认剥离全部 `DomainMemory` 权限（零隐式记忆继承），仅当 `SubtaskDispatchSpec.MemoryGrant` 显式声明时才授予 `ParentDelegatable ∩ MemoryGrant` 最小记忆权限，且子任务 `scopedAuthProvider` 绝不注册反向覆盖作用域级 `ScopeAuthorityState`。
2. 修改 `orchestrator/orchestrator.go`：
   - 在 `OrchestrationSession` 挂载 `mem *memorySessionState`，会话启动时初始化会话记忆并用保留 `IsDurable()` 与 `FindByEventID` 的 `WorkingMemoryRedactingAuditSink` 包装会话级 `AuditSink`（覆盖主代理、全部子任务及编排器自身写入的每一条审计事件，确保文件审计下非幂等外写照常合法派发且可重启检索）；
   - **主动根任务到期推进（`runtime.AfterDeadline`）**：会话创建时若 `s.deadline` 非零，立即注册受可控时钟（同时支持 `RealClock` 与 `FakeClock`）驱动的根截止触发器 `s.rootDeadlineStop = runtime.AfterDeadline(clk, s.deadline, s.onRootDeadlineExpired)`；到期触发时即使无人调用 `ContinueSession`、审批或核实入口，也主动取消 `rootCtx`、停止审批到期器并**立即调用 `StopWorkingAccess()`**（无滞留执行器即刻 `PurgeWorking()`，有滞留执行器则等最后一个滞留执行器确认退出后再 `PurgeWorking()`）；会话进入任意终态（`COMPLETED`/`FAILED`/`CANCELLED`/`TIMED_OUT`）时幂等调用 `s.rootDeadlineStop()` 解除触发器防泄漏；
   - 将 `KernelPrimitives`、`WorkingMemoryGuard`、`MemoryMutationBinder`、`MemoryContextInjector`（内部调用 `QueryFactsWithProof` / `WorkingMemoryStore` 与 `MemoryContextPruner`）及 `ModelProviderCatalog` 接入主代理与子任务运行配置；
   - 公开宿主权威入口 `(o *Orchestrator) ResolvePendingMemoryMutation(ctx, req) (memory.MutationOutcome, error)`，转发至对应会话/作用域的 `ResolvePendingMutation`；
   - **正常完成、失败与任务到期统一收口**：在会话进入正常终态（`COMPLETED`/`FAILED`）或根任务到期（`TIMED_OUT`）时，统一调用工作记忆停访与清理流程（`StopWorkingAccess()`；无滞留执行器立即 `PurgeWorking()`，有滞留执行器则由最后一个确认退出的执行器回调执行 `PurgeWorking()`）并解除 `rootDeadlineStop`；
   - `OrchestrationResult` 汇总输出 `MemoryMetrics`（`ModeNone` 下读/写/注入/额外模型调用/存储 I/O 五项均为 0）。
3. 修改 `orchestrator/suspend.go` 与 `orchestrator/reassembly.go`：
   - 在全部挂起恢复入口（`SubmitSubtaskApproval`、`DriveExpiredApprovals`、`ResumeSuspendedSubtask`、`ResumeSubtaskAfterSideEffectVerification`）与 `UNDER_PROVISIONED` 单次接力重组装入口统一透传 `KernelPrimitives`、`WorkingMemoryGuard`、`MemoryMutationBinder`、`MemoryContextInjector`、`ModelProviderCatalog`，并基于最新权威授权重新收窄子任务 `scopedAuthProvider` 记忆权限；恢复后会话进入终态时同样触发统一工作记忆收口。
4. 修改 `orchestrator/cancel.go`：
   - 提取并复用统一的工作记忆终止收口入口（覆盖 `CancelSession` 取消与任务到期）：发布取消/到期边界后立即调用 `StopWorkingAccess()`（新工作记忆读写即刻被拒），若确认无滞留执行器（`len(lingering) == 0`）即刻 `PurgeWorking()`，若存在滞留执行器则保留清理权直至最后一个滞留执行器确认退出回调后再执行 `PurgeWorking()`。
5. 扩展 `orchestrator/memory_primitives_test.go`：补充宿主公开入口 `(o *Orchestrator) ResolvePendingMemoryMutation` 的冒烟与权限/证据核验单测。

**验证：** 运行 `go test -race -v -count=1 ./orchestrator/...`，期望全部既有 `G2-Orch` 测试、新增 `T9a` 测试以及新增宿主公开入口 `Orchestrator.ResolvePendingMemoryMutation` 冒烟测试全部 PASS（零回归）。

---

## T10: 端到端 `AC1`–`AC8` 验收套件、全仓竞态、四平台构建与 Gate 1 双冻结哈希回归

**文件：** `orchestrator/g2_mem_test.go`
**依赖：** T9b
**步骤：**
1. 新建 `orchestrator/g2_mem_test.go` 确定性离线端到端验收套件，逐条覆盖 Spec `AC1`–`AC8` 与所有已签核边界场景：
   - **AC1**：三种自适应模式正向选择与依据；`AllowPersistentMemory=false` 默认阻断/降级；`ModeNone` 下读/写/注入/额外模型调用/记忆存储 I/O 五项严格为 0，且检查点、审批、预算与审计照常工作；
   - **AC2**：同/跨主体与同/跨工作区绝对隔离；**正常完成与失败终态后工作记忆均已彻底清理**；**父取消时立即停访、滞留退出后清理**；**被动静置到期验证：会话停在待批/待核实且存在暂停于同步点的滞留执行器时，在无人调用 `ContinueSession`、审批或核实入口的情况下仅推进 `FakeClock` 越过根截止时间，断言工作记忆停访立即生效（新读写被拒）、滞留期间未提前清理、最后执行器退出后才彻底清理**；三条工作记忆入口（`working_read`、自动注入、`wmart-*`）挂起后全部检查点与审计文件 0 明文；混合载荷（仅单字段依赖工作记忆）同进程批准成功、跨进程重启迟到批准返 `MEM_WORKING_SOURCE_EXPIRED_ON_RESTART` 且持久 0 写入；
   - **AC3**：子任务默认无记忆权限、显式 `MemoryGrant` 最小委派、挂起恢复与接力重组装按最新授权重收窄、`sys.mem.*` 与冻结 30 工具池隔离；同键并发写 CAS 确定性线性化；
   - **AC4**：非结构化持久化写被拒；召回事实统一标 `TrustUntrustedData`；**带污点事实持久化并重启后由新任务读取，再尝试受限外发操作仍按污点规则被拦截/触发审批（0 未授权外发）**；带污点持久化写签票前固化精确绑定（含 `InitiatedAtSeq` 与固定 `ExpiresAt`），待批期间经历删键/清库/TTL 过期后再批准仍用原绑定且 0 变更；阶段 2 持有效令牌与旧摘要仅改单字段（含仅调大 `InitiatedAtSeq`）零发布；暂存指针同步后 `BeforeCommitGuard`（真实 `WithVerifiedFence` 并发取消与租约接管）与 `BeforeFinalRename`（仅推进可控时钟越过权威截止[取运行记录与 `ctx` 较早者]与 TTL）均 0 事实变更；
   - **AC5**：按动作独立撤权（仅撤读不挡独立写、仅撤写不挡合法读）；**通过标准 Go 子进程测试助手（`exec.Command(os.Args[0], ...)`）启动两个真正独立的 OS 进程（进程 A 与进程 B）共享同一 `LocalFileFactStore` 目录**，验证 A 撤写后持旧授权的 B 更新无关授权分量（`SystemCeiling`）仍写 0 变更，A 撤读后 B 读 0 字节；删除/清库/TTL 过期重启后仍不可见；过期前旧写不能复活；迟到清库（`CutoffSeq`）完整保护发起后新增事实；
   - **AC6**：三项上下文预算裁剪与大对象卸载；不可靠估算时被拒绝调用增量为 0；跨重启 `memart-*` 含未撤权对照（重启可读）+ 仅撤写权对照（仍可读）+ 撤读权实验组（期间不访问 → 重启 → 重授读权后直接读有效事实成功、旧 `memart-*` 仍结构化失效 0 内容）；多来源任一失效整引用失效；`ModelProviderCatalog` 绑定真实出站 Provider（原默认不合规模型 0 调用，仅合规 Provider 收到预算预占与调用）；
   - **AC7**：全链路审计覆盖与脱敏；读路径审计失败 0 字节返回；持久变更故障三态（提交前失败清理孤儿快照并自动转 `AbortedOps`、重开存储仍为 `Aborted` 且下一次合法提交成功；已提交丢响应不重放且反映已提交；未确认崩溃在同 ID 重提时冻结、另一根任务与重开存储冲突操作返 `MEM_PENDING_MUTATION_CONFLICT`、拒绝凭内容哈希 `CONFIRM_COMMITTED`、通过宿主公开入口 `Orchestrator.ResolvePendingMemoryMutation` 凭严格证据解冻并阻断僵尸补交）；
   - **AC8**：全量测试零外网、零第三方依赖、并发 `-race` 无竞态且 Gate 1 双冻结哈希零漂移。
2. 执行全仓验证命令（见下方验证项），并清理临时 Gate 1 批次输出目录。

**验证：**
1. 检查 `go.mod` 零第三方外部依赖；
2. `go vet ./...`；
3. 四平台交叉构建：`$env:GOOS="windows"; $env:GOARCH="amd64"; go build ./...; $env:GOOS="linux"; $env:GOARCH="amd64"; go build ./...; $env:GOARCH="arm64"; go build ./...; $env:GOOS="darwin"; $env:GOARCH="arm64"; go build ./...; Remove-Item Env:GOOS, Env:GOARCH`；
4. 全仓测试与三轮核心包竞态：`go test -count=1 ./...`、`go test -race -count=1 ./...`、`go test -race -count=3 ./memory/... ./runtime/... ./orchestrator/...`；
5. Gate 1 离线冒烟、预检与 72 次 fake 批次回归，核对冻结注册表哈希 `reg-b8218308dfcd9b95` 与 B1 静态专家映射哈希 `38cfaa3ac4b0b82eff45953d07584936f87cb9c331a5e22bd2fa3f0ae1bbc4c1` 严格一致。

---

## 执行顺序

```
T1 (security/)
 └── T2 (memory/ 基础类型 + 作用域 + 匹配器 + 工作记忆)
      └── T3a (memory/ 跨平台文件锁 + LocalFileFactStore 事务/未决/边界)
           ├── T3b (memory/ 跨重启 memart-* 产物存储)
           │    └── T4 (memory/ 上下文预算裁剪 + 模型档位过滤)
           │         └── T6 (runtime/ 类型 + ModelProviderCatalog + 工作记忆三入口/审计守卫)
           └── T5 (runtime/ WithVerifiedFence + 跨进程授权同步 + 权威截止取较早者) [可与 T3b/T4 并行]
                └── T7 (runtime/ PEP + managed_loop + recovery 集成) [依赖 T5 + T6]
                     └── T8 (assembly/ 模型档位硬过滤与出站绑定)
                          └── T9a (orchestrator/ 会话记忆 + 独立 sys.mem.* 原语 + 统一产物路由)
                               └── T9b (orchestrator/ 全生命周期接线: 启动/委派/恢复/接力/取消)
                                    └── T10 (端到端 AC1–AC8 + 全仓 -race + 四平台构建 + Gate 1 双冻结哈希回归)
```
