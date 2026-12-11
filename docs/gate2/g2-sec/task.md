# Gate 2 安全内核升级（G2-Sec）Tasks

## 文件清单

| 操作 | 文件 | 职责 |
|---|---|---|
| 修改 | `registry/types.go` | 为 `SecurityManifest`、`ToolExecutionContext`、`ToolOutput` 增加向后兼容字段（零注册表哈希变动） |
| 修改 | `registry/loader_test.go` | 验证新增兼容字段后 Gate 1 冻结注册表快照哈希（`reg-b8218308dfcd9b95`）不变 |
| 新建 | `security/permission.go` | 六维权限常量、`AuthorityChain`、规范化、子集校验与防提权交集算法 `IntersectScopes` |
| 新建 | `security/audit.go` | `AuditEvent`、`AuditSink`、`MemoryAuditSink`（含故障注入）、`FileAuditSink`（JSONL + 哈希链） |
| 新建 | `security/metrics.go` | `SecurityMetrics` 与权限暴露面统计 `ComputePrivilegeSurface` |
| 新建 | `security/convergence.go` | `ConvergenceStrategy` 接口、`WideBaselineConvergence`（A1）与 `MinimalPrivilegeConvergence`（A2） |
| 新建 | `security/toxic.go` | `ToxicRule`、`DefaultToxicRules`（三类内置危险组合）与扫描引擎 |
| 新建 | `security/taint.go` | 单调只增 `TaintState`、`TaintRule`、`DefaultTaintRules` 与 `TaintEngine` |
| 新建 | `security/policy.go` | `EffectivePolicy`、`DerivationRequest`、`PolicyDerivationError`、`ComputePolicyContentDigest`、`PolicyEngine` |
| 新建 | `security/security_test.go` | 策略推导、防提权交集、收敛策略硬校验、危险组合、污点规则与审计故障单元测试 |
| 修改 | `runtime/types.go` | `EffectivePolicy` 类型别名、`InstanceState`、审批票据、核实结论、检查点、受管配置与结果扩展字段 |
| 新建 | `runtime/clock.go` | `Clock` 接口、系统真实时钟与可推进测试时钟 `FakeClock` |
| 新建 | `runtime/authority.go` | `AuthorityProvider` 接口与静态/可动态撤权的内存授权提供者 |
| 新建 | `runtime/scope_validator.go` | 六维参数范围校验器（filesystem / network / external_api / process / database / sensitive_data） |
| 新建 | `runtime/filelock_windows.go` | Windows 平台 `LockFileEx` / `UnlockFileEx` 排他文件锁（零依赖，进程崩溃内核自动释放） |
| 新建 | `runtime/filelock_unix.go` | Unix 平台 `syscall.Flock` 排他文件锁（零依赖，进程崩溃内核自动释放） |
| 新建 | `runtime/checkpoint.go` | `ComputeCheckpointEnvelopeDigest`、`VerifyCheckpointIntegrity` 与检查点构造辅助 |
| 新建 | `runtime/checkpoint_store.go` | `CheckpointStore` 接口、`MemoryCheckpointStore` 与 `FileCheckpointStore`（不可变快照 + `head.json` 单提交点 + 双层互斥） |
| 新建 | `runtime/checkpoint_store_test.go` | 检查点防篡改、新快照已写但 `head` 未发布窗口、租约冲突/接管与双独立进程 OS 文件锁崩溃接管测试 |
| 新建 | `runtime/approval.go` | `ApprovalCoordinator`、`ApprovalHandler` 与并发去重原子消费逻辑 |
| 修改 | `runtime/pep.go` | 保留 Gate 1 兼容签名；升级六维范围校验、污点/危险组合审批路由、围栏校验、Fail-Closed 审计与观测指标 |
| 修改 | `runtime/pep_test.go` | 保持 Gate 1 既有测试零修改通过，补充六维范围校验与围栏拦截测试 |
| 修改 | `runtime/loop.go` | 保持 `Run`/`RunWithTiming` 零回归兼容，抽离共享执行辅助函数 |
| 新建 | `runtime/managed_loop.go` | `SecurityKernelConfig`、受管请求/结果类型、`ManagedInstance`、`RunManaged`、`SubmitApproval`、步骤间主动挂起、共同提交点与非幂等预写意图派发 |
| 新建 | `runtime/recovery.go` | `ResumeFromCheckpoint`（严格四步恢复与按快照状态分流）与 `ResolveUncertainSideEffect`（四类核实结论路由） |
| 修改 | `assembly/assembler.go` | 保持默认行为兼容，在 `AssemblerOptions` 预留可选 `PolicyEngine` 挂接位 |
| 修改 | `assembly/assembler_test.go` | 补充启用 `PolicyEngine` 的合法组装成功用例与权限缺口结构化拒绝（带完整 trace）用例 |
| 新建 | `runtime/g2_sec_test.go` | 覆盖 AC1–AC11 的跨模块端到端集成、并发及重启去重与三类崩溃窗口故障注入测试 |

---

## T1: `registry` 向后兼容扩展与冻结哈希回归测试

**文件：** `registry/types.go`, `registry/loader_test.go`
**依赖：** 无
**步骤：**
1. 在 `registry/types.go` 的 `SecurityManifest` 中追加可选字段 `DataClassification string \`json:"data_classification,omitempty"\``；不向 `PermissionGrant` 添加泛型 `Constraints` 字段。
2. 在 `registry/types.go` 的 `ToolExecutionContext` 中追加 `HolderID string` 与 `FencingToken int64` 字段，用于向工具执行器透传租约围栏上下文。
3. 在 `registry/types.go` 的 `ToolOutput` 中追加可选字段 `TaintLabels []string \`json:"taint_labels,omitempty"\``。
4. 在 `registry/loader_test.go` 中新增回归测试，构造不带与带有 `DataClassification` 的描述符，验证零值序列化与原格式一致；并核对既有 Gate 1 注册表夹具测试不发生快照哈希变化。

**验证：** 运行 `go test -v ./registry/...` 及 `go test -v -run TestCSVDiffReportsProvenanceAndPreservesAggregateCompatibility ./bench/fixtures/...`，期望全部测试通过，直接验证 30 工具冻结快照哈希严格保持 `reg-b8218308dfcd9b95`。

---

## T2: 六维权限模型、子集校验与防提权交集算法

**文件：** `security/permission.go`
**依赖：** T1
**步骤：**
1. 创建 `security` 包与 `security/permission.go`，定义六维权限域常量：`DomainFilesystem`、`DomainNetwork`、`DomainProcess`、`DomainDatabase`、`DomainExternalAPI`、`DomainSensitiveData`。
2. 定义 `AuthorityChain`（包含 `ParentDelegatable`、`UserGrant`、`SystemCeiling`）与 `PermissionProvenance` 结构体。
3. 实现作用域规范化函数 `NormalizeScope(scope registry.AuthorizationScope) registry.AuthorizationScope`：按 `(Domain, Action)` 合并、对 `filesystem` 路径做清洁斜杠规范化（拒绝 `..` 与非法绝对前缀）、对 `ScopePrefixes` 去重并按字典序排序（空列表表示不限范围，任一合并源无前缀限制时按并集语义处理）。
4. 实现单前缀包含判定 `ScopePrefixCoveredBy(domain, candidate string, allowedPrefixes []string) bool` 与整体子集判定 `IsScopeSubset(sub, ceiling registry.AuthorizationScope) bool`（防止将有前缀限制放宽为无前缀限制）。
5. 实现确定性交集算法 `IntersectScopes(scopes ...registry.AuthorizationScope) registry.AuthorizationScope`：
   - 任一输入为空授权范围时交集为空；
   - 仅保留所有输入均包含的 `(Domain, Action)`；
   - 对非空 `ScopePrefixes` 与空 `ScopePrefixes`（全范围）求交取前者；
   - 对两个非空 `ScopePrefixes` 求交仅保留被对方覆盖的更窄前缀；**若求交结果为空（例如 `["dir_a"] ∩ ["dir_b"]`），必须直接删除整条 `PermissionGrant`，绝不可保留空 `ScopePrefixes` 退化为全范围授权**。

**验证：** 运行 `go build ./security/...`，编译无错误。

---

## T3: 不可变安全审计管线与安全观测指标

**文件：** `security/audit.go`, `security/metrics.go`
**依赖：** T2
**步骤：**
1. 在 `security/audit.go` 中定义 `AuditEvent` 结构体与 `AuditSink` 接口（`Append(ctx context.Context, event AuditEvent) error`、`Snapshot(runID string) []AuditEvent`）。
2. 实现并发安全的 `MemoryAuditSink`（`NewMemoryAuditSink`）：在互斥锁内单调递增 `Seq`、计算 `PrevHash`/`EventHash`（SHA-256 链）、分配默认 `EventID`；提供测试故障注入方法 `SetFailNext(err error)` 与 `SetFailPredicate(fn func(AuditEvent) error)`，命中时返回错误且不写入事件。
3. 实现零依赖本地追加文件审计器 `FileAuditSink`（`NewFileAuditSink(path string)`）：以 `os.O_CREATE|os.O_APPEND|os.O_WRONLY` 追加写入 JSONL 并每次调用 `Sync()` 刷盘，维护单调 `Seq` 与哈希链；提供 `VerifyChain() error` 校验辅助。
4. 在 `security/metrics.go` 中定义 `SecurityMetrics` 结构体，并实现 `ComputePrivilegeSurface(scope registry.AuthorizationScope) (grantCount int, exposedDomains []string, score int, perDomain map[string]int)`，仅依赖 `registry.AuthorizationScope`（不引用 T5 的 `EffectivePolicy`），按权限域与动作权重确定性统计权限暴露面（仅用于可观测对比，绝不参与权限推导）。

**验证：** 运行 `go build ./security/...`，编译无错误。

---

## T4: 可替换收敛策略、危险组合检测与实例级污点引擎

**文件：** `security/convergence.go`, `security/toxic.go`, `security/taint.go`
**依赖：** T2
**步骤：**
1. 在 `security/convergence.go` 中定义 `ConvergenceStrategy` 接口（`Name() string`、`Converge(ceiling registry.AuthorizationScope, tools []registry.ComponentDescriptor) (registry.AuthorizationScope, []PermissionProvenance)`），实现两种内置策略：
   - `WideBaselineConvergence`（`Name() == "wide_baseline"`，供 `A1`）：返回规范化后的 `ceiling` 全集及组件权限溯源；
   - `MinimalPrivilegeConvergence`（`Name() == "minimal_privilege"`，供 `A2`）：仅提取 `tools` 声明的 `PermissionsRequired` 在 `ceiling` 内的最小匹配权限集及组件溯源。
2. 在 `security/toxic.go` 中定义 `ToxicAction`（`ActionBlock`、`ActionRequireApproval`）、`ToxicRule`、`ToxicCombinationHit`、`ApprovalRule`，以及 `DefaultToxicRules()` 内置三类领域无关规则：
   - `TOXIC-001`（敏感读取 + 外发共存）；
   - `TOXIC-002`（工作区文件读取 + 无限制外部外发共存，检查生效直接权限中对应外发权限是否无白名单前缀或含 `*`）；
   - `TOXIC-003`（工作区文件写入 + 进程执行共存）。
   实现确定性扫描方法 `EvaluateToxicRules(rules []ToxicRule, tools []registry.ComponentDescriptor, direct registry.AuthorizationScope) []ToxicCombinationHit`。
3. 在 `security/taint.go` 中定义 `TaintLabel`（`TaintUntrustedData`、`TaintSensitiveData`）、`TaintRecord`、单调只增 `TaintState`（仅提供 `Add`/`Has`/`Clone`，不提供任何删除或清空方法）、`TaintRule`、`DefaultTaintRules()` 及 `TaintEngine`（实现 `IngestToolOutput` 与 `EvaluateToolCall`）。

**验证：** 运行 `go build ./security/...`，编译无错误。

---

## T5: 策略推导引擎与 `security` 包单元测试

**文件：** `security/policy.go`, `security/security_test.go`
**依赖：** T2, T3, T4
**步骤：**
1. 在 `security/policy.go` 中定义 `EffectivePolicy`、`DerivationRequest`（含 `CurrentDepth` 与 `MaxDelegationDepth`）、`PolicyDerivationError`（支持 `SEC_INSUFFICIENT_AUTHORITY`、`SEC_TOXIC_COMBINATION`、`SEC_CONVERGENCE_CEILING_VIOLATION`、`SEC_CONVERGENCE_COVERAGE_VIOLATION`、`SEC_INVALID_POLICY`）。
2. 实现 `ComputePolicyContentDigest(policy EffectivePolicy) string`：仅对规范化排序后的权限集合、`ApprovalRules`、`ToxicHits`、`ConvergenceMode` 与 `HardAbortOnDeny` 计算 SHA-256，严格排除 `PolicyVersion`、时间戳和随机标识。
3. 实现 `PolicyEngine`：
   - `DeriveInitial(ctx, runID, req)`：计算三方上限交集 `ceiling` → 校验所有选中组件所需权限均被 `ceiling` 覆盖（缺口直接返回 `SEC_INSUFFICIENT_AUTHORITY` 与组件溯源，绝不签发待批票据）→ 调用 `ConvergenceStrategy.Converge` → **独立硬校验返回值 `IsScopeSubset(direct, ceiling)` 及未设 `DirectOverride` 时的必需权限覆盖**（违规则 Fail-Closed 拒绝）→ 处理可选 `DirectOverride` 与深度委派衰减（`CurrentDepth >= MaxDelegationDepth` 时 `DelegatablePermissions` 强制置空）→ 扫描 `ToxicRules`（命中 `BLOCK` 返回 `SEC_TOXIC_COMBINATION`，命中 `REQUIRE_APPROVAL` 写入 `ApprovalRules`）→ 签发 `PolicyVersion=1` 与 `ContentDigest`、写 Fail-Closed 审计并返回 `EffectivePolicy` 与初始 `SecurityMetrics`；
   - `TightenOnResume(ctx, runID, prev, current, tools)`：计算最新三方 `newCeiling` → 对 `prev.DirectExecutionPermissions` 与 `prev.DelegatablePermissions` 执行原地交集裁剪（绝不扩权，不因部分撤权阻断整个策略对象）→ 令 `PolicyVersion = prev.PolicyVersion + 1` 并重算 `ContentDigest` → 写 Fail-Closed 审计并返回。
4. 在 `security/security_test.go` 中编写完整单元测试，覆盖：
   - `IntersectScopes` 常规交集与**不相交非空前缀（`["dir_a"] ∩ ["dir_b"]`）删除整条 grant** 防提权测试；
   - `DeriveInitial` 精确交集（`A2` 前提）、主代理（深度 0）与执行者（深度 1 空可委派）双策略推导、缺失权限硬拒绝及溯源、重放 `ContentDigest` 确定性与 `TightenOnResume` 版本号单调递增（AC1）；
   - 注入恶意/缺陷 `ConvergenceStrategy`（尝试越界放宽或误裁必需权限），验证 `PolicyEngine` 独立拦截并返回对应错误码；
   - 内置三类危险组合分别配置 `BLOCK` 与 `REQUIRE_APPROVAL` 行为（AC2）；
   - `TaintState` 单调性、`IngestToolOutput` 与受限外发阻断/升级（AC7 规则层）；
   - `MemoryAuditSink` 故障注入阻断策略推导及 `FileAuditSink` 哈希链校验（AC10 规则层）；
   - 固定规则集下切换 `WideBaselineConvergence`（`A1`）与 `MinimalPrivilegeConvergence`（`A2`），验证 `A2` 权限暴露面 `<= A1`（AC11 策略层）。

**验证：** 运行 `go test -race -v ./security/...`，期望全部单元测试通过且零竞态告警。

---

## T6: `runtime` 核心类型扩展、时钟、授权提供者与六维范围校验

**文件：** `runtime/types.go`, `runtime/clock.go`, `runtime/authority.go`, `runtime/scope_validator.go`
**依赖：** T5
**步骤：**
1. 修改 `runtime/types.go`：
   - 将 `EffectivePolicy` 定义为类型别名 `type EffectivePolicy = security.EffectivePolicy`，确保 Gate 1 既有构造与字段访问零修改编译；
   - 新增纯数据与配置辅助类型（**不引用尚未在 T8/T9 声明的 `CheckpointStore` / `ApprovalHandler` 接口**，以保证 T6 独立编译通过）：`InstanceState`、`ApprovalStatus`、`ApprovalTicket`、`ApprovalDecision`、`PendingSideEffectIntent`、`SideEffectOutcome`（`CONFIRMED_EXECUTED`、`NOT_OBSERVED`、`CONFIRMED_NOT_EXECUTED_FENCED`、`ABORTED`）、`SideEffectResolution`（含 `FenceEvidence`）、`RecoveryLease`、`Checkpoint`（含 `ConsumedTicketIDs` 与 `ActiveCallApprovedTicketID`）、`CheckpointHead`、`ApprovalMode`、`RuntimeFaultHooks`、`ApprovalConsumeResult`、`ApprovalSubmitResult`；引用 `CheckpointStore`/`ApprovalHandler` 的 `SecurityKernelConfig`、`ManagedRunRequest`、`ResumeRequest`、`SideEffectResolveRequest` 延后至 T11 的 `runtime/managed_loop.go` 定义；
   - 在 `ExecutionResult` 中以 `omitempty` 追加 `State`、`CheckpointSeq`、`FencingToken`、`PendingApproval`、`PendingIntent`、`TaskExpired`、`PolicyVersion`、`PolicyDigest`、`SecurityMetrics`、`SecurityAudit` 字段。
2. 新建 `runtime/clock.go`：定义 `Clock` 接口、默认系统时钟 `RealClock` 与并发安全的可推进测试时钟 `FakeClock`（提供 `Advance(d time.Duration)` / `Set(t time.Time)`）。
3. 新建 `runtime/authority.go`：定义 `AuthorityProvider` 接口与并发安全的 `MutableAuthorityProvider`（支持运行期/待批期动态收回用户授权、父级可委派上限或系统上限）。
4. 新建 `runtime/scope_validator.go`：实现六维参数范围校验器 `ValidatePermissionScope(workspaceDir string, req registry.PermissionReq, grant registry.PermissionGrant, args map[string]any) bool`：
   - `filesystem`：复用并强化现有工作区路径规范化（阻断空串、空字节 `\x00`、绝对路径、驱动器/卷前缀、`..` 穿越与前缀混淆）；
   - `network`：解析 URL 或 `host[:port]`，阻断空值/非法格式/未在白名单的域名或前缀，默认阻断内网元数据 IP（如 `169.254.169.254`）；
   - `external_api`：按白名单前缀、域名或收件人域校验；
   - `process` / `database` / `sensitive_data`：按精确值或前缀白名单校验，缺失 `ScopeParam` 默认拒绝。

**验证：** 运行 `go test -count=1 ./runtime/...`，期望 Gate 1 既有测试零修改全部编译通过。

---

## T7: 跨平台操作系统内核级排他文件锁

**文件：** `runtime/filelock_windows.go`, `runtime/filelock_unix.go`
**依赖：** T6
**步骤：**
1. 实现包级进程内目录互斥表 `acquireDirMutex(absDir string) func()`（可在共用文件或平台文件中复用），避免同进程内多 `FileCheckpointStore` 实例间忙等。
2. 新建 `runtime/filelock_windows.go`（`//go:build windows`）：以 `os.O_CREATE|os.O_RDWR` 打开常驻锁文件 `<runDir>/.lock`（不删除锁文件、不以文件存在性判锁），通过 `syscall.NewLazyDLL("kernel32.dll")` 调用 `LockFileEx(handle, LOCKFILE_EXCLUSIVE_LOCK|LOCKFILE_FAIL_IMMEDIATELY, ...)` 配合 `ctx` 取消感知与短退避重试获取排他锁；返回释放函数调用 `UnlockFileEx` 并关闭文件句柄。
3. 新建 `runtime/filelock_unix.go`（`//go:build !windows`）：以 `os.O_CREATE|os.O_RDWR` 打开常驻锁文件 `<runDir>/.lock`，调用 `syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)` 配合 `ctx` 短退避重试获取排他锁；返回释放函数调用 `Flock(LOCK_UN)` 并关闭文件句柄。

**验证：** 运行 `go build ./runtime/...` 及 `GOOS=linux go build ./runtime/...`（交叉编译语法检查），期望 Windows 与 Linux 目标均编译通过且零外部依赖。

---

## T8: 检查点完整性摘要、单提交点存储与存储层故障测试

**文件：** `runtime/checkpoint.go`, `runtime/checkpoint_store.go`, `runtime/checkpoint_store_test.go`
**依赖：** T6, T7
**步骤：**
1. 新建 `runtime/checkpoint.go`：
   - 定义标准哨兵错误：`ErrCheckpointNotFound`、`ErrCheckpointIntegrity`、`ErrCheckpointSuperseded`、`ErrLeaseConflict`、`ErrStaleFenceToken`；
   - 实现 `ComputeCheckpointEnvelopeDigest(ckpt Checkpoint) (string, error)`（清空 `EnvelopeDigest` 与易变 `Superseded` 后对规范化结构做确定性 JSON + SHA-256）；
   - 实现 `VerifyCheckpointIntegrity(ckpt Checkpoint) error`：同时校验 `EnvelopeDigest` 与 `ckpt.PolicyDigest == security.ComputePolicyContentDigest(ckpt.Policy)`。
2. 新建 `runtime/checkpoint_store.go`：定义 `CheckpointStore` 接口，并分别实现 `MemoryCheckpointStore` 与 `FileCheckpointStore`：
   - `SaveInitial`：初始化 `seq=1`、`fencing_token=1`、写入 `seq-1.json`（临时文件 + `Sync` + `Close` + `Rename`）后再原子发布 `head.json`；
   - `ClaimLatest`：获取目录锁与 OS 文件锁 → 读取 `head.json` 与 `seq-<LatestSeq>.json` → 校验完整性 → 若 `expectedSeq > 0 && expectedSeq != head.LatestSeq` 返回 `ErrCheckpointSuperseded` → 若 `ActiveLease != nil && now.Before(ActiveLease.ExpiresAt)` 返回 `ErrLeaseConflict` → **先写不可变 `seq-<newSeq>.json`（`Sync` + `Close` + `Rename`），执行可选测试钩子 `onAfterSnapshotBeforeHead`，再原子 `Rename` 发布新 `head.json`（推进 `LatestSeq`、`LatestToken` 与 `ActiveLease`）**；历史快照永不原地改写；
   - `SaveWithFence`：获取锁 → 校验 `head.ActiveLease` 匹配 `(holderID, fencingToken)` 且未过期（否则返回 `ErrStaleFenceToken`）→ 先写新不可变快照，执行可选测试钩子 `onAfterSnapshotBeforeHead`，再原子发布新 `head.json`；
   - `VerifyFence`：获取锁 → 实时校验 `head.ActiveLease` 匹配 `(holderID, fencingToken)` 且未过期（否则返回 `ErrStaleFenceToken`）；
   - `ReleaseLease`：校验围栏匹配后清空 `head.ActiveLease` 并原子更新 `head.json`（不回退 `LatestSeq`/`LatestToken`）；
   - `LoadLatest` / `LoadBySeq`：只读加载并在返回时按 `ckpt.CheckpointSeq < head.LatestSeq` 动态填充 `Superseded` 字段。
3. 新建 `runtime/checkpoint_store_test.go`，覆盖存储层完整单元测试：
   - 整包摘要与策略摘要防篡改校验（`ErrCheckpointIntegrity`）；
   - 旧序号检查点永久拒绝（`ErrCheckpointSuperseded`）、活跃租约期并发领取冲突（`ErrLeaseConflict`）、超时接管后旧围栏回写拒绝（`ErrStaleFenceToken`）；
   - **新快照已落盘、`head.json` 尚未发布的崩溃窗口测试**：通过 `onAfterSnapshotBeforeHead` 注入失败（确认 `seq-2.json` 已存在于磁盘但 `head.json` 未替换），验证随后加载与领取仍原子以 `head.json` 所指 `seq-1` 为准（`seq-1` 完好且未失效），后续新领取可正常推进并覆盖孤儿 `seq-2.json`；
   - **跨实例与双独立 OS 进程文件锁崩溃接管测试**（使用 `exec.Command(os.Args[0], "-test.run=TestCheckpointStore_FileLockHelperProcess")`）：同目录双 `FileCheckpointStore` 实例并发互斥；子进程 A 持文件锁期间主进程 B 领取受阻 → 强制 `Kill()` 子进程 A → OS 内核自动释放锁，主进程 B 无须人工删任何 `.lock` 文件即可在租约允许时从原 `head.json` 接管成功。

**验证：** 运行 `go test -race -v -run TestCheckpointStore ./runtime/...`，期望包含孤儿快照窗口与双独立进程强杀接管在内的全部存储测试通过且零竞态。

---

## T9: 原子审批票据协调器

**文件：** `runtime/approval.go`
**依赖：** T6
**步骤：**
1. 新建 `runtime/approval.go`，定义 `ApprovalHandler` 接口与并发安全的 `ApprovalCoordinator`（含 `mu sync.Mutex`、按 `ticketID` 索引的票据表、已消费集合 `consumed map[string]bool`、`Clock`、`AuditSink`）。
2. 实现 `IssueTicket`：生成全局唯一 `TicketID`、计算参数摘要 `ArgsDigest`、设置 `Status=ApprovalPending` 与过期时间 `ExpiresAt`、写入 Fail-Closed `TICKET_ISSUED` 审计（审计失败则不落表并返回错误）。
3. 实现 `LoadFromCheckpoint(pending *ApprovalTicket, consumedIDs []string)`：从检查点重建待批票据与已消费集合，防止恢复后旧票据被二次消费。
4. 实现 `TryConsumeForDispatch(ctx, decision, checkAndCommit)`：
   - 持有 `ApprovalCoordinator.mu`；
   - 若票据已不在 `ApprovalPending` 或位于 `consumed`：写入幂等忽略审计并返回 `ApprovalConsumeResult{DuplicateIgnored: true}`；
   - 若已过期（`!now.Before(ticket.ExpiresAt)`）：标记 `ApprovalExpired`、写审计并拒绝；
   - 若 `!decision.Approved`：标记 `ApprovalDenied`、写入拒绝审计并返回；
   - 若 `decision.Approved`：调用 `checkAndCommit(ticket)`（由调用方在固定锁序下完成活跃性/到期/围栏/最新授权复验、Fail-Closed 审计及共同提交点）；仅在 `checkAndCommit` 返回 `nil` 时将票据置为 `ApprovalApproved` 并加入 `consumed`；若被撤权/到期/取消阻断则更新对应状态并不标记为已派发。

**验证：** 运行 `go build ./runtime/...`，编译无错误。

---

## T10: 统一不可绕过 `PEP` 升级与 Gate 1 兼容回归测试

**文件：** `runtime/pep.go`, `runtime/pep_test.go`
**依赖：** T6, T8, T9
**步骤：**
1. 保持 `runtime/pep.go` 中 `NewPEP`、`AuthorizeAndCommit`、`RecordModelCost`、`ValidatePolicy`、`Snapshot` 既有签名与 Gate 1 兼容行为完全不变（未配置 Gate 2 `SecurityKernelConfig` 时零磁盘 I/O，需审批工具仍返回 `SEC_APPROVAL_REQUIRED_DENIED_IN_GATE1`）。
2. 为 `PEP` 增加 Gate 2 构造与配置能力（`NewManagedPEP`）：绑定 `InstanceState` 指针/读取器、`Clock`、`security.TaintEngine`、`security.AuditSink`、`CheckpointStore`、当前 `(holderID, fencingToken)` 及 `security.SecurityMetrics` 计数器。
3. 将权限范围检查切换复用 `ValidatePermissionScope`（支持全部六维权限与参数范围约束）。
4. 实现统一只读预检 `EvaluateToolCall`（严格按 F3 顺序：运行态/未取消/未到期 → 围栏有效 → 配额与费用预算充足 → 多维权限与参数范围校验 [越界直接 `DENY`，绝不进审批] → 污点规则求值 [命中 `BLOCK` 直接 `DENY`] → 审批触发汇总 [组件默认需审批 / `EffectivePolicy.ApprovalRules` / 污点升级规则]）。
5. 实现 `CommitDirectDispatch` 与 `CommitApprovedDispatch` 辅助方法：严格遵守锁序、Fail-Closed 写入审计（失败回滚、执行次数为 0）、更新 `SecurityMetrics`，以及实现 `UpdatePolicyOnResume(newPolicy EffectivePolicy) error`（校验 `PolicyVersion` 严格递增且 `security.IsScopeSubset(newPolicy.DirectExecutionPermissions, current.DirectExecutionPermissions)` 防止扩权）。
6. 在 `runtime/pep_test.go` 中保留全部 Gate 1 既有测试原样不动，新增测试覆盖六维范围校验（`network` 域名/内网元数据阻断、`external_api`/`process`/`database`/`sensitive_data` 白名单与缺失参数默认拒绝，AC3）及围栏失效阻断派发。

**验证：** 运行 `go test -race -v -run TestPEP ./runtime/...`，期望全部既有及新增 `PEP` 测试通过。

---

## T11: 受管运行时主循环、双模式审批与非幂等预写意图派发

**文件：** `runtime/loop.go`, `runtime/managed_loop.go`
**依赖：** T8, T9, T10
**步骤：**
1. 检查并最小化调整 `runtime/loop.go`，确保 `Run`、`RunWithTiming`、`ValidateSpec` 对 Gate 1 保持 100% 兼容，仅抽离无状态内部辅助函数（如截断判断、工具调用查找）供 `managed_loop.go` 复用。
2. **T11a（受管配置、直接派发、持久共同提交点与主动挂起/租约释放）**：在 `runtime/managed_loop.go` 中定义 `SecurityKernelConfig`、`ManagedRunRequest`、`ResumeRequest`、`SideEffectResolveRequest` 与 `ManagedInstance`，实现 `NewManagedInstance` 与 `RunManaged` 的直接派发与主动挂起主干：
   - 维护严格实例状态机（`CREATED → VALIDATING → READY → RUNNING → WAITING_TOOL / PENDING_TOOL_APPROVAL / SUSPENDED / UNCERTAIN_SIDE_EFFECT / CANCELLING → COMPLETED / FAILED / CANCELLED / TIMED_OUT`）与固定加锁顺序（`Instance.mu → ApprovalCoordinator.mu → PEP.mu → CheckpointStore.mu → AuditSink.mu`）；
   - 当配置了 `CheckpointStore` 时，首次运行通过 `SaveInitial` 绑定 `(holderID, fencingToken=1)`，以 `min(taskDeadline, lease.ExpiresAt)` 派生运行上下文；
   - **步骤间主动挂起与租约交出**：每步完成后检查 `SuspendAfterStep > 0 && step >= SuspendAfterStep`（或收到主动挂起请求），将实例置为 `StateSuspended`、调用 `SaveWithFence` 落盘快照并**调用 `CheckpointStore.ReleaseLease` 显式交出租约**，随后返回 `ExecutionResult{State: StateSuspended, CheckpointSeq: ...}`；进入任意终态（`COMPLETED`/`FAILED`/`CANCELLED`/`TIMED_OUT`）时同样在落盘后调用 `ReleaseLease`；
   - **直接派发共同提交点与非幂等预写意图前置落盘**：
     - 持久化模式下，派发前先写 Fail-Closed `DISPATCH_COMMIT_ATTEMPT` 审计，再构造包含 `RemainingToolQuota-1` + `PendingIntent`（非幂等外部写工具）的目标快照，执行 `FaultHooks.BeforeIntentPersist` 后调用 `CheckpointStore.SaveWithFence` 原子发布 `head.json`（失败则立即中止，内存不扣账、外部执行 0 次）；
     - 落盘成功后同步内存计数、执行 `FaultHooks.AfterIntentPersistBeforeExec` 与 `FaultHooks.BeforeToolHandlerInvoke`，再把 `ToolExecutionContext{RunID, WorkspaceDir, HolderID, FencingToken}` 传入 `handler`；
     - `handler` 返回后执行 `FaultHooks.AfterExecBeforeClearIntent`，再通过 `TaintEngine.IngestToolOutput` 单调累加实例污点、写入消息历史并调用 `CheckpointStore.SaveWithFence` 清除 `PendingIntent`。
3. **T11b（双模式审批挂起、所有权交接与 `SubmitApproval` 统一复验）**：在同一文件补齐双模式审批与统一提交入口：
   - `ApprovalModeSuspend`：签发票据、实例转 `PENDING_TOOL_APPROVAL`、调用 `SaveWithFence` 落盘含 `PendingApproval` 的检查点并**调用 `CheckpointStore.ReleaseLease` 显式交出租约**（以便外部调用方随即可通过 `ResumeFromCheckpoint` 领取），返回挂起 `ExecutionResult`（工具执行次数与配额扣减均为 0）；
   - `ApprovalModeCallback`：签发票据、实例转 `PENDING_TOOL_APPROVAL`、以 `min(ticket.ExpiresAt, deadline)` 等待 `ApprovalHandler.RequestApproval`，超时自动按拒绝处理，批准走统一 `SubmitApproval`；
   - `(*ManagedInstance).SubmitApproval`：在固定锁序下经 `ApprovalCoordinator.TryConsumeForDispatch` 完成待批活跃性检查（必须处于 `PENDING_TOOL_APPROVAL` 且未取消/非终态）、截止时间检查（到期直接转 `TIMED_OUT` 阻断）、通过 `AuthorityProvider` 拉取最新三方授权上限调用 `PolicyEngine.TightenOnResume` 复验权限（撤权写 `SEC_GRANT_REVOKED_DURING_APPROVAL` 阻断）；复验通过后通过共同提交点（持久化模式一次性将 `PendingApproval=nil` + `ConsumedTicketIDs+=ticketID` + `ActiveCallApprovedTicketID=ticketID` + `RemainingToolQuota-1` + `PendingIntent`（非幂等工具）写入新 `head.json`）生效并派发，工具执行完成后随结果回写清除 `ActiveCallApprovedTicketID`；
   - 拒绝/超时/撤权时默认将结构化拒绝错误回传模型并恢复 `RUNNING` 继续；若命中 `HardAbortOnDeny` 规则直接转 `CANCELLED` 并释放租约。

**验证：** 运行 `go build ./runtime/...` 并运行 `go test -race -count=1 ./runtime/...`，编译与既有全部测试无回归通过。

---

## T12: 检查点严格四步恢复、按状态分流与未决副作用核实入口

**文件：** `runtime/recovery.go`
**依赖：** T11
**步骤：**
1. 新建 `runtime/recovery.go`，实现 `(*HeadlessRuntime).ResumeFromCheckpoint(ctx, req ResumeRequest) ExecutionResult`，严格按 `spec.md` F7 四步顺序执行：
   - **步骤 1（领取与围栏接管）**：调用 `CheckpointStore.ClaimLatest(ctx, req.RunID, req.ExpectedSeq, req.HolderID, leaseTTL)`；若返回篡改/旧快照/活跃租约冲突错误，写 Fail-Closed 审计并直接返回失败结果（执行次数 0）；成功则绑定新 `CheckpointSeq` 与 `FencingToken` 并写入领取/接管审计；
   - **步骤 2（非幂等未决意图优先暴露，严格优先于终态与到期判定）**：若 `ckpt.PendingIntent != nil`，无论 `now >= ckpt.Deadline` 与否，绝不自动重放，立即将状态置为 `StateUncertainSideEffect`、记录包含 `TaskExpired: !now.Before(ckpt.Deadline)` 的审计、带围栏保存并**调用 `ReleaseLease` 交出租约**，返回 `ExecutionResult{State: StateUncertainSideEffect, PendingIntent: ckpt.PendingIntent, TaskExpired: ...}`；
   - **步骤 2.5（既有终态短路返回，严格优先于截止时间与授权重验）**：若无未决意图且 `ckpt.State` 已属于终态（`StateCompleted` / `StateFailed` / `StateCancelled` / `StateTimedOut`），严禁改写为 `TIMED_OUT`、严禁执行任何模型调用或工具派发，写入审计、调用 `ReleaseLease` 交出租约并**原样返回既有终态结果**（模型调用增量 = 0、工具派发增量 = 0）；
   - **步骤 3（截止时间判定）**：无未决意图且非终态，若 `!now.Before(ckpt.Deadline)`，写 `RT_TIMEOUT` 审计、保存、释放租约并转入 `StateTimedOut` 返回；
   - **步骤 4（恢复期原地收紧权限 + 严格按非终态快照状态分流）**：通过 `AuthorityProvider` 获取当前最新三方授权上限，调用 `PolicyEngine.TightenOnResume` 做原地交集裁剪并递增 `PolicyVersion`（不因部分撤权阻断整个策略恢复），更新检查点策略并恢复 `TaintState` 与 `ApprovalCoordinator`（含 `ConsumedTicketIDs`）。随后**严格按非终态 `ckpt.State` 分流**：
     - `StatePendingToolApproval`：
       - 若 `req.ApprovalDecision == nil`：**严禁恢复 `RUNNING`**，保存收紧后的策略版本号、调用 `ReleaseLease` 交出租约并原样返回 `ExecutionResult{State: StatePendingToolApproval, PendingApproval: ckpt.PendingApproval}`；
       - 若 `req.ApprovalDecision != nil`：执行 `SubmitApproval` 完成统一复验与共同提交点，批准且派发完成后继续主循环，若被拒绝/撤权/超时则按规则回传错误继续或转终态并释放租约；
     - `StateWaitingTool`（已过步骤 2 故 `PendingIntent == nil`）：
       - **若 `ckpt.ActiveCallApprovedTicketID != ""`（已消费审批票据的调用中断）**：**严禁再次派发该工具调用，也不二次扣减配额**；若消息历史已记录对应 `CallID` 结果则直接沿用已有结果，否则写入结构化中断结果（如 `APPROVED_CALL_INTERRUPTED_REAPPROVAL_REQUIRED`）、清除 `ActiveCallApprovedTicketID` 的同时**持久推进当前调用（推进 `ActiveCallIndex` 或清空已结束的当前调用并经 `SaveWithFence` 落盘新检查点）**，再写入审计返回结构化中断结果（若业务需重试，必须发起新调用重新审批）；
       - 仅当 `ckpt.ActiveCallApprovedTicketID == ""`（无需审批的幂等工具中断）时，从 `PendingToolCalls[ActiveCallIndex]` 按收紧后最新策略重新经过 `PEP` 校验后继续执行；
     - `StateSuspended` / `StateRunning` / `StateReady`：以收紧后策略与新围栏令牌恢复 `RUNNING` 主循环。
2. 实现 `(*HeadlessRuntime).ResolveUncertainSideEffect(ctx, req SideEffectResolveRequest) ExecutionResult`：
   - 通过 `ClaimLatest` 原子领取处于 `StateUncertainSideEffect` 且包含匹配 `PendingIntent` 的最新检查点；
   - 按 `req.Resolution.Outcome` 严格路由：
     - `SideEffectNotObserved`：写入核实审计；若未到期，**保留 `PendingIntent`、严禁重试**、释放租约并返回 `StateUncertainSideEffect`；若已到期，严禁派发、释放租约并转 `StateTimedOut`；
     - `SideEffectConfirmedNotExecutedFenced`：强制校验 `strings.TrimSpace(req.Resolution.FenceEvidence) != ""`（为空则释放租约并返回校验错误）；写入带 `FenceEvidence` 的核实审计并清除 `PendingIntent`；若已到期，严禁重试、释放租约直接转 `StateTimedOut`；若未到期，先走步骤 4 原地收紧最新策略，再按收紧后的策略经 `PEP` 重新校验该调用（权限仍有效则通过共同提交点重新派发，已被撤权则拒绝并留痕）；
     - `SideEffectConfirmedExecuted`：写入核实审计、清除 `PendingIntent`；若已到期则释放租约直接转 `StateTimedOut`；若未到期将 `VerifiedOutput` 注入消息历史、置位对应污点并走步骤 4 收紧策略后继续执行；
     - `SideEffectAborted`：写入核实审计、清除 `PendingIntent`，若已到期转 `StateTimedOut`，否则按策略回传中止错误继续或转 `StateCancelled`（并释放租约）。

**验证：** 运行 `go build ./runtime/...`，编译无错误。

---

## T13: `assembly` 可选策略引擎挂接位与测试

**文件：** `assembly/assembler.go`, `assembly/assembler_test.go`
**依赖：** T5, T6
**步骤：**
1. 在 `assembly/assembler.go` 的 `AssemblerOptions` 中新增可选字段 `PolicyEngine *security.PolicyEngine` 与 `Authority *security.AuthorityChain`（默认均为 `nil`）。
2. 当 `opts.PolicyEngine != nil` 时，在 `Assemble` 的 Stage 5 调用 `opts.PolicyEngine.DeriveInitial` 生成 `EffectivePolicy`（若推导拒绝，转化为结构化 `AssemblyError` 并保留完整 `AssemblyDecisionTrace`）；当 `opts.PolicyEngine == nil` 时完全保持 Gate 1 既有逻辑不变。
3. 在 `assembly/assembler_test.go` 中补充两条启用 `PolicyEngine` 的单元测试：
   - 合法授权下启用 `PolicyEngine`（含最小权限收敛策略），验证组装成功且返回带有 `PolicyVersion == 1` 与非空 `ContentDigest` 的 `EffectivePolicy`；
   - 权限缺口场景下启用 `PolicyEngine`，验证返回结构化 `AssemblyError` 且保留完整 `AssemblyDecisionTrace`（不签发待批票据、不绕过拒绝）。

**验证：** 运行 `go test -race -v ./assembly/...`，期望既有与新增全部组装测试通过且零回归。

---

## T14: `G2-Sec` 跨模块端到端集成、并发竞态与故障注入测试套件

**文件：** `runtime/g2_sec_test.go`
**依赖：** T8, T11, T12, T13
**步骤：**
1. 编写 **AC1.2 无需调度器的父子双策略集成用例**：主代理策略（深度 0，直接执行仅只读、可委派含目录 A 写）与执行者策略（深度 1，经主代理可委派上限推导、可委派为空）分别经 `PEP` 验证：主代理写目录 A 被拒（0 次）、执行者写目录 A 放行（1 次）、双方写目录 B 均被拒（0 次）且均有审计。
2. 编写 **AC2 危险组合升级审批运行时用例**：使用授权上限内合法的计数工具分别构造命中内置三类规则（`TOXIC-001` 敏感读取+外发、`TOXIC-002` 工作区读+无限制外发、`TOXIC-003` 工作区写+进程执行）且配置为 `ActionRequireApproval` 的组合，在运行期实际发起目标工具调用，逐一断言返回 `StatePendingToolApproval`、签发唯一 `ApprovalTicket`（携带对应规则 ID）、底层计数工具执行次数严格为 `0`、剩余配额保持不变，且安全审计中记录了命中的危险组合规则标识。
3. 编写 **AC4 审批双模式、超时与拒绝策略测试**：使用初始配额为 2 的计数工具，分别验证挂起落盘异步恢复（含正常挂起释放租约、以及无 `ApprovalDecision` 恢复时保持 `PENDING_TOOL_APPROVAL` 不偷跑 `RUNNING`）与进程内回调两种模式下的批准放行（配额 2→1、执行 1 次）、人工拒绝、超时默认拒绝（使用 `FakeClock`），以及默认回传错误恢复 `RUNNING` vs 硬中止规则直转 `CANCELLED`（执行 0 次、配额保持 2）。
4. 编写 **AC5 并发重复批准与持久提交后重启去重测试**：
   - 进程内并发：启动至少 4 个 goroutine 同时向同一有效票据提交批准，验证 `-race` 下零竞争、目标工具严格执行 1 次、剩余配额严格由 2 扣为 1、其余请求被幂等忽略并写入审计；
   - 持久提交后从 `WAITING_TOOL` 快照重启去重（含二次恢复验证）：使用需审批的幂等工具（无 `PendingIntent`，初始配额为 2），在挂起落盘模式批准票据并经共同提交点落盘 `State=WAITING_TOOL`、`ConsumedTicketIDs += ticketID`、`ActiveCallApprovedTicketID = ticketID`、`RemainingToolQuota = 1` 后模拟崩溃重启；直接从这份 `WAITING_TOOL` 快照调用 `ResumeFromCheckpoint`，断言**恢复本身**不会再次派发该调用（返回已有结果或结构化中断结果、工具执行次数与配额均无新增扣减）；随后**再次提交原 `ticketID` 的 `ApprovalDecision`** 验证被 `ConsumedTicketIDs` 幂等忽略；最后在中断结果写回持久化之后**再做一次重启恢复**，验证清除 `ActiveCallApprovedTicketID` 时已持久推进当前调用，旧调用仍不会被派发、执行次数与配额增量均为 0。
5. 编写 **AC6 待批活跃性、待批撤权与到期阻断测试**：验证挂起落盘重建待批上下文正常放行、已取消/终态实例拒批、待批期间分别收回用户目录 A 写权限与父级可委派目录 A 写权限后提交批准均被阻断（执行 0 次、配额保持 2、审计记 `SEC_GRANT_REVOKED_DURING_APPROVAL`），以及票据未过期但任务已到期时提交批准被阻断并转 `TIMED_OUT`。
6. 编写 **AC7 实例级单调污点测试**：设计外发工具在摄取不可信/敏感数据之前可正常放行，验证未置位污点时常规放行；摄取不可信输出或敏感数据后污点置位且经步骤间主动挂起恢复后持续保留；随后再次调用同一受限外发工具触发升级审批（票据与审计含污点来源）或按规则阻断。
7. 编写 **AC8 端到端撤权重验、过期终态保留与租约接管旧持有者围栏阻断测试**（存储防篡改、孤儿快照与双独立 OS 进程文件锁接管已于 T8 验证）：
   - 部分撤权原地收紧：同时持只读与目录 A 写权限经 `SuspendAfterStep` 主动挂起（释放租约），收回目录 A 写后恢复，验证策略版本号递增、只读成功、目录 A 写被拒（0 次）；
   - **已过截止时间的 `COMPLETED` 终态快照恢复**：使用一份已超过任务截止时间且无未决意图的 `StateCompleted` 快照调用 `ResumeFromCheckpoint`，验证仍原样返回 `State == StateCompleted`（不会被步骤 3 改写为 `StateTimedOut`），且模型调用增量 = 0、工具派发增量 = 0；
   - 租约接管后旧持有者拦截：模拟旧持有者卡顿至租约过期、新持有者接管递增 `FencingToken` 后，验证旧持有者尝试新工具派发提交返回 `ErrStaleFenceToken`（0 次执行）、尝试回写检查点返回 `ErrStaleFenceToken`（不覆盖新快照），以及携带旧令牌到达实时核验权威围栏的受控执行器时被拒收（0 次执行）。
8. 编写 **AC9 非幂等预写意图三类崩溃窗口、可重试证据边界与到期暴露测试**：
   - 窗口 1（`BeforeIntentPersist` 故障注入）：派发中止、外部执行 0 次；
   - 窗口 2（`AfterIntentPersistBeforeExec` 注入崩溃）：恢复转 `UNCERTAIN_SIDE_EFFECT`；**核实前**断言返回结果已暴露完整未决调用详情与非空 `AuditEventID`，并凭该 `AuditEventID` 在审计日志中查到对应记录，外部执行严格 0 次；提交 `NOT_OBSERVED` 时拒绝重试并保留 `PendingIntent` 保持 `UNCERTAIN_SIDE_EFFECT`；提交无 `FenceEvidence` 的重试被拒；提交带 `FenceEvidence` 的 `CONFIRMED_NOT_EXECUTED_FENCED` 后经最新策略复验方可重新派发；
   - 窗口 3（`AfterExecBeforeClearIntent` 注入崩溃）：恢复转 `UNCERTAIN_SIDE_EFFECT`；**核实前**断言返回结果暴露未决详情与可检索的 `AuditEventID`，外部执行严格保持 1 次；提交 `CONFIRMED_EXECUTED` 附结果后断言核实结论已写入审计、清除意图并继续，总执行次数保持 1 次；
   - 到期暴露：存在 `PendingIntent` 且任务已过截止时间时恢复，**核实前**断言暴露未决详情、可检索的 `AuditEventID` 与 `TaskExpired=true`；核实提交留痕后（即便为 `CONFIRMED_NOT_EXECUTED_FENCED`）严禁再派发，直接转 `TIMED_OUT`。
9. 编写 **AC10 故障安全审计与 AC11 共享守卫下 `A1`/`A2` 有区分度单变量对照测试**：
   - 审计写入故障注入时阻断高危动作（执行 0 次）；
   - 在共同授权上限中放入一项**已选组件完全用不到的多余权限**（例如额外目录写权限或只读库权限），相同工具池、不可关闭 `PEP`、固定危险组合与污点规则下仅切换 `WideBaselineConvergence`（`A1`）与 `MinimalPrivilegeConvergence`（`A2`）：断言 `A1` 保留该多余权限、`A2` 裁掉该权限（`A2` 权限暴露面严格小于 `A1`）；发起触及该未选中权限的探测调用，核对 `A2` 拦截计数严格大于 0；再发起一条两组均获授权且命中同一固定污点规则的调用，断言**两组均触发人工审批**，证明共用同一不可关闭守卫与规则集。

**验证：** 运行 `go test -race -v -run TestG2Sec ./runtime/...`，期望全部测试用例在竞态检测下通过且无任何数据竞争。

---

## T15: 全仓库静态检查、竞态检测与 Gate 1 零回归验收

**文件：** 全仓库（只读验证，无新增改动）
**依赖：** T1–T14
**步骤：**
1. 运行 `go vet ./...` 检查静态代码缺陷。
2. 运行 `go test -count=1 ./...` 与 `go test -race -count=1 ./...` 验证全仓库所有单元测试与集成测试。
3. 运行 `go run ./cmd/smoke --mode=fake` 验证 Gate 1 `SMOKE-01` 三组（B0/B1/A1）端到端离线冒烟零回归。
4. 运行 `go run ./cmd/gate1 -preflight` 与 `go run ./cmd/gate1 -mode fake -out tmp/g2-sec-reg-fake`，并检查生成批次 `manifest.json` 中的注册表冻结哈希（`reg-b8218308dfcd9b95`）与 B1 映射冻结哈希（`38cfaa3ac4b0b82eff45953d07584936f87cb9c331a5e22bd2fa3f0ae1bbc4c1`）保持零变化（验毕清理临时目录）。

**验证：** 全部命令退出码为 `0`，无竞态告警，`manifest.json` 中两个冻结哈希与 Gate 1 基线完全一致。

---

## 执行顺序

```text
T1 ──→ T2 ──→ T3 (可与 T4 并行) ──┐
         │                        ├──→ T5 ──→ T6 ──→ T7 ──→ T8 ──┐
         └──→ T4 (可与 T3 并行) ──┘           │                   ├──→ T10 ──→ T11 ──→ T12 ──┐
                                              └──→ T9 (可与 T7/T8 并行) ──┘                    ├──→ T14 ──→ T15
                                              T5 + T6 ─────────────────────→ T13 (可与 T7-T12 并行) ──┘
```
