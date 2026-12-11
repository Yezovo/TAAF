# Gate 2 主代理编排（G2-Orch）Tasks

## 文件清单

| 操作 | 文件 | 职责 |
|---|---|---|
| 修改 | `registry/types.go` | `ToolExecutionContext` 新增 `ValidatedTargets`、`ScopedWriter` 与 `RequireScopedWriter`；新增 `HandlerBinding{Handler, ScopedWriteAdapted}`（不参与 `ComponentDescriptor` 与冻结注册表哈希 `reg-b8218308dfcd9b95`） |
| 修改 | `registry/loader.go` | 新增 `NewRegistryWithBindings` 与 `IsScopedWriteAdapted(ref)`并在 `Registry.Filter` 透传适配标记；既有 `NewRegistry` 默认 `ScopedWriteAdapted=false`（故障安全），不改变 `ComponentDescriptor` 与 `computeSnapshotHash` |
| 修改 | `runtime/types.go` | 新增 `StateWaitingSubagent` / `ExitWaitingSubagent`、`StateUnderProvisioned` / `ExitUnderProvisioned`、`ThinkingBudgetMode`、`DefaultThinkingState`、`ModelParams.MaxThinkingTokens`、`ModelCallSettlementStatus`、`ModelBudgetGuard`、`ToolQuotaCommitter`、`ExecutedToolRecord`、`UnderProvisionedReport`、`WaitingSubagentError`、`ParentCancelMarkerStore`、`SideEffectAuditOnlyRequest`、`SecurityKernelConfig.RequireScopedWriteHandler`、`RuntimeFaultHooks.BeforeModelInvoke` 及 `Checkpoint.{ParentRunID,ExecutedTools,ResumeForbidden,ResumeForbiddenReason}` 等兼容字段 |
| 修改 | `runtime/clock.go` | 导出同时支持 `RealClock` 与 `FakeClock` 的一次性可控到期触发器 `AfterDeadline(clk, deadline, onFire) stop` |
| 修改 | `runtime/model.go` | 新增 `ProviderTokenBounder`（含 `jsonMode`），`ModelCapabilities` 新增 `DefaultThinking` / `SupportsDisableThinking` / `ThinkingBudgetMode` / `ConservativeByteBoundValid`；`FakeModelProvider` 实现实际 wire 输入上界估算与可配置思考能力 |
| 修改 | `runtime/openai_compat.go` | 声明三态默认思考与封顶能力，抽取共享 `buildChatCompletionRequestBody(..., jsonMode)` 供 `Invoke` 与 `EstimateWireInputUpperBound` 共用 |
| 修改 | `runtime/gemini.go` | 声明三态默认思考与封顶能力，抽取共享 `buildGenerateContentRequestBody(..., jsonMode)` 供 `Invoke` 与 `EstimateWireInputUpperBound` 共用 |
| 新建 | `runtime/budget_guard.go` | 实现 `TokenEstimator`、`ConservativeTokenEstimator`、含三态默认思考与独立思考预占公式的 `EvaluateModelCallAdmission` 及 `ClassifyModelCallUsage`（覆盖成功响应缺用量判 `CallUsageUnknown`） |
| 新建 | `runtime/budget_guard_test.go` | 模块级单测：未声明默认思考无硬封顶零调用、独立思考预占公式、JSON 模式 wire 估算覆盖实际请求体、`err==nil` 缺用量判 `CallUsageUnknown` |
| 修改 | `runtime/scope_validator.go` | 抽取 `ResolveRealPathUnderRoot`（最长存在祖先 `EvalSymlinks` + 宿主/可配置大小写折叠），统一 `validatePathWithinWorkspace` 与 `ScopedFileWriter` 公共入口 |
| 新建 | `runtime/scoped_fs_linux.go` | Linux（`//go:build linux`）内核 `dirfd` 逐段 `Openat(O_DIRECTORY\|O_NOFOLLOW)` + `Openat(O_CREAT\|O_EXCL\|O_NOFOLLOW)` + `Openat(O_NOFOLLOW)` 拒末级符号链接（`ELOOP`）+ `Renameat` |
| 新建 | `runtime/scoped_fs_windows.go` | Windows（`//go:build windows`）经 `ntdll.dll` `NtCreateFile(OBJECT_ATTRIBUTES{RootDirectory, ObjectName}, FILE_OPEN_REPARSE_POINT)` 逐段目录固定与 `FILE_CREATE` 原位创建临时文件，并经 `SetFileInformationByHandle(FILE_RENAME_INFO{RootDirectory: parentDirHandle})` 原子替换 |
| 新建 | `runtime/scoped_fs_unsupported.go` | 其他非支持平台（`//go:build !windows && !linux`）故障安全返回 `ErrScopedFSUnsupportedPlatform` |
| 新建 | `runtime/scoped_fs_test.go` | 模块级单测：句柄级原子写/只读打开、符号链接父目录与末级符号链接阻断、相对/大小写等价目标归并、已迁移共享写 handler 经 `ScopedFileWriter` 写入 |
| 修改 | `bench/fixtures/smoke01_tools.go` | 迁移现有共享写工具 `tool.fs.write_json@1.0.0` 与 `tool.fs.write_dir_b@1.0.0`（`handleFSWriteJSON`）经 `execCtx.ScopedWriter.WriteFileAtomic` 落盘，并在 `BuildSmoke01Registry` 通过 `NewRegistryWithBindings` 标记 `ScopedWriteAdapted: true`（描述符与 `reg-b8218308dfcd9b95` 零变更） |
| 修改 | `bench/fixtures/gate1_tools.go` | 迁移现有共享写工具 `tool.fs.patch_json@1.0.0`（`patchJSON`）经 `execCtx.ScopedWriter.OpenValidatedReadOnly` 读取并经 `handleFSWriteJSON` 原子落盘，在 `BuildGate1Registry` 透传并标记 `ScopedWriteAdapted: true`（描述符与 `reg-b8218308dfcd9b95` 零变更） |
| 修改 | `runtime/checkpoint.go` | `EnvelopeDigest` 覆盖 `ParentRunID`、`ExecutedTools`、`ResumeForbidden`、`ResumeForbiddenReason`（保持无新字段时向后兼容） |
| 修改 | `runtime/checkpoint_store.go` | 实现 `ParentCancelMarkerStore`（`MarkParentCancelled` / `IsParentCancelled` / `ClaimLatestForAuditOnly` / `SaveAuditOnlyWithFence`），将父取消与禁恢检查纳入 `ClaimLatest` / `SaveWithFence` / `VerifyFence` 同一权威存储锁与 OS 文件锁边界 |
| 修改 | `runtime/checkpoint_store_test.go` | 增量模块级测试：父取消后 `ClaimLatest` / `SaveWithFence` / `VerifyFence` 被拒、`ClaimLatestForAuditOnly` + `SaveAuditOnlyWithFence` 成功落盘且拒绝非法可执行态、重开仍禁恢 |
| 修改 | `runtime/pep.go` | 接入可选 `ToolQuotaCommitter`（覆盖有/无检查点发布两类派发的二阶段提交与对账）；`RequireScopedWriteHandler` 模式下在派发前强制拒绝未适配共享写 handler（`ORCH_UNADAPTED_WRITE_HANDLER`）与无 `ScopeParam` 共享写工具；校验通过后向 `ToolExecutionContext` 注入 `ValidatedTargets`、`ScopedWriter` 与 `RequireScopedWriter` |
| 新建 | `runtime/under_provisioned.go` | 内核保留原语 `sys.runtime.report_under_provisioned`（可信任务能力约束相关性、产物归属/完整性核验与逐项集合并集差集核验） |
| 修改 | `runtime/managed_loop.go` | 接入 `DelegationDepth <= 1` 守卫、`InitialTaint`、`DeadlineOverride`、`BeforeModelInvoke` 钩子 + `provider.Invoke` 前 `VerifyFence` 取消准入边界 + `ModelBudgetGuard`、`StateWaitingSubagent` / `CompleteWaitingSubagent`、`MergeExternalTaint`、区分 `Canceled` / `TimedOut` 与客观 `ExecutedTools` 记录 |
| 修改 | `runtime/recovery.go` | 补齐无人审批票据超时推进、`hydrateInstanceFromCheckpoint` 恢复 `ExecutedTools`、`MarkCheckpointResumeForbidden`、`ResolveUncertainSideEffect` 拦截父取消/禁恢并追加确认执行记录、以及二维分流只留痕入口 `RecordSideEffectVerificationOnly` |
| 新建 | `runtime/g2_orch_runtime_test.go` | 模块级故障与边界测试：领取租约后首次 `provider.Invoke` 前发布父取消（模型与工具增量均为 0）、报缺逐项差集与防偷懒、仅留痕二维分流与终态续核 |
| 修改 | `assembly/assembler.go` | `AssemblerOptions` 新增 `ModelBudgetGuard`（透传 `jsonMode=true`）、`Clock` 与 `ForcedCapabilities`，组装模型调用及截断重试均经预算准入与三态结算 |
| 修改 | `assembly/assembler_test.go` | 增量单测：预算不足 0 组装模型调用、截断重试预算准入、`ForcedCapabilities` 接力合并解析 |
| 新建 | `orchestrator/types.go` | 编排配置、`RouteMode`、`WriteConflictPolicy`、`SubtaskState`（含 `SubtaskDependencyFailed` 及 `IsTerminal`）、`BudgetLedgerSnapshot`、结构化结果、挂起/滞留视图、`MergeSerialRequest` / `IsolatedCopyMerger` 与错误码 |
| 新建 | `orchestrator/artifacts.go` | 受控任务级 `ArtifactStore`（实现 `runtime.ArtifactVerifier`、SHA-256 完整性、归属权校验与来源污点管理；随 T7 定义消除前向引用） |
| 新建 | `orchestrator/dag.go` | `ValidateDispatchDAG`（重复 ID、未知前置、Kahn 环检测）与上游永久失败级联 `SubtaskDependencyFailed` 判定 |
| 新建 | `orchestrator/slots.go` | 有界并发执行名额池 `SlotPool`（FIFO 排队、响应取消、峰值活跃观测、纯叶子锁） |
| 新建 | `orchestrator/dag_slots_test.go` | 模块级单测：DAG 环检测、未知前置、永久失败级联 vs 挂起保持阻塞、有界并发峰值、排队取消与 `ArtifactStore` 归属/防篡改校验 |
| 新建 | `orchestrator/budget_ledger.go` | 四口径单次记账原子预算账本、`MainModelGuard` / `SubtaskModelGuard`、`MainToolQuotaCommitter` / `SubtaskToolQuotaCommitter`、`ReserveSubtask` / `ExpandSubtaskReservation` / `SettleSubtask` / `Snapshot` |
| 新建 | `orchestrator/budget_ledger_test.go` | 模块级竞态单测：四口径守恒、主代理在途预占阻塞并发派发、未知用量不退零、工具二阶段回滚与检查点对账 |
| 新建 | `orchestrator/main_agent.go` | Main Agent 独立只读编排原语 `Registry` / `HeadlessRuntime`、受限 `EffectivePolicy`（`DirectExecution` 与 `DelegatableCeiling` 分离）、`MainToolQuotaCommitter` 注入与 L0/L2 路由守卫 |
| 新建 | `orchestrator/artifacts_main_test.go` | 模块级单测：读取产物污点传播、Main Agent 直接写拦截、主代理原语扣减工具配额与业务冻结注册表零漂移 |
| 新建 | `orchestrator/write_reservations.go` | 实际目标解析、`WriteReservationTable`（排队/直拒、滞留锁定、`AcquireForMerge`）、`ClampAuthorityToReservations` 与单文件原子 `DefaultIsolatedCopyMerger` |
| 新建 | `orchestrator/write_reservations_test.go` | 模块级单测：符号链接/大小写等价冲突、双冲突策略、滞留锁定、写预留收紧策略、隔离副本授权复验与单文件成功/多文件及冲突 0 修改保留产物 |
| 新建 | `orchestrator/cancel.go` | 会话级 `approvalExpiryManager` 定时器容器（`Arm`/`Cancel`/`StopAll`）、`CancelSession` 统一线性化边界（`cancelling` → 原子发布 `MarkParentCancelled` → `cancelled` + `rootCancel` + `StopAll` + 快照 `activeRuns`）、宽限期等待与两级唯一清理所有权 |
| 新建 | `orchestrator/orchestrator.go` | `Orchestrator` / `OrchestrationSession` 主实现、有界并行调度（注入 `SubtaskToolQuotaCommitter`、`UnderProvisionedConfig` 与隔离副本合入）、`WAITING_SUBAGENT` 续接循环（`batch.mainResumedOnce`）、全通道污点传播与全链路 `TraceID` 故障安全审计 |
| 新建 | `orchestrator/suspend.go` | 异步挂起协调（绑定 `approvalExpiryManager` 到期回调、`SubmitSubtaskApproval`、`DriveExpiredApprovals`、`ResumeSuspendedSubtask`、`ResumeSubtaskAfterSideEffectVerification` 与 `RecordSubtaskSideEffectVerificationOnly`，恢复全路径透传 `SubtaskToolQuotaCommitter`） |
| 新建 | `orchestrator/reassembly.go` | `UNDER_PROVISIONED` 单次接力重组装（按 `LogicalSubtaskID` 限 1 次换 `RunID` 不重置、客观进度凭证、最新授权/写预留/预算复验、透传 `SubtaskToolQuotaCommitter`、污点继承与未决副作用禁重组装） |
| 新建 | `orchestrator/g2_orch_test.go` | 覆盖 Spec AC1–AC10 及全部边界/并发竞态验收的确定性离线测试套件 |

---

## T1: 注册表与运行时兼容类型扩展及可控时钟触发器

**文件：** `registry/types.go`、`registry/loader.go`、`runtime/types.go`、`runtime/clock.go`
**依赖：** 无
**步骤：**
1. 在 `registry/types.go` 新增 `ValidatedWriteTarget` 结构体、`ScopedFileWriter` 接口（含 `WriteFileAtomic`、`OpenValidatedReadOnly`）与 `HandlerBinding{Handler ToolHandler, ScopedWriteAdapted bool}`，在 `ToolExecutionContext` 追加 `ValidatedTargets map[string]ValidatedWriteTarget`、`ScopedWriter ScopedFileWriter` 与 `RequireScopedWriter bool`；严禁修改 `ComponentDescriptor` 任何字段或序列化标签。
2. 在 `registry/loader.go` 新增 `NewRegistryWithBindings(descs []ComponentDescriptor, bindings map[string]HandlerBinding) (*Registry, error)` 与 `(r *Registry) IsScopedWriteAdapted(ref string) bool`；既有 `NewRegistry(descs, handlers)` 保持原签名并默认全部 handler 为 `ScopedWriteAdapted: false`（故障安全）；`Registry.Filter` 必须保留并透传每个保留工具的 `ScopedWriteAdapted` 标记；`computeSnapshotHash(descs)` 保持只对 `[]ComponentDescriptor` 计算，确保 30 工具冻结快照哈希严格保持 `reg-b8218308dfcd9b95`。
3. 在 `runtime/types.go` 新增：
   - 状态与退出原因常量 `StateWaitingSubagent` / `ExitWaitingSubagent`、`StateUnderProvisioned` / `ExitUnderProvisioned`（更新 `InstanceState.IsTerminal()` 使 `StateUnderProvisioned` 返回 `true`，`StateWaitingSubagent` 返回 `false`）；
   - `ThinkingBudgetMode`（`ThinkingBudgetUnsupported` / `ThinkingBudgetIncludedInMaxOutput` / `ThinkingBudgetExplicitCap`）、`DefaultThinkingState`（`DefaultThinkingUnknown` / `DefaultThinkingDisabled` / `DefaultThinkingEnabled`）与 `ModelParams.MaxThinkingTokens`；
   - `ModelCallEstimate`、`TokenEstimator`、`ModelBudgetAdmission`、`ModelCallSettlementStatus`（`CallNotInvoked` / `CallUsageKnown` / `CallUsageUnknown`）、`ModelBudgetGuard`（含 `provider` 与 `jsonMode` 参数）、`ToolQuotaCommitter`（含 `CanCommitToolCall` / `ReserveToolCall` / `ConfirmToolCall` / `RollbackToolCall` / `ReconcileRunToolCalls`）；
   - `ExecutedToolRecord`、`UnderProvisionedReport`、`ArtifactVerifier`、`UnderProvisionedConfig`、`WaitingSubagentError`、`ParentCancelMarkerStore`（含 `MarkParentCancelled` / `IsParentCancelled` / `ClaimLatestForAuditOnly` / `SaveAuditOnlyWithFence`）、`SideEffectAuditOnlyRequest`、`SecurityKernelConfig.RequireScopedWriteHandler`；
   - `RuntimeFaultHooks.BeforeModelInvoke`、`Checkpoint.{ParentRunID,ExecutedTools,ResumeForbidden,ResumeForbiddenReason}`（全部 `omitempty`）、`ExecutionResult.{TraceID,WaitingCallID,Taint,ExecutedTools,UnderProvisioned}`（全部 `omitempty`）。
4. 在 `runtime/clock.go` 导出 `AfterDeadline(clk Clock, deadline time.Time, onFire func()) (stop func())`：在 `FakeClock` 下复用 `registerDeadline` 并在回调中异步安全触发且受 `sync.Once` 保护；在 `RealClock` 下用 `time.AfterFunc` 实现，支持 `stop()` 幂等取消。

**验证：** 运行 `go test -race -v -count=1 ./registry/...`、`go test -race -v -count=1 -run "TestCSVDiffReportsProvenanceAndPreservesAggregateCompatibility" ./bench/fixtures/...` 与 `go build ./runtime/...`，期望全部 PASS 且直接断言 30 工具冻结注册表快照哈希严格为 `reg-b8218308dfcd9b95`。

---

## T2: Provider 实际 wire 输入上界估算、三态默认思考与模型预算准入

**文件：** `runtime/model.go`、`runtime/openai_compat.go`、`runtime/gemini.go`、`runtime/budget_guard.go`、`runtime/budget_guard_test.go`
**依赖：** T1
**步骤：**
1. 在 `runtime/model.go` 定义 `ProviderTokenBounder` 接口（`EstimateWireInputUpperBound(systemInstruction, messages, tools, params, jsonMode) (int, bool, string)`），并在 `ModelCapabilities` 增加 `DefaultThinking`、`SupportsDisableThinking`、`ThinkingBudgetMode`、`ConservativeByteBoundValid`；为 `FakeModelProvider` 补充可配置能力设置方法、记录实际收到的 `ModelParams`（便于测试断言裁剪后 `MaxOutputTokens` 与 `MaxThinkingTokens`）并实现 `EstimateWireInputUpperBound`，同时确保既有 `NewFakeModelProvider` 保持默认可用且兼容全部既有测试。
2. 在 `runtime/openai_compat.go` 抽取共享的 `buildChatCompletionRequestBody(systemInstruction, messages, tools, params, jsonMode) ([]byte, error)`，使 `Invoke` 与 `EstimateWireInputUpperBound` 共用逐字节一致的请求体构造（含 `jsonMode` 下的 `response_format` 与 `MaxOutputTokens`）；声明真实 `DefaultThinking` / `SupportsDisableThinking` / `ThinkingBudgetMode`（若为 `ThinkingBudgetExplicitCap` 则透传 `params.MaxThinkingTokens`），在不透明非文本载荷时返回 `reliable=false`。
3. 在 `runtime/gemini.go` 抽取共享的 `buildGenerateContentRequestBody(systemInstruction, messages, tools, params, jsonMode) ([]byte, error)`，使 `Invoke` 与 `EstimateWireInputUpperBound` 共用逐字节一致的请求体构造（含 `jsonMode` 下的 `responseMimeType`、`MaxOutputTokens` 与 `RawModelParts`）；声明真实思考能力（遵守 Gemini 4 不发送 `thinkingBudget` 的既有约束，故在无硬 Token 封顶时准确声明 `ThinkingBudgetUnsupported`），在不可编码或非文本二进制块时返回 `reliable=false`。
4. 新建 `runtime/budget_guard.go`：实现 `ConservativeTokenEstimator`、`EvaluateModelCallAdmission`（按 plan.md 优先级解析 $T_{\text{in}}$、按三态 `DefaultThinking` + `SupportsDisableThinking` + `ThinkingBudgetMode` 判定思考开启态与 $T_{\text{think}}$、校验 `MaxCostUSD > 0` 下的有限正费率与 0% 缓存假设、将 $T_{\text{think}}$ 纳入 $C_{\text{fixed}}$ 与 $\text{remTok}$ / $\text{remCostOut}$ 裁剪并输出在途预占量）及 `ClassifyModelCallUsage`（覆盖 `err == nil` 时返回负值/NaN/`TotalTokens <= 0`/分项矛盾/无法计算合法正费用均判 `CallUsageUnknown`）。
5. 新建 `runtime/budget_guard_test.go`：验证未声明 `DefaultThinkingUnknown` 且 `ThinkingBudgetUnsupported` 时准入拒绝（0 调用）、`ThinkingBudgetExplicitCap` 正确计入 $T_{\text{think}}$ 与费用上界、`OpenAICompatProvider` 与 `GeminiProvider` 在 `jsonMode=true` 下估算覆盖实际构造请求体、`err==nil` 缺少可靠用量判 `CallUsageUnknown`。

**验证：** 运行 `go test -race -v -count=1 -run "TestBudgetGuard|TestProviderTokenBounder|TestOpenAICompat" ./runtime/...`，期望全部新增与既有测试 PASS。

---

## T3: 真实底层目标解析、跨平台内核句柄 `ScopedFileWriter` 与现有共享写工具迁移

**文件：** `runtime/scope_validator.go`、`runtime/scoped_fs_linux.go`、`runtime/scoped_fs_windows.go`、`runtime/scoped_fs_unsupported.go`、`runtime/scoped_fs_test.go`、`bench/fixtures/smoke01_tools.go`、`bench/fixtures/gate1_tools.go`
**依赖：** T1
**步骤：**
1. 在 `runtime/scope_validator.go` 实现 `ResolveRealPathUnderRoot(workspaceDir, rawPath string, caseInsensitive bool) (canonicalRel, canonicalKey, absRealPath string, err error)`：校验非空、无空字节、无绝对路径/卷前缀、无 `..` 逃逸；对最长存在祖先路径执行 `filepath.EvalSymlinks` 后拼接剩余相对分量并复检位于 `realWorkspaceRoot` 之内，按 `caseInsensitive` 折叠生成 `canonicalKey`；同步升级 `validatePathWithinWorkspace` 复用该逻辑防止符号链接绕过。
2. 在 `runtime/scope_validator.go` 实现公共 `NewScopedFileWriter(workspaceDir string, allowedRealPrefixes []string, validatedTargets map[string]registry.ValidatedWriteTarget, caseInsensitive bool, fenceCheck func() error) registry.ScopedFileWriter` 封装，先校验 `paramName` 存在于 `validatedTargets` 且 `fenceCheck` 通过，再委派给平台句柄实现。
3. 新建 `runtime/scoped_fs_linux.go`（`//go:build linux`）：打开并固定根 `rootFD`，逐段 `syscall.Openat(dirFD, part, O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC, 0)` 固定 `parentFD`；`WriteFileAtomic` 直接在 `parentFD` 上 `syscall.Openat(parentFD, tmp, O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC, perm)` 建临时文件刷盘，替换前通过标准导出的 `syscall.Openat(parentFD, leaf, O_RDONLY|O_NOFOLLOW|O_CLOEXEC, 0)` 校验末级叶节点（`syscall.ELOOP` 拒绝末级符号链接、`syscall.ENOENT` 放行新建、否则经 `syscall.Fstat` 校验常规文件并关闭 fd），最后经 `syscall.Renameat(parentFD, tmp, parentFD, leaf)` 原子替换（全程零未导出 `fstatat` 依赖，跨 `linux/amd64` 与 `linux/arm64` 可编译）；`OpenValidatedReadOnly` 经 `syscall.Openat(parentFD, leaf, O_RDONLY|O_NOFOLLOW|O_CLOEXEC, 0)` 打开。
4. 新建 `runtime/scoped_fs_windows.go`（`//go:build windows`）：通过 `syscall.NewLazyDLL("ntdll.dll")` 与 `"kernel32.dll"` 实现 `ntCreateFileRelative`；从固定根句柄逐段以 `NtCreateFile(OBJECT_ATTRIBUTES{RootDirectory: curDir, ObjectName: part}, FILE_OPEN, FILE_DIRECTORY_FILE|FILE_OPEN_REPARSE_POINT)` 定位并保持 `parentDirHandle` 打开（每级经 `GetFileInformationByHandle` 拒重解析点）；临时文件直接经 `NtCreateFile(RootDirectory: parentDirHandle, ObjectName: tmpLeaf, FILE_CREATE, FILE_NON_DIRECTORY_FILE|FILE_OPEN_REPARSE_POINT|FILE_SYNCHRONOUS_IO_NONALERT)` 原位创建刷盘，校验叶节点非重解析点后经 `SetFileInformationByHandle(tmpHandle, FileRenameInfo)` 传入 `FILE_RENAME_INFO{ReplaceIfExists: true, RootDirectory: parentDirHandle, FileName: leafName}` 原子替换；只读打开经 `NtCreateFile(RootDirectory: parentDirHandle, ObjectName: leafName, FILE_OPEN, FILE_OPEN_REPARSE_POINT)` 完成。
5. 新建 `runtime/scoped_fs_unsupported.go`（`//go:build !windows && !linux`）：对其他平台提供同签名桩函数，故障安全返回 `ErrScopedFSUnsupportedPlatform`。
6. **迁移现有共享写工具至 `ScopedFileWriter`（不改任何 `ComponentDescriptor`，保持冻结哈希 `reg-b8218308dfcd9b95`）**：
   - 修改 `bench/fixtures/smoke01_tools.go`：迁移 `handleFSWriteJSON`（服务 `tool.fs.write_json@1.0.0` 与 `tool.fs.write_dir_b@1.0.0`）——当 `execCtx.ScopedWriter != nil` 时强制校验 `execCtx.ValidatedTargets["path"]` 并通过 `execCtx.ScopedWriter.WriteFileAtomic("path", b, 0o644)` 写入（绝不触碰 `os.MkdirAll`/`os.WriteFile`）；当 `execCtx.ScopedWriter == nil && (execCtx.RequireScopedWriter || len(execCtx.ValidatedTargets) > 0)` 时故障安全报错拒绝退化；仅在无 PEP/受控写入上下文的既有 Gate 1 直接调用路径保留原 `os.MkdirAll`+`os.WriteFile` 兼容；`BuildSmoke01Registry()` 改用 `registry.NewRegistryWithBindings` 注册，仅对 `tool.fs.write_json@1.0.0` 与 `tool.fs.write_dir_b@1.0.0` 声明 `ScopedWriteAdapted: true`。
   - 修改 `bench/fixtures/gate1_tools.go`：迁移 `patchJSON`（服务 `tool.fs.patch_json@1.0.0`）——当 `execCtx.ScopedWriter != nil` 时强制校验 `execCtx.ValidatedTargets["path"]` 并经 `execCtx.ScopedWriter.OpenValidatedReadOnly("path")` 读取原 JSON、合并字段后调用已迁移的 `handleFSWriteJSON` 原子落盘；当 `execCtx.ScopedWriter == nil && (execCtx.RequireScopedWriter || len(execCtx.ValidatedTargets) > 0)` 时故障安全报错；`BuildGate1Registry()` 改用 `registry.NewRegistryWithBindings`，保留 `base.IsScopedWriteAdapted(desc.Ref())` 并对 `tool.fs.patch_json@1.0.0` 声明 `ScopedWriteAdapted: true`。
7. 新建 `runtime/scoped_fs_test.go`：验证受控目录原子创建与覆盖写、只读打开、父目录或叶节点符号链接逃逸阻断、相对路径/大小写等价归并、围栏失效阻断写入，以及已迁移的 `tool.fs.write_json` / `tool.fs.patch_json` 经真实 `ScopedFileWriter` 写入与 `RequireScopedWriter` 缺失报错。

**验证：** 运行 `go test -race -v -count=1 -run "TestScopedFS|TestResolveRealPath" ./runtime/...`、`go test -race -v -count=1 ./bench/fixtures/...`（确认 `TestGate1FixtureBindings` 与 `TestCSVDiffReportsProvenanceAndPreservesAggregateCompatibility` 全部 PASS 且冻结哈希保持 `reg-b8218308dfcd9b95`），并依次执行 `$env:GOOS="linux"; $env:GOARCH="amd64"; go build ./runtime/...; $env:GOARCH="arm64"; go build ./runtime/...; $env:GOOS="darwin"; $env:GOARCH="arm64"; go build ./runtime/...; Remove-Item Env:GOOS, Env:GOARCH`，期望 Windows 单测与跨平台编译均无错。

---

## T4: 权威父取消标记与 `SaveWithFence` / `SaveAuditOnlyWithFence` 双写回契约

**文件：** `runtime/checkpoint.go`、`runtime/checkpoint_store.go`、`runtime/checkpoint_store_test.go`
**依赖：** T1
**步骤：**
1. 在 `runtime/checkpoint.go` 将 `ParentRunID`、`ExecutedTools`、`ResumeForbidden`、`ResumeForbiddenReason` 纳入 `Checkpoint` 完整性校验 `ComputeCheckpointDigest`（全部 `omitempty`，确保既有 G2-Sec 快照格式向后兼容）。
2. 在 `runtime/checkpoint_store.go` 为 `MemoryCheckpointStore` 与 `FileCheckpointStore` 实现 `ParentCancelMarkerStore`：
   - `MarkParentCancelled(ctx, parentRunID, reason, cancelledAt)`：在权威存储锁（`FileCheckpointStore` 同步获取 `parent-cancel-<parentRunID>.lock` OS 独占锁）下原子写入临时文件、`fsync` 并 `Rename` 至 `parent-cancel-<parentRunID>.json`；写盘失败直接报错不谎称已冻结。
   - `IsParentCancelled(ctx, parentRunID)`：在权威锁内读取父取消标记（I/O 或 JSON 损坏按故障安全返回错误）。
   - 在 `ClaimLatest`、`SaveWithFence` 与 `VerifyFence` 同一权威锁内增加父取消与 `ResumeForbidden` 硬检查：若 `ckpt.ParentRunID != ""` 且 `IsParentCancelled == true`（或检查出错），或既有最新快照 `ResumeForbidden == true`，直接返回 `ErrParentCancelled` / `ErrResumeForbidden`，拒绝授予执行租约、拒绝普通写回、拒绝围栏通过。
   - 实现 `ClaimLatestForAuditOnly`（允许领取父已取消或 `ResumeForbidden==true` 的快照，但仅用于核实/禁恢）与 `SaveAuditOnlyWithFence`：在权威锁内校验租约与围栏，并强制校验受限写回不变量（禁止写入 `StateRunning` / `StateWaitingTool` / `StatePendingToolApproval` / `StateReady`；父已取消或原 `ResumeForbidden==true` 时要求写入 `ResumeForbidden==true` 且 `State ∈ {StateCancelled, StateTimedOut}`；禁止新增 `PendingIntent`；禁止递增 `ToolCallsDispatched`）。
3. 在 `runtime/checkpoint_store_test.go` 新增模块级测试：验证 `MarkParentCancelled` 发布后 `ClaimLatest` / `SaveWithFence` / `VerifyFence` 均被拒、`ClaimLatestForAuditOnly` + `SaveAuditOnlyWithFence` 成功落盘并拒绝非法可执行态或递增 `ToolCallsDispatched`，重开 `FileCheckpointStore` 后仍无法继续执行。

**验证：** 运行 `go test -race -v -count=1 -run "TestCheckpointStore" ./runtime/...`，期望全部既有及新增测试 PASS。

---

## T5a: PEP 二阶段配额提交、报缺核验原语与受管运行时编排钩子

**文件：** `runtime/pep.go`、`runtime/under_provisioned.go`、`runtime/managed_loop.go`
**依赖：** T2、T3、T4
**步骤：**
1. 修改 `runtime/pep.go`：
   - `PEPConfig` 增加 `ToolQuotaCommitter`、`CaseInsensitiveFS`、`RequireScopedWriteHandler bool` 与 `IsScopedWriteAdapted func(ref string) bool`；
   - `CheckPreconditions` 调用只读 `CanCommitToolCall()`；在 `CommitDirectDispatch` / `CommitApprovedDispatch` 临界区内先 `ReserveToolCall()`（释放 `BudgetLedger.mu` 后再执行 `commitFn`），依据 `commitFn` 返回的 `(committed bool, err error)` 严格执行 `ConfirmToolCall` 或与 PEP 内存配额同步 `RollbackToolCall`（覆盖有检查点发布与无检查点发布两类派发）；
   - 写类权限校验在 `RequireScopedWriteHandler == true` 时执行**双项派发前准入**：(a) 强制要求声明可校验 `ScopeParam` 并经 `ResolveRealPathUnderRoot` 落入预留范围（拒绝无 `ScopeParam` 共享写工具）；(b) 强制检查 `IsScopedWriteAdapted != nil && IsScopedWriteAdapted(desc.Ref()) == true`，若 handler 未适配 `ScopedFileWriter`，在任何提交或 handler 执行之前直接拒绝（`ORCH_UNADAPTED_WRITE_HANDLER`、写故障安全审计、0 执行、0 配额扣减、0 文件变更）；校验通过后在放行决策中附带 `ValidatedTargets`、`ScopedFileWriter` 与 `RequireScopedWriter: true`。
   - **子验证点 1**：运行 `go test -race -v -count=1 -run "TestPEP" ./runtime/...`，期望既有及配额二阶段提交/未适配写 handler 拦截单测 PASS。
2. 新建 `runtime/under_provisioned.go`：实现内核保留原语 `sys.runtime.report_under_provisioned`（当 `UnderProvisionedConfig.Enabled == true` 时由内核自身在 `NewManagedInstance` 与 `hydrateInstanceFromCheckpoint` 中挂载为零外部副作用、零业务权限需求的受控原语，绝不写入冻结 30 工具注册表，执行时不持有任何 runtime 锁），按顺序执行：(a) 可信任务能力约束相关性核验（`TaskExpectedCapabilities` 或 `AllowedCapabilityPrefixes` ∩ `RegistryCapabilityVocab`，绝不退化为模型非空理由）；(b) `ArtifactVerifier.VerifyOwnedArtifact` 核验拟移交产物；(c) 合并全部已挂载业务工具的 `EffectiveCapabilities()` 求逐项差集 $\Delta = C_{\text{valid}} \setminus C_{\text{mounted}}$，差集为空拒绝报缺并提示已有覆盖工具，差集非空则基于内核客观 `ExecutedTools` 构建 `UnderProvisionedReport` 并终止为 `StateUnderProvisioned / ExitUnderProvisioned`。
3. 修改 `runtime/managed_loop.go`：
   - `NewManagedInstance` 校验 `DelegationDepth <= 1`（超限写 `ORCH_DEPTH_EXCEEDED` 审计并拒绝），绑定 `TraceID`、`ParentRunID`、`LogicalSubtaskID`、`InitialTaint`、`DeadlineOverride`、`ModelBudgetGuard`、`UnderProvisioned`，**显式将 `req.Kernel.ToolQuotaCommitter`、`req.Kernel.CaseInsensitiveFS`、`req.Kernel.RequireScopedWriteHandler` 与 `m.reg.IsScopedWriteAdapted` 透传至 `NewManagedPEP(PEPConfig{...})`**；`buildCheckpointLocked` 持久化 `ParentRunID`、`ExecutedTools`、`ResumeForbidden`、`ResumeForbiddenReason`，且 `SaveInitial` 前若 `ParentRunID != ""` 且父已取消则直接拒绝启动；
   - `invokeCommittedHandler` 必须将 PEP 放行决策产出的 `ValidatedTargets`、`ScopedWriter` 与 `RequireScopedWriter` 完整写入 `registry.ToolExecutionContext` 传递给底层工具 handler；在 `CommitDirectDispatch` / `CommitApprovedDispatch` 的 `commitFn` 中准确区分发布前失败（`committed=false` 回滚）与发布后钩子故障（`committed=true` 确认扣账，如 `AfterIntentPersistBeforeExec`）；
   - 在 `runLoop` 每次 `provider.Invoke` 前（释放 `m.mu` 后）依次执行：`BeforeModelInvoke` 钩子 → `ctx.Err()`/`deadline` 检查 → `CheckpointStore.VerifyFence`（含父取消与禁恢检查，失败即阻断准入、0 模型与工具调用、绝不调 `SaveWithFence`）→ `ModelBudgetGuard.AdmitModelCall(..., jsonMode=false)` → **将裁剪后的 `callParams.MaxOutputTokens = admission.ClampedMaxOutToken` 实际传入 `provider.Invoke(boundedCtx, ..., callParams, false)`** → `ClassifyModelCallUsage` + `SettleModelCall`；
   - 区分 `errors.Is(ctx.Err(), context.Canceled)`（`StateCancelled / ExitCancelled`）与 `DeadlineExceeded` / `!now.Before(m.deadline)`（`StateTimedOut / ExitTimedOut`）；
   - 实现 `DelegationDepth == 0` 下的 `*WaitingSubagentError` 拦截（转 `StateWaitingSubagent` 保留未结清 `CallID`）与 `CompleteWaitingSubagent(ctx, callID, out, sourceTaint)` 恢复续接；
   - 实现 `MergeExternalTaint(security.TaintState)`；工具执行成功时记录客观 `ExecutedToolRecord` 并随检查点持久化；`ExecutionResult` 填充 `TraceID`、`WaitingCallID`、`Taint`、`ExecutedTools`、`UnderProvisioned`。
   - **子验证点 2**：运行 `go test -race -count=1 ./runtime/...`，期望既有全部 Gate 1 / G2-Sec 测试 100% PASS。

**验证：** 运行 `go test -race -count=1 ./runtime/...`，期望既有全部 Gate 1 / G2-Sec 测试 100% PASS。

---

## T5b: 恢复期无人超时、持久禁恢、仅留痕双核实入口与模块级故障测试

**文件：** `runtime/recovery.go`、`runtime/g2_orch_runtime_test.go`
**依赖：** T5a
**步骤：**
1. 修改 `runtime/recovery.go`：
   - `hydrateInstanceFromCheckpoint` 恢复 `ParentRunID`、`ExecutedTools`、`ResumeForbidden`、`ResumeForbiddenReason`，**显式将 `kernel.ToolQuotaCommitter`、`kernel.CaseInsensitiveFS`、`kernel.RequireScopedWriteHandler` 与 `reg.IsScopedWriteAdapted` 透传至重建的 `NewManagedPEP(PEPConfig{...})`**，并在 `ToolQuotaCommitter != nil` 时调用 `ReconcileRunToolCalls(ckpt.RunID, ckpt.ToolCallsDispatched)`；
   - `ResumeFromCheckpoint` 在 `StatePendingToolApproval` 且 `req.ApprovalDecision == nil` 且 `!now.Before(inst.pendingApproval.ExpiresAt)` 时驱动票据原子过期（`APPROVAL_EXPIRED` 审计、0 执行、0 扣账，按 `HardAbortOnDeny` 转 `StateCancelled` 或回传错误继续 `runLoop`）；Step 2 暴露 `PendingIntent` 时单调保留 `ResumeForbidden`；
   - 实现 `MarkCheckpointResumeForbidden`（经 `ClaimLatestForAuditOnly` + `SaveAuditOnlyWithFence` 持久化 `ResumeForbidden=true` 并保留 `PendingIntent`）；
   - 在 `ResolveUncertainSideEffect` 领取检查点后（已由 `ClaimLatest` 权威拦截 `IsParentCancelled` / `ResumeForbidden`）同步检查 `ctx.Err() == context.Canceled`，收到 `SideEffectConfirmedExecuted` 时追加客观 `ExecutedToolRecord`；
   - 实现独立入口 `RecordSideEffectVerificationOnly(ctx, SideEffectAuditOnlyRequest)`：经 `ClaimLatestForAuditOnly` + `SaveAuditOnlyWithFence` 严格按 plan.md 二维决策表分流，受理 `ckpt.PendingIntent != nil && ckpt.State ∈ {StateUncertainSideEffect, StateCancelled, StateTimedOut}`，绝不调用 `tightenPolicyOnResume` 或 `runLoop`。
2. 新建 `runtime/g2_orch_runtime_test.go`：验证 (a) 领取租约后暂停在 `BeforeModelInvoke`，发布 `MarkParentCancelled`，放行后模型与工具调用增量均为 0；(b) `ModelBudgetGuard` 将裁剪后 `ClampedMaxOutToken` 实际传给 `provider.Invoke` 且 `ToolQuotaCommitter` 在正常运行与检查点恢复中按二阶段提交与对账精确扣账；(c) 报缺双工具并集覆盖拒绝、部分缺口逐项差集、无约束标签拒绝；(d) `RecordSideEffectVerificationOnly` 全六行二维表及父取消 `NOT_OBSERVED` 后再次提交终局核实且重开后仍无法继续执行。

**验证：** 运行 `go test -race -v -count=1 -run "TestG2OrchRuntime" ./runtime/...` 及 `go test -race -count=1 ./runtime/...`，期望 100% PASS。

---

## T6: Assembler 接入 `ModelBudgetGuard`（`jsonMode=true`）、可控 `Clock` 与接力能力合并

**文件：** `assembly/assembler.go`、`assembly/assembler_test.go`
**依赖：** T2
**步骤：**
1. 在 `assembly/assembler.go` 的 `AssemblerOptions` 新增 `ModelBudgetGuard runtime.ModelBudgetGuard`、`Clock runtime.Clock`、`ForcedCapabilities []string`。
2. 抽取统一的受保护组装模型调用辅助函数 `invokeAssemblyModelWithGuard`，在 `invokeJSONWithRetry` 与 `PickToolsWithOptions`（含截断重试轮次）发起每次 `provider.Invoke(..., jsonMode=true)` 前后，若配置了 `ModelBudgetGuard`，均先调用 `AdmitModelCall(..., jsonMode=true)` 获取裁剪上限并**将 `callParams.MaxOutputTokens = admission.ClampedMaxOutToken` 实际透传给 `provider.Invoke(..., callParams, true)`**，调用返回后经 `runtime.ClassifyModelCallUsage` 调用 `SettleModelCall` 完成三态结清；准入拒绝时直接返回 `ErrToolBudgetExceeded` 且不发起模型调用（0 组装模型调用）。
3. 将 `Assemble` 内部计时 `time.Now()` / `time.Since(...)` 切换为可注入 `Clock`（nil 回退 `RealClock`）。
4. 当 `opts.ForcedCapabilities` 非空时，将其与需求分析结果合并去重进入召回与充分性覆盖校验，保障 `UNDER_PROVISIONED` 接力重组装必须覆盖经核验的真实能力缺口。
5. 在 `assembly/assembler_test.go` 补充测试：预算不足时组装前阻断（0 模型调用）、截断重试同样受 `ModelBudgetGuard` 约束、`ForcedCapabilities` 合并解析与可控 `Clock` 耗时计量。

**验证：** 运行 `go test -race -v -count=1 ./assembly/...`，期望全部既有及新增测试 PASS。

---

## T7: 编排核心类型、受控产物存储、DAG 校验器与有界并发名额池

**文件：** `orchestrator/types.go`、`orchestrator/artifacts.go`、`orchestrator/dag.go`、`orchestrator/slots.go`、`orchestrator/dag_slots_test.go`
**依赖：** T1
**步骤：**
1. 新建 `orchestrator/artifacts.go` 实现 `ArtifactStore`（纯叶子锁 Level 5，实现 `runtime.ArtifactVerifier`）：`Register(logicalSubtaskID, runID, name, content []byte, sourceTaint security.TaintState) (ArtifactRecord, error)` 计算 SHA-256 摘要并登记；`VerifyOwnedArtifact(logicalSubtaskID, artifactID)` 核验存在性、归属权与摘要完整性；`ReadArtifact(artifactID)` 返回内容与来源 `security.TaintState`（不存在或校验失败返回结构化拒绝）。
2. 新建 `orchestrator/types.go`：定义 plan.md 中全部编排配置与核心类型（`RouteMode`、`WriteConflictPolicy`、`SubtaskState` 含 `SubtaskDependencyFailed` 及 `IsTerminal()`、**`BudgetLedgerSnapshot`**、`WriteTargetSpec`、`CanonicalWriteTarget`、`SubtaskDispatchSpec`、`SubtaskStructuredResult`、`PendingApprovalView`、`PendingSideEffectView`、`LingeringBranchInfo`、`OrchestratorConfig`、`OrchestrationRequest`、`OrchestrationResult`、`MergeSerialRequest`、`IsolatedCopyMerger`、结构化错误码与错误类型）——所有引用类型（`BudgetLedgerSnapshot`、`*ArtifactStore`、`IsolatedCopyMerger`）均在 T7 本身完整闭合，**零前向编译依赖**。
3. 新建 `orchestrator/dag.go`：实现 `ValidateDispatchDAG(existing map[string]SubtaskState, batch []SubtaskDispatchSpec) error`（检测重复 ID、未知前置、Kahn 拓扑排序环检测，失败返回结构化 `ORCH_DAG_INVALID` / `ORCH_DAG_CYCLE`）及 `CollectCascadeDependencyFailures(states map[string]SubtaskState, deps map[string][]string) []string`（仅当上游进入永久非成功终态时收集可级联收口为 `SubtaskDependencyFailed` 的下游，上游处于 `PENDING_TOOL_APPROVAL` / `SUSPENDED` / `UNCERTAIN_SIDE_EFFECT` 时维持 `SubtaskBlockedByDeps`）。
4. 新建 `orchestrator/slots.go`：实现有界并发 `SlotPool`（纯叶子锁 Level 5，绝不持锁等待；FIFO 队列分配、响应 `ctx.Done()` 取消退队、原子追踪 `ActiveCount` 与 `PeakActiveCount`）。
5. 新建 `orchestrator/dag_slots_test.go`：测试环检测、未知前置拒绝、永久失败级联与临时挂起保持阻塞、有界并发峰值上限与排队取消，以及 `ArtifactStore` 归属与 SHA-256 防篡改校验。

**验证：** 运行 `go test -race -v -count=1 ./orchestrator/...`，期望独立编译无前向依赖且全部测试 PASS。

---

## T8: 四口径单次记账原子预算账本

**文件：** `orchestrator/budget_ledger.go`、`orchestrator/budget_ledger_test.go`
**依赖：** T2、T7
**步骤：**
1. 新建 `orchestrator/budget_ledger.go`：实现纯叶子锁（Level 5）的 `BudgetLedger`，维护四项互不重叠口径：$U_{\text{main}}$（主代理已结清实际消耗）、$I_{\text{main}}$（主代理在途模型预占 map）、$U_{\text{settled}}$（已结清逻辑子任务累计实际消耗）、`activeSubtasks`（每未结清逻辑子任务持有 `reserved`、`consumed`、`inFlight`、`dispatchedByRun`、`pendingToolRes`）。
2. 实现：
   - `MainModelGuard()` 与 `SubtaskModelGuard(logicalID)`：调用 `runtime.EvaluateModelCallAdmission` 完成准入校验、输出裁剪与在途锁定；`SettleModelCall` 严格按 `CallNotInvoked`（全额退还）、`CallUsageKnown`（按实入账退差额）、`CallUsageUnknown`（按 `max(actual, reserved)` 故障安全入账并记录 `UnknownUsageCharged`）三态结清；
   - `MainToolQuotaCommitter()` 与 `SubtaskToolQuotaCommitter(logicalID)`：实现二阶段 `CanCommitToolCall` / `ReserveToolCall` / `ConfirmToolCall` / `RollbackToolCall` 与按 `runID` 幂等对齐的 `ReconcileRunToolCalls`；
   - `ReserveSubtask(logicalID, requested)`（在触发任何组装模型调用前校验并预占，严禁挪用 $I_{\text{main}}$）、`ExpandSubtaskReservation(logicalID, delta)`、`SettleSubtask(logicalID)`（确认终态一次性转入 $U_{\text{settled}}$ 并归还余额）、`Snapshot()`。
3. 新建 `orchestrator/budget_ledger_test.go`：在 `-race` 下验证四口径守恒、主代理在途预占阻塞并发派发、未知用量不退零、工具预扣回滚与跨运行段检查点对账、挂起不提前释放、终态准确回收。

**验证：** 运行 `go test -race -v -count=1 -run "TestBudgetLedger" ./orchestrator/...`，期望全部测试 PASS。

---

## T9: Main Agent 独立编排原语运行时与路由守卫

**文件：** `orchestrator/main_agent.go`、`orchestrator/artifacts_main_test.go`
**依赖：** T5a、T7、T8
**步骤：**
1. 新建 `orchestrator/main_agent.go`：
   - 构造独立只读编排原语 `Registry`（仅注册 `sys.orch.dispatch_subagent` 与 `sys.orch.read_artifact` 两个内核描述符，物理隔离于业务 30 工具冻结注册表）；
   - 构造 Main Agent 受限 `EffectivePolicy`（`DirectExecution` 仅含 `orchestration:dispatch_subagent` 与 `artifact:read`，严禁含任何业务写/外发/进程权限；`DelegatableCeiling` 为用户业务授权与系统上限交集）；
   - 为 Main Agent 的 `ManagedRunRequest` 装配 **`BudgetLedger.MainModelGuard()` 与 `BudgetLedger.MainToolQuotaCommitter()`**（透传至 `SecurityKernelConfig.ToolQuotaCommitter`）；
   - 实现 `sys.orch.read_artifact` 包装器（经 `ArtifactStore.ReadArtifact` 校验读取，将来源污点立即经 `mainInst.MergeExternalTaint` 合并至 Main Agent 并标记返回为 `TrustUntrustedData`）；
   - 实现 L0/L2 路由守卫校验（`RouteForceL0` 拒 `dispatch_subagent`；`RouteForceL2` 收口校验直答为 `ORCH_ROUTE_FORCE_L2_VIOLATION`，且当动态组装失败导致无成功子代理执行时禁止 Main Agent 吞错直答降级为 L0，直接以结构化 `AssemblyError` 与完整 `AssemblyDecisionTrace` 失败收口）。
2. 新建 `orchestrator/artifacts_main_test.go`：验证读取产物污点传播、Main Agent 直接写拦截、主代理原语经 PEP 提交点扣减工具配额以及业务冻结注册表哈希未变动。

**验证：** 运行 `go test -race -v -count=1 -run "TestMainAgentSetup" ./orchestrator/...`，期望全部测试 PASS。

---

## T10: 实际目标共享写预留表、策略收紧与单文件原子合入器

**文件：** `orchestrator/write_reservations.go`、`orchestrator/write_reservations_test.go`
**依赖：** T3、T7
**步骤：**
1. 新建 `orchestrator/write_reservations.go` 实现 `WriteReservationTable`（纯叶子锁 Level 5，排队等待前先释放锁）：
   - `ResolveTargets(workspaceDir, specs)`：文件系统目标经 `runtime.ResolveRealPathUnderRoot` 解析（含符号链接/大小写折叠），非文件目标规范化为 `domain:normalizedTarget`；非法或逃逸目标立即故障安全拒绝并记录审计；
   - `Acquire(ctx, ownerID, targets, policy)` 与 `AcquireForMerge(ctx, mergeOwnerID, target, policy)`：支持精确前缀/包含重叠判定，`WriteConflictQueue` FIFO 排队并响应 `ctx.Done()`，`WriteConflictReject` 返回结构化 `ORCH_WRITE_CONFLICT`；
   - `MarkLingering(ownerID)`（锁定不释放并记录 `LingeringBranchInfo`）与 `Release(ownerID)`（仅确认退出后释放并唤醒队列）。
2. 实现 `ClampAuthorityToReservations(chain security.AuthorityChain, held []CanonicalWriteTarget) security.AuthorityChain` 与 `NewScopedSubtaskAuthorityProvider(root runtime.AuthorityProvider, narrowed *registry.AuthorizationScope, held []CanonicalWriteTarget) runtime.AuthorityProvider`：将所有共享写类权限（`filesystem:write/delete`、`database:mutate_dml/ddl`、`external_api:create/modify/send_message` 等）与 `held` 严格取交集（未持预留则完全剔除共享写权限）、并按 `narrowed` 收窄范围，确保恢复期 `G2-Sec` 撤权重验同样严格受持有写预留与子范围约束，绝不回宽至未收紧的根权限。
3. 实现 `DefaultIsolatedCopyMerger`（满足 `IsolatedCopyMerger`）：修改目标前先校验取消/截止与 `AuthorityProvider` + `PolicyEngine` 最新三方授权（撤权即 `ORCH_MERGE_AUTH_REVOKED`、0 修改、保留产物并审计）；只读预检扫描变更集，若超过 1 个文件则直接返回 `ORCH_MERGE_MULTI_FILE_UNSUPPORTED`（0 修改、保留全部待合入产物引用），若单文件相对 `BaselineDigests` 存在内容冲突则返回 `ErrMergeConflict`（0 修改、保留产物引用）；单文件无冲突时经 `req.ScopedWriter.WriteFileAtomic` 内核句柄原子替换落盘。
4. 新建 `orchestrator/write_reservations_test.go`：测试符号链接/大小写/相对路径等价冲突、排队/直拒双策略、滞留锁定、策略收紧阻断未预留目录写、单文件合入成功 vs 撤权/多文件/冲突 0 修改且保留产物。

**验证：** 运行 `go test -race -v -count=1 -run "TestWriteReservation|TestIsolatedCopyMerger" ./orchestrator/...`，期望全部测试 PASS。

---

## T11a: 编排主引擎、有界并行调度、全通道污点传播与级联取消

**文件：** `orchestrator/cancel.go`、`orchestrator/orchestrator.go`
**依赖：** T5b、T6、T8、T9、T10
**步骤：**
1. 新建 `orchestrator/cancel.go`：
   - **在本任务内实现会话级定时器容器 `approvalExpiryManager`**（纯叶子锁，`Arm(logicalID, ticketID, deadline, onFire)` 基于 `runtime.AfterDeadline` 登记一次性触发器、`Cancel(logicalID)` 注销单分支、`StopAll()` 幂等注销全部触发器），彻底消除 T11a 对 T11b 的前向编译依赖；
   - 实现 `CancelSession` 统一线性化边界与两级唯一清理所有权——`session.mu` 置 `cancelling=true` → 解锁后同步调用 `CheckpointStore.MarkParentCancelled`（失败故障安全报错）→ 重获 `session.mu` 置 `cancelled=true`、`rootCancel()`、`session.expiryMgr.StopAll()`、冻结挂起分支、快照 `activeRuns` → 解锁后等待 `activeRuns.doneCh` 至多 `CancelGracePeriod`（超期调用 `WriteReservationTable.MarkLingering` 并报告 `LingeringBranches`）；逐分支经 `ClaimLatestForAuditOnly` + `SaveAuditOnlyWithFence` 补充 `MarkCheckpointResumeForbidden`；明确运行段 `activeRunHandle.segmentOnce`（挂起退出仅归还 `SlotPool` 名额）与逻辑子任务 `branch.terminalReleaseOnce`（终态唯一释放写预留与 `BudgetLedger.SettleSubtask`）各自所有权。
   - **子验证点 1**：运行 `go build ./orchestrator/...`，确认 `cancel.go` 与 `approvalExpiryManager` 独立编译零错误。
2. 新建 `orchestrator/orchestrator.go`：
   - 组装 `Orchestrator` 与 `OrchestrationSession`，实现 `RunTask` 与 `sys.orch.dispatch_subagent` 实际执行路径（批次内有分支挂起时返回 `*runtime.WaitingSubagentError` 令 Main Agent 停留在 `StateWaitingSubagent`）；
   - 实现有界并行调度闭环：对每个就绪子任务依次执行写预留申请、组装前 `ReserveSubtask`、`SlotPool.Acquire`、线性化边界登记 `activeRunHandle`、`Assembler.Assemble`（携带 `SubtaskModelGuard` 与经 `NewScopedSubtaskAuthorityProvider` 收紧后的 `AuthorityChain`）；**子代理派发前未适配共享写工具准入拦截**：在启动 `NewManagedInstance` 前检查组装选中的全部工具，若任一工具声明 `filesystem` 写/删权限且 `!reg.IsScopedWriteAdapted(desc.Ref())`，立即以 `ORCH_UNADAPTED_WRITE_HANDLER` 拒绝派发并写入故障安全审计（0 执行、0 文件变更）；准入通过后，在 `ManagedRunRequest` 中**完整装配 `ModelBudgetGuard: ledger.SubtaskModelGuard(logicalID)`、`Kernel.ToolQuotaCommitter: ledger.SubtaskToolQuotaCommitter(logicalID)`、`Kernel.AuthorityProvider: scopedAuthProvider`、`Kernel.RequireScopedWriteHandler: true`、`UnderProvisionedConfig`（可信任务能力约束与 `ArtifactStore`）、`ParentRunID` 与 `InitialTaint`（`MainAgent.Taint ∪ 上游结构化结果污点 ∪ 引用产物污点`）**；非检查点运行段返回后同步调用 `ReconcileRunToolCalls(runID, res.ToolCallsDispatched)`；
   - **携带 `PendingIntent` 的 `WAITING_TOOL` 故障返回接管（结算前拦截）**：在任一子代理运行段返回后、进入终态结算（`branch.terminalReleaseOnce`）之前，第一时间检测 `res.PendingIntent != nil`（覆盖崩溃窗口 2 `AfterIntentPersistBeforeExec` 与窗口 3 `AfterExecBeforeClearIntent` 返回 `State == StateWaitingTool`、`ExitReason == ExitFailed`、`PendingIntent != nil` 的真实故障场景）：**严禁将其按 `FAILED` 终态结算或释放写预留/预算**，而是仅归还 `SlotPool` 并发名额并交由 `T11b` 实现的 `handlePendingIntentFaultReturn` 钩子经 `G2-Sec` 恢复确认 `UNCERTAIN_SIDE_EFFECT`、保留共享写预留与预算预留、维持下游在 `SubtaskBlockedByDeps` 阻塞，并返回 `*runtime.WaitingSubagentError` 暂停主代理等待人工核实；
   - 实现隔离副本完整执行路径：若子任务指定 `IsolatedCopyDir`，启动前记录目标目录 `BaselineDigests` 并将子任务 `Task.WorkspaceDir` 绑定至 `IsolatedCopyDir`；子任务完成后经 `WriteReservationTable.AcquireForMerge` 取得目标写预留、构造绑定该目标的 `ScopedFileWriter` 并调用 `IsolatedCopyMerger.MergeSerial`；
   - 实现 `ContinueSession`（含前置永久失败级联转 `SubtaskDependencyFailed` 及 `batch.mainResumedOnce` 保证 `mainInst.CompleteWaitingSubagent` 严格仅续接一次）、结构化结果回传 `MergeExternalTaint`、统一 `TraceID` 故障安全审计以及墙钟耗时与累计执行时间汇总；对 `T11b` 的挂起到期驱动回调、携带 `PendingIntent` 的故障接管钩子与 `UNDER_PROVISIONED` 单次接力保留清晰内部钩子字段，确保 T11a 100% 独立编译通过。
   - **子验证点 2**：运行 `go build ./orchestrator/...` 与 `go vet ./orchestrator/...`，期望零编译错误、零静态分析告警。

**验证：** 运行 `go build ./orchestrator/...`、`go vet ./orchestrator/...` 与 `go test -race -count=1 ./orchestrator/...`，期望编译、静态检查与既有模块单测全部 PASS。

---

## T11b: 异步挂起协调（含无人超时回调）与 `UNDER_PROVISIONED` 单次接力重组装

**文件：** `orchestrator/suspend.go`、`orchestrator/reassembly.go`
**依赖：** T11a
**步骤：**
1. 新建 `orchestrator/suspend.go`：
   - **实现 `handlePendingIntentFaultReturn` 并挂接至 `OrchestrationSession`**：接管 `T11a` 拦截到的携带未清除 `PendingIntent` 的 `WAITING_TOOL` 故障返回（崩溃窗口 2/3）——在触发任何终态清理之前，释放已退出的崩溃持有者租约（或按检查点租约到期接管策略）并调用 `rt.ResumeFromCheckpoint`（`ExpectedSeq: res.CheckpointSeq`，透传 `scopedAuthProvider`、`SubtaskToolQuotaCommitter` 与 `RequireScopedWriteHandler: true`）触发 `G2-Sec` Step 2 权威暴露 `StateUncertainSideEffect`（写入 `CKPT_UNCERTAIN_SIDE_EFFECT_EXPOSED` 审计、工具执行次数增量为 0、同步 `ReconcileRunToolCalls` 对账），将分支置为 `SubtaskUncertainSideEffect`，**保留共享写预留与预算预留、维持全部下游在 `SubtaskBlockedByDeps` 阻塞**，并将完整 `PendingSideEffectView`（含 `IntentID`、`AuditEventID`、`CheckpointSeq`、`BlockedDownstream`）暴露给外部调用方；
   - 接入 `session.expiryMgr.Arm` 回调：子任务进入 `SubtaskPendingApproval` 时登记到期触发回调，到期无人工介入时自动经统一线性化边界与 `SlotPool` 调用 `rt.ResumeFromCheckpoint`（`ApprovalDecision: nil`，并注入 `SubtaskModelGuard`、`SubtaskToolQuotaCommitter`、`scopedAuthProvider` 与 `RequireScopedWriteHandler: true`）推进默认拒绝；
   - 实现 `SubmitSubtaskApproval`、`DriveExpiredApprovals`、`ResumeSuspendedSubtask`、`ResumeSubtaskAfterSideEffectVerification`（校验 `!cancelled && now < deadline`、取 `SlotPool` 名额、线性化边界内登记 `activeRunHandle` 后调用 `rt.ResolveUncertainSideEffect` 并注入 `SubtaskModelGuard`、`SubtaskToolQuotaCommitter`、`scopedAuthProvider` 与 `RequireScopedWriteHandler: true`；对 `NOT_OBSERVED`/`ABORTED` 分流至仅留痕入口）与 `RecordSubtaskSideEffectVerificationOnly`（不申请名额、直接调用 `rt.RecordSideEffectVerificationOnly` 并严格按二维表维护待核实/下游阻塞/资源释放，且对恢复/收口结果同步调用 `ReconcileRunToolCalls`）。
2. 新建 `orchestrator/reassembly.go`：实现 `UNDER_PROVISIONED` 单次自动接力重组装逻辑并挂接至 `OrchestrationSession`——校验 `branch.ReassemblyCount < MaxAutoReassemblies`（默认 1，按 `LogicalSubtaskID` 累加、换 `RunID` 不重置）且无未决 `PendingIntent`；基于内核客观 `ExecutedTools`（含检查点恢复出的历史记录）与 `ArtifactStore` 已核验产物构造 `TrustSystem` 客观接力进度块（模型自报摘要标记为 `TrustUntrustedData` 辅助参考）；在最新三方授权上限、原截止时间、持有写预留（不足时按冲突策略申请或拒绝，严禁无预留写）与预留预算（组装前按需校验/预占）约束下调用 `Assembler.Assemble`（带 `ForcedCapabilities` 与 `SubtaskModelGuard`），并执行与初次派发一致的 `IsScopedWriteAdapted` 未适配共享写 handler 准入拦截；用新 `RunID` 启动子代理并**完整注入 `SubtaskModelGuard`、`SubtaskToolQuotaCommitter`、`scopedAuthProvider`、`RequireScopedWriteHandler: true`、`UnderProvisionedConfig` 与全部继承污点**；不可满足或次数耗尽时保留已核验产物与客观进度并返回缺口及 `AssemblyDecisionTrace`。

**验证：** 运行 `go build ./...` 与 `go vet ./...`，期望零编译错误、零静态分析告警。

---

## T12: 端到端离线验收测试套件 — AC1 至 AC5

**文件：** `orchestrator/g2_orch_test.go`
**依赖：** T11b
**步骤：**
1. 在 `orchestrator/g2_orch_test.go` 搭建确定性离线测试夹具（可控 `FakeClock`、脚本化 `FakeModelProvider`、计数业务工具集、同步屏障 barrier、临时工作区与文件检查点/审计存储）。
2. 编写 `TestG2Orch_AC1_MainSubPrivilegeSeparationAndDepth`：验证用户仅授权写目录 A 时，主代理直接写目录 A 被 PEP 拦截（0 次、有审计）、L2 派生子代理写目录 A 成功（1 次）、同子代理写目录 B 被拒（0 次）、深度 1 尝试再派生子代理被阻断（0 次、有审计）。
3. 编写 `TestG2Orch_AC2_L0L2RoutingAndForceModes`：验证 L0 直答（0 组装模型调用、0 组装 Token、0 子代理）、L2 动态组装产出完整 `AssemblyDecisionTrace`、强制 L0 拒派发、强制 L2 下模型直答返回 `ORCH_ROUTE_FORCE_L2_VIOLATION` 且组装失败不降级 L0、既有 Headless 入口零变更兼容。
4. 编写 `TestG2Orch_AC3_BoundedParallelismDAGAndClosure`：设并发上限 2、提交 4 个无冲突子任务，用同步屏障观测至少 2 个子任务真实重叠处于运行态、断言峰值并发严格为 2、在 `FakeClock` 下精确验证墙钟耗时与累计执行时间；验证依赖阻塞、环与未知前置拒绝（0 执行）；验证前置子任务挂起后永久失败时下游级联转 `SubtaskDependencyFailed`（0 执行）且 `ContinueSession` 严格仅续接主代理 1 次。
5. 编写 `TestG2Orch_AC4_WriteReservationsBindingAndMerge`：
   - 验证相对路径/符号链接/大小写等价目标写冲突在排队与直拒双模式下的行为；
   - 验证持目录 A 写预留的子任务 A 进入待批挂起后立即释放并发名额让无冲突子任务 C 并发完成，同时阻塞重叠写目录 A 的子任务 B 直至 A 确认终态释放；
   - 验证持有目录 A 写预留的子任务尝试写目录 B（或只读子任务写目录 A）被阻断；
   - **通过正常业务注册表与 `Orchestrator.RunTask` -> `dispatch_subagent` 正常调度入口验证共享写工具迁移与准入两条路径**：(a) 使用正常 `BuildGate1Registry()` 派发已适配工具 `tool.fs.write_json@1.0.0` 与 `tool.fs.patch_json@1.0.0`，验证其经内核句柄 `ScopedFileWriter` 写入目标目录成功（且无法通过路径漂移/符号链接逃逸）；(b) 使用正常 `registry.NewRegistry`（或 `ScopedWriteAdapted: false`）注册未适配共享写工具并通过正常 `Orchestrator.RunTask` 调度入口派发，验证在派发前即被 `ORCH_UNADAPTED_WRITE_HANDLER` 拒绝并留审计，**未适配 handler 执行次数严格为 0、目标目录文件变更字节数严格为 0**（并同步验证 PEP 兜底防线）；
   - 验证隔离副本合入复验最新授权（撤权拒 0 修改）、单文件成功、多文件与内容冲突 0 修改目标并保留待合入产物引用。
6. 编写 `TestG2Orch_AC5_BudgetLedgerInFlightAndSingleAccounting`：验证组装前预算不足 0 组装模型调用；验证主代理在途模型调用挂在同步点未返回期间，并发派发无法占用该在途预占额度；验证未声明默认思考无硬封顶、不可估输入、缺失/非法费率时 0 调用，独立思考 Token 进入预占公式，JSON 模式估算覆盖实际请求，成功响应缺用量判 `CallUsageUnknown`；验证全过程四口径守恒、终态单次记账等于三项消耗之和、挂起保预留与终态准确归还余额。

**验证：** 运行 `go test -race -v -count=1 -run "TestG2Orch_AC[1-5]" ./orchestrator/...`，期望全部 5 组验收用例 PASS。

---

## T13: 端到端离线验收测试套件 — AC6 至 AC8

**文件：** `orchestrator/g2_orch_test.go`
**依赖：** T12
**步骤：**
1. 编写 `TestG2Orch_AC6_ContextIsolationAndFullChannelTaint`：验证子代理多轮原始对话与冗长工具输出不进入主代理上下文；验证子代理 1 摄取敏感/不可信数据后，主代理不读产物仅接收结构化结果即染污，且主代理在不附产物引用、不声明依赖的前提下将上游信息改写为全新自然语言任务派发给具备受限外发能力的子代理 2 时，子代理 2 自动继承来源污点并首次受限外发即触发审批或阻断；验证受控产物读取污点传播与非法引用拒绝。
2. 编写 `TestG2Orch_AC7_AsyncSuspendCoordinationAndUnattendedTimeout`：
   - `PENDING_TOOL_APPROVAL`：主代理停留在 `StateWaitingSubagent`，主代理/模型无权代批，外部批准经 `ResumeFromCheckpoint` 执行 1 次扣账 1 次、外部拒绝执行 0 次；用 `FakeClock` 令票据先于根任务到期且不提供任何人工回调，验证 `approvalExpiryManager` 自动推进分支按 `G2-Sec` 默认拒绝语义继续或硬中止收口，工具执行与扣账均为 0；
   - `SUSPENDED`：释放名额后同 `RunID` 无须审批决定恢复完成；
   - `UNCERTAIN_SIDE_EFFECT`：**从真实故障返回开始验收**——分别注入崩溃窗口 2（`AfterIntentPersistBeforeExec`）与窗口 3（`AfterExecBeforeClearIntent`），使子代理返回 `State == StateWaitingTool`、`ExitReason == ExitFailed`、`PendingIntent != nil`；验证编排层在结算前接管该返回并经 `G2-Sec` `ResumeFromCheckpoint` 权威确认 `UNCERTAIN_SIDE_EFFECT`（核实前目标非幂等工具执行次数严格不增加：窗口 2 保持 0 次、窗口 3 保持 1 次）、归还并发名额、保留共享写预留与预算预留、持续阻塞下游子任务（维持 `SubtaskBlockedByDeps`）、暴露 `IntentID`/`AuditEventID` 并禁止重组装重放；活跃态 `NOT_OBSERVED` 维持待核实、锁预留与下游阻塞；提交可恢复核实结论时重新竞争 `SlotPool` 名额（并发满额受限）后再恢复继续执行。
3. 编写 `TestG2Orch_AC8_UnderProvisionedVerificationAndSingleReassembly`：
   - 验证双已挂载工具分别覆盖 X 与 Y 时报缺 `[X, Y]` 被拒绝报缺，仅挂载 X 时报缺 `[X, Y]` 按逐项差集仅将 `Y` 认定为有效缺口，无任务约束依据的噪音标签被拒；
   - 验证未知工具名、参数越界、权限拒绝、待审批挂起与瞬态工具错误均走原分支，不误判 `UNDER_PROVISIONED`；
   - 验证单次自动接力重组装（换 `RunID` 不重置计数，二次报缺直接保留产物返回缺口）；验证跨检查点恢复后客观 `ExecutedTools` 防止模型虚报摘要跳步或重做已完成写入；验证前序污点完整继承且旧票据不可复用；验证授权池不可满足/预算不足保留产物返回追踪；验证存在 `UNCERTAIN_SIDE_EFFECT` 时禁止借重组装重放。

**验证：** 运行 `go test -race -v -count=1 -run "TestG2Orch_AC[6-8]" ./orchestrator/...`，期望全部 3 组验收用例 PASS。

---

## T14: 端到端离线验收测试套件 — AC9 至 AC10

**文件：** `orchestrator/g2_orch_test.go`
**依赖：** T13
**步骤：**
1. 编写 `TestG2Orch_AC9_CascadingCancelLingeringAndAuthoritativeFence`：
   - 协作取消：活跃并行子代理在宽限期内确认退出、排队子任务不启动（0 执行），名额、写预留与预算账本全部清理归零；
   - 宽限期滞留保护：模拟持有目录 A 共享写预留的写工具忽略取消信号、在可控时钟推进越过 `CancelGracePeriod` 后仍未退出，验证不提前释放目录 A 写预留（新写任务无法抢占）、取消结果报告 `LingeringBranches` 并写审计，直至放行该滞留工具真实退出后才释放写预留与资源并写 `ORCH_LINGERING_EXITED` 审计；
   - 统一取消与恢复边界及并发竞态：验证待批挂起分支在父取消后迟到批准被拒（0 执行）；并发触发 `CancelSession` 与批准/核实恢复在 `-race` 下严格线性化；**验证已领取租约暂停于 `BeforeModelInvoke`（首次 `provider.Invoke` 前）时发布父取消，放行后模型调用与工具调用增量均为 0**；验证父取消后普通 `SaveWithFence` 被拒、`RecordSubtaskSideEffectVerificationOnly`（经 `SaveAuditOnlyWithFence`）核实写回成功且重开检查点仍无法继续执行；验证父取消后先提交 `NOT_OBSERVED` 保留 `PendingIntent`、后续仍可再次经仅留痕入口提交终局核实并 0 执行收口。
2. 编写 `TestG2Orch_AC10_FailClosedAuditAndTraceCorrelation`：注入关键审计写入器故障验证高危派发与恢复均故障安全阻断（0 执行）；验证全链路事件按统一 `TraceID` 完整串联。

**验证：** 运行 `go test -race -v -count=1 -run "TestG2Orch_AC(9|10)" ./orchestrator/...`，期望全部测试 PASS。

---

## T15: 全仓竞态回归、跨平台构建与 Gate 1 双哈希取证

**文件：** 全仓验证（不修改既有 Gate 1 / G2-Sec 测试源码与 `bench/manifests/`）
**依赖：** T14
**步骤：**
1. 运行静态检查与双平台构建：`go vet ./...`、`go build ./...`、`$env:GOOS="linux"; go build ./...; Remove-Item Env:GOOS`。
2. 运行全仓竞态测试：`go test -race -count=1 ./...`，确认全部测试包（含既有 Gate 1、`G2-Sec` 及新增 `G2-Orch` 测试）100% 通过。
3. 运行 Gate 1 离线冒烟与 72 次 fake 批次双哈希取证：`go run ./cmd/smoke --mode=fake`、`go run ./cmd/gate1 -preflight`、`go run ./cmd/gate1 -mode fake -out tmp/g2-orch-verify`，校验输出注册表冻结哈希严格为 `reg-b8218308dfcd9b95`、B1 静态映射冻结哈希严格为 `38cfaa3ac4b0b82eff45953d07584936f87cb9c331a5e22bd2fa3f0ae1bbc4c1`，校验 `go.mod` 零第三方依赖，并删除临时目录 `tmp/g2-orch-verify`。

**验证：** 上述全部命令退出码为 0，双冻结哈希逐字符一致，临时输出目录已清理。

---

## 执行顺序

```
T1
├──► T2 ──► T6 ──────────────────────────────────────────┐
├──► T3 ──────────┬───────────────────────► T10 ─────────┤
├──► T4 ──────────┼──► T5a ──► T5b ──────────────────────┤
└──► T7 ──► T8 ───┼─────────► T9 ────────────────────────┼──► T11a ──► T11b ──► T12 ──► T13 ──► T14 ──► T15
            │     └──────────────────────▲               │
            └────────────────────────────┴───────────────┘
```
