# Gate 2 主代理编排（G2-Orch）Plan

## 架构概览

Gate 2 第二阶段（`G2-Orch`）在保持 Go 1.22 零第三方外部依赖、不改动 Gate 1 冻结注册表快照（`reg-b8218308dfcd9b95`）与冻结静态专家配置哈希、且不破坏 `G2-Sec` 已签核安全保证的前提下，构建面向用户的完整主代理编排层，打通 L0/L2 快速路径、深度为 1 的串行与有界并行调度、双资源分离管理、统一预算账本、异步挂起协调、`UNDER_PROVISIONED` 单次受控接力重组装与级联取消闭环。

整体围绕三层职责边界与严格无环包依赖展开：

1. **通用 Runtime（`runtime/`）**：统一承载 Main Agent 与 SubAgent 的推理循环与工具执行。Main Agent 在通用 Runtime 内仅以受限直接执行权限运行，负责提出任务计划（L0 直接回复或 L2 派发逻辑子任务）并汇总结构化结果；`runtime/` 增量提供单个模型调用前的预算准入与在途预占钩子（`ModelBudgetGuard`）、实例初始污点预置与客观工具执行轨迹输出、内核保留的 `UNDER_PROVISIONED` 报缺核验原语、无人审批票据到期推进，以及显式分离的**继续执行核实恢复入口**与**取消后仅留痕核实入口**。
2. **确定性编排内核（`orchestrator/`）**：独立于模型推理的确定性协调层，校验 Main Agent 提交的任务计划（DAG 环检测与前置合法性），并统一管理逻辑子任务状态表（分离 `LogicalSubtaskID` 与 `RunID`）、并发执行名额池（`SlotPool`）、按实际底层目标判定的共享写范围预留表（`WriteReservationTable`）、四口径单次记账的原子预算账本（`BudgetLedger`）、受控产物存储与全通道污点传递（`ArtifactStore`），以及取消与恢复的统一线性化生效边界。首次组装与 `UNDER_PROVISIONED` 单次接力重组装统一复用现有 `assembly.Assembler`，且主代理、组装与子代理的每一次模型调用均强制经过预算准入与在途预占。
3. **安全内核（`security/` + `runtime/` 的 `G2-Sec` 能力）**：继续权威负责三方授权上限推导与收紧、危险工具组合检测、审批票据原子消费、检查点单调序号与互斥租约交接、非幂等预写意图落盘、实际工具派发及配额扣账。主代理与底层模型无权代批或绕过安全内核；编排内核在统一线性化生效边界内登记恢复准入并向 `G2-Sec` 透传实时根取消信号，并在父任务取消后将待核实分支严格路由至仅留痕核实入口，绝不触发继续执行。

```mermaid
flowchart LR
    REG["registry/ (现有只读契约, 冻结哈希不变)"]
    SEC["security/ (现有多维策略/污点/审计 + 写范围收紧辅助)"]
    RT["runtime/ (通用内核 + ModelBudgetGuard + 报缺核验 + 双核实入口)"]
    ASM["assembly/ (现有动态组装器 + 可选预算准入与写预留上限)"]
    ORCH["orchestrator/ (新增: Main Agent 入口与确定性编排内核)"]

    SEC --> REG
    RT --> REG
    RT --> SEC
    ASM --> REG
    ASM --> SEC
    ASM --> RT
    ORCH --> REG
    ORCH --> SEC
    ORCH --> RT
    ORCH --> ASM
```

### Spec 需求覆盖映射

| Spec 需求 | 归属模块 | 关键实现机制 |
|---|---|---|
| `F1` 主代理统一内核与单层委派权限隔离 | `orchestrator/main_agent.go`, `orchestrator/policy.go`, `runtime/managed_loop.go` | Main Agent 复用 `HeadlessRuntime` 与独立编排原语集；`DirectExecution` 仅含 `orchestration:dispatch_subagent` 与 `artifact:read`；深度上限锁定为 1，子代理 `DelegatableCeiling` 为空且禁止挂载派发原语 |
| `F2` 零额外路由税 L0/L2 与显式路径控制 | `orchestrator/main_agent.go`, `orchestrator/types.go` | Main Agent 默认仅挂载 2 个内置原语；首轮直答即 L0（0 组装调用/0 组装 Token）；`RouteAuto` / `RouteForceL0` / `RouteForceL2` 确定性校验（强制 L2 拒绝直答且组装失败不降级）；既有 Headless 入口不变 |
| `F3` 逻辑子任务图、有界并行与双资源分离 | `orchestrator/dag.go`, `orchestrator/slots.go`, `orchestrator/write_reservations.go`, `runtime/scope_validator.go` | `LogicalSubtaskID` 与 `RunID` 分离；Kahn/DFS 环检测；`SlotPool` 与 `WriteReservationTable` 解耦（挂起释放名额、保留写预留）；真实目标解析（符号链接/大小写/非文件域）+ 写预留硬收紧 `EffectivePolicy` + 隔离副本串行合入预留与冲突保留产物 |
| `F4` 组装前预占、单次调用在途预占与单次记账 | `orchestrator/budget_ledger.go`, `runtime/budget_guard.go`, `assembly/assembler.go` | 四口径互不重叠根账本；组装前原子预占；所有模型调用经 `ModelBudgetGuard` 做故障安全估算、输出上限裁剪与在途额度锁定，返回结清并归还差额；终态单次结清归还；独立计量墙钟耗时与累计执行时间 |
| `F5` 上下文隔离、全通道污点传播与受控产物 | `orchestrator/artifacts.go`, `orchestrator/orchestrator.go`, `runtime/managed_loop.go` | 仅回传 `SubtaskStructuredResult`（标记 `UNTRUSTED_DATA` + 携带 `SourceTaint`）；主代理接收结构化结果即单调合并污点；已染污主代理后续一切委派（含改写文本）自动经 `InitialTaint` 传播；`ArtifactStore` 校验归属/SHA-256 并传播污点 |
| `F6` G2-Sec 异步挂起协调、无人超时与双核实入口 | `orchestrator/orchestrator.go`, `orchestrator/suspend.go`, `runtime/recovery.go` | 统一取消/恢复线性化边界；默认 `ApprovalModeSuspend`；`PENDING_TOOL_APPROVAL` 人工决定与时钟驱动无人超时推进；`SUSPENDED` 恢复；`UNCERTAIN_SIDE_EFFECT` 显式区分继续执行入口 `ResumeSubtaskAfterVerification` 与仅留痕入口 `RecordSubtaskSideEffectOnly` |
| `F7` `UNDER_PROVISIONED` 逐项差集核验与单次接力 | `runtime/under_provisioned.go`, `orchestrator/reassembly.go` | 内核保留原语 `sys.runtime.report_under_provisioned`；逐项差集 `missing \ union(mounted)` + 任务相关性 + 产物核验；严格错误分支隔离；按 `LogicalSubtaskID` 限 1 次自动重组装（换 `RunID` 不重置）；客观 `ExecutedToolRecord` + 已核验产物构建接力凭证；污点全量继承；未决副作用禁止重组装 |
| `F8` 级联取消、滞留保护与全链路审计 | `orchestrator/orchestrator.go`, `orchestrator/cancel.go`, `runtime/managed_loop.go` | 层级 `context.CancelFunc` 树；区分 `context.Canceled` 与 `DeadlineExceeded`；宽限期届满未退出标记 `LingeringBranches` 并继续锁定写预留/名额/预算直至真实退出；统一 `TraceID` 关联全链路 `AuditSink` 故障安全审计 |

---

## 核心数据结构

### 1. Runtime 内核最小扩展（`runtime/`）

以下结构保持向后兼容（全部新增字段带 `omitempty` 或可选默认零值），完全不破坏 Gate 1 与 `G2-Sec` 既有调用方与冻结测试：

```go
package runtime

// ModelCallEstimate 描述一次模型调用前的保守输入与输出费用上界估算结果。
type ModelCallEstimate struct {
	EstimatedInputTokens int
	MinOutputTokens      int
	Reliable             bool   // false 时触发故障安全阻断（模型调用增量为 0）
	UnreliableReason     string
}

// TokenEstimator 为 ModelBudgetGuard 提供可信输入 Token 保守上界估算器（Spec F4）。
// 若请求包含不可序列化负载、未知非文本块或估算溢出，必须返回 reliable=false 触发调用前故障安全阻断（0 调用）。
type TokenEstimator interface {
	EstimateInputUpperBound(systemInstruction string, messages []Message, tools []registry.ComponentDescriptor) (upperTokens int, reliable bool, reason string)
}

// ModelBudgetAdmission 表示一次成功预占在途额度后的准入凭证。
type ModelBudgetAdmission struct {
	ReservationID      string
	ClampedMaxOutToken int
	ReservedSteps      int
	ReservedTokens     int
	ReservedCostUSD    float64
}

// ModelCallSettlementStatus 严格区分未调用（零消耗）、已知实际用量与故障未知用量（Spec F4）。
type ModelCallSettlementStatus string

const (
	// CallNotInvoked: 请求尚未发往模型即中止，确认零消耗，全额退还本次预占额度。
	CallNotInvoked ModelCallSettlementStatus = "NOT_INVOKED"
	// CallUsageKnown: 模型返回了可靠用量，按 actual 单次入账并退还未使用差额。
	CallUsageKnown ModelCallSettlementStatus = "USAGE_KNOWN"
	// CallUsageUnknown: 请求已发往模型但在收到可靠用量前发生超时/取消/中断；
	// 故障安全按 max(actual, reserved) 计入已消耗，严禁将未知消耗当作零消耗退还。
	CallUsageUnknown ModelCallSettlementStatus = "USAGE_UNKNOWN"
)

// ModelBudgetGuard 在每次模型调用前执行故障安全估算（含完整请求配置与 jsonMode）、输出上限裁剪与在途额度原子预占，
// 调用返回（无论成功、失败或取消）后按 ModelCallSettlementStatus 结清（Spec F4）。
type ModelBudgetGuard interface {
	AdmitModelCall(ctx context.Context, scope string, provider ModelProvider, systemInstruction string, messages []Message, tools []registry.ComponentDescriptor, params ModelParams, jsonMode bool) (ModelBudgetAdmission, error)
	SettleModelCall(reservationID string, status ModelCallSettlementStatus, actual UsageMetrics)
}

// ToolQuotaCommitter 将工具调用次数预算与 PEP 派发提交及可选检查点发布绑定为“二阶段提交 + 全路径权威对账”协议（Spec F4 / G2-Sec F3/F7）：
//  1. PEP.CheckPreconditions: 仅调用只读 CanCommitToolCall()，不扣账；
//  2. PEP.CommitDirectDispatch / CommitApprovedDispatch 临界区内：
//     a. ReserveToolCall() 原子预扣 1 次工具配额并获得 tokenID（防止并发子任务挪用）；
//     b. 执行 commitFn()（释放 BudgetLedger.mu 后完成安全审计写入及可选检查点发布）并返回 (committed bool, err error)：
//        - 有检查点发布的派发（非幂等写预写意图、审批消费落盘）：committed == true 当且仅当 head.json 已原子发布成功（即使随后 post-publish 钩子或崩溃报错仍为 true）；发布前审计/写盘失败为 false；
//        - 无检查点发布的派发（常规幂等工具、未启用 CheckpointStore 的主/子代理派发）：committed == true 当且仅当 PEP 放行审计写入成功且 PEP 内存提交点完成；审计失败或提交前拦截为 false；
//     c. committed == true -> ConfirmToolCall(tokenID) 转为正式已扣减，绝不回滚；
//     d. committed == false -> RollbackToolCall(tokenID) 与 PEP 内存配额同步回滚，净扣减为 0；
//  3. 跨运行段与终态对账：ReconcileRunToolCalls(runID, authoritativeDispatched) 同时覆盖两类派发——
//     有检查点恢复/核实时以已发布检查点的 ckpt.ToolCallsDispatched 为权威值幂等对齐（取 max(ledgerByRun[runID], authoritativeDispatched) 并清理该 runID 残留未结清预扣 token）；
//     无检查点发布的运行段结束时以 ExecutionResult.ToolCallsDispatched 做终态一致性对账并清理残留预扣 token，确保两类派发均既不漏扣也不重复扣账。
type ToolQuotaCommitter interface {
	CanCommitToolCall() bool
	ReserveToolCall() (tokenID string, err error)
	ConfirmToolCall(tokenID string)
	RollbackToolCall(tokenID string)
	ReconcileRunToolCalls(runID string, authoritativeDispatched int)
}

// AfterDeadline 在 runtime/clock.go 中提供同时支持 RealClock 与 FakeClock 的可控一次性到期触发器，
// 供 OrchestrationSession 自主驱动无人审批票据到期推进（Spec F6.1）。
func AfterDeadline(clk Clock, deadline time.Time, onFire func()) (stop func())

// ExecutedToolRecord 是内核客观记录的已成功落盘/完成的工具调用证据，
// 随 Checkpoint 持久化（纳入 EnvelopeDigest）与恢复，供 UNDER_PROVISIONED 接力进度确认（Spec F7）。
type ExecutedToolRecord struct {
	Step         int            `json:"step"`
	CallID       string         `json:"call_id"`
	ToolID       string         `json:"tool_id"`
	ArgsDigest   string         `json:"args_digest"`
	SideEffect   string         `json:"side_effect"`
	Succeeded    bool           `json:"succeeded"`
	ArtifactRefs []string       `json:"artifact_refs,omitempty"`
	CompletedAt  time.Time      `json:"completed_at"`
}

// UnderProvisionedReport 保存经运行时逐项差集核验通过的能力缺口与客观进度证据。
type UnderProvisionedReport struct {
	VerifiedMissingCapabilities []string             `json:"verified_missing_capabilities"`
	AlreadyCoveredCapabilities  []string             `json:"already_covered_capabilities,omitempty"`
	MatchedTaskConstraints      []string             `json:"matched_task_constraints,omitempty"`
	TaskRelevanceReason         string               `json:"task_relevance_reason"`
	VerifiedArtifactRefs        []string             `json:"verified_artifact_refs,omitempty"`
	ObjectiveExecutedTools      []ExecutedToolRecord `json:"objective_executed_tools,omitempty"`
	ModelAdvisorySummary        string               `json:"model_advisory_summary,omitempty"` // 明确标记为不可信辅助文本
}

// ArtifactVerifier 允许 runtime 报缺原语确定性核验拟移交产物归属与完整性（由 orchestrator 注入实现）。
type ArtifactVerifier interface {
	VerifyOwnedArtifact(logicalSubtaskID, artifactID string) error
}

// UnderProvisionedConfig 启用动态 SubAgent 的内核保留报缺原语及可信任务相关性核验约束（Gate 1 兼容模式下为 nil）。
// 所有约束字段均由编排内核从任务需求与受控注册表推导，模型不可伪造。
type UnderProvisionedConfig struct {
	Enabled                   bool
	LogicalSubtaskID          string
	TaskExpectedCapabilities  []string        // 当前逻辑子任务显式声明的必需/预期能力清单
	AllowedCapabilityPrefixes []string        // 允许演进发现的能力域前缀（如 "file."、"text."）
	RegistryCapabilityVocab   map[string]bool // 经审核注册表的合法能力词表（支持识别授权池外但合法的缺口）
	ArtifactVerifier          ArtifactVerifier
}

// WaitingSubagentError 由 Main Agent 的 sys.orch.dispatch_subagent 原语在批次中仍有挂起分支时返回，
// 通知通用 Runtime 将 Main Agent 挂起至 StateWaitingSubagent 并保留未结清的当前工具调用上下文（Spec F6）。
type WaitingSubagentError struct {
	CallID           string
	BatchID          string
	PendingSubtasks  []string
	Message          string
}

func (e *WaitingSubagentError) Error() string { return e.Message }
```

状态机、检查点、执行上下文与请求/结果扩展（`registry/types.go`、`runtime/types.go`、`runtime/managed_loop.go`）：

```go
// registry/types.go — ToolExecutionContext 增量字段（不参与 ComponentDescriptor 与冻结注册表哈希 reg-b8218308dfcd9b95）

// ValidatedWriteTarget 保存经 PEP 真实目标解析校验后的不可变目标绑定信息。
type ValidatedWriteTarget struct {
	ParamName    string // 原始参数名，如 "path"
	CanonicalRel string // 相对受控根的规范真实路径
	CanonicalKey string // 冲突比对规范键
	AbsRealPath  string // 校验时刻解析的绝对真实路径
}

// ScopedFileWriter 将实际目录遍历、临时文件创建、只读打开与原子替换全部绑定到 OS 内核级目录/文件句柄（跨平台纯 Go 1.22 标准库，零外部依赖）：
// - Linux（runtime/scoped_fs_linux.go，//go:build linux）：从已固定的工作区根 dirfd 逐段执行 syscall.Openat(..., O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC) 定位并固定目标父目录 parentFD，
//   在固定 parentFD 上以 O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW 创建临时文件写入刷盘，再以 syscall.Openat(parentFD, leaf, O_RDONLY|O_NOFOLLOW|O_CLOEXEC, 0) 校验末级叶节点（ELOOP 拒符号链接、ENOENT 放行新建、否则 Fstat 校验常规文件）后经同 parentFD 的 Renameat 原子替换（零未导出 fstatat 依赖，跨 linux/amd64 与 linux/arm64 可移植）；
// - 非 Windows/Linux 平台（runtime/scoped_fs_unsupported.go，//go:build !windows && !linux）：故障安全返回 ErrScopedFSUnsupportedPlatform，严禁静默降级为不安全路径写；
// - Windows（runtime/scoped_fs_windows.go）：借助标准库 syscall.NewLazyDLL("ntdll.dll") 与 "kernel32.dll"，
//   从固定根目录句柄逐段以 NtCreateFile(OBJECT_ATTRIBUTES{RootDirectory: curDirHandle, ObjectName: part}, FILE_OPEN, FILE_DIRECTORY_FILE|FILE_OPEN_REPARSE_POINT) 定位并保持目标父目录内核句柄 parentDirHandle 打开
//   （每级以 GetFileInformationByHandle 拒绝 FILE_ATTRIBUTE_REPARSE_POINT，零路径字符串二次遍历）；
//   创建临时文件时直接以 NtCreateFile(OBJECT_ATTRIBUTES{RootDirectory: parentDirHandle, ObjectName: tmpLeaf}, FILE_CREATE, FILE_NON_DIRECTORY_FILE|FILE_OPEN_REPARSE_POINT|FILE_SYNCHRONOUS_IO_NONALERT)
//   在已固定 parentDirHandle 内原位创建（创建瞬间即绑定目标目录内核对象，绝不经路径字符串创建），核验围栏刷盘后，
//   以 NtCreateFile(RootDirectory: parentDirHandle, ObjectName: leafName, FILE_OPEN, FILE_OPEN_REPARSE_POINT) 检查目标非重解析点，
//   再经 SetFileInformationByHandle(tmpHandle, FileRenameInfo) 传入 FILE_RENAME_INFO{ReplaceIfExists: true, RootDirectory: parentDirHandle, FileName: leafName} 完成原子替换（Spec F3）。
type ScopedFileWriter interface {
	WriteFileAtomic(paramName string, data []byte, perm os.FileMode) error
	OpenValidatedReadOnly(paramName string) (*os.File, error)
}

type ToolExecutionContext struct {
	// ... 既有 RunID, WorkspaceDir, HolderID, FencingToken 保持不变 ...
	ValidatedTargets map[string]ValidatedWriteTarget // PEP 校验通过后填充
	ScopedWriter     ScopedFileWriter                // PEP 绑定的受控实路径打开/原子写句柄
}

// runtime/types.go — 新增实例状态与退出原因常量（不改动既有常量值）
const (
	StateWaitingSubagent  InstanceState = "WAITING_SUBAGENT"  // 非终态：Main Agent 挂起等待子代理批次收口
	StateUnderProvisioned InstanceState = "UNDER_PROVISIONED" // 终态（IsTerminal() 返回 true）
	ExitWaitingSubagent   ExitReason    = "WAITING_SUBAGENT"
	ExitUnderProvisioned  ExitReason    = "UNDER_PROVISIONED"
)

// ThinkingBudgetMode 声明 ModelProvider 是否真正能在底层推理请求中硬强制思考 Token 上界（Spec F4）。
type ThinkingBudgetMode string

const (
	// ThinkingBudgetUnsupported: 默认故障安全值；提供方无法通过请求参数硬限定思考 Token 上界，
	// 在存在 MaxTotalTokens 或 MaxCostUSD 约束且启用思考模式时，准入阶段必须直接拒绝（0 调用）。
	ThinkingBudgetUnsupported ThinkingBudgetMode = ""
	// ThinkingBudgetIncludedInMaxOutput: 提供方保证 ThoughtsTokens + CandidatesTokens <= params.MaxOutputTokens。
	ThinkingBudgetIncludedInMaxOutput ThinkingBudgetMode = "INCLUDED_IN_MAX_OUTPUT"
	// ThinkingBudgetExplicitCap: 提供方保证在请求负载中硬强制 params.MaxThinkingTokens 上界（独立于 MaxOutputTokens 计费）。
	ThinkingBudgetExplicitCap ThinkingBudgetMode = "EXPLICIT_CAP"
)

// DefaultThinkingState 显式区分未声明（故障安全未知）、明确关闭与明确开启三态，消除 bool 零值陷阱（Spec F4）。
type DefaultThinkingState string

const (
	// DefaultThinkingUnknown: 零值（未声明），按故障安全视为可能默认开启思考，须满足 ThinkingBudgetMode 封顶契约。
	DefaultThinkingUnknown  DefaultThinkingState = ""
	// DefaultThinkingDisabled: 提供方明确声明省略 ThinkingLevel 时默认关闭思考。
	DefaultThinkingDisabled DefaultThinkingState = "DISABLED"
	// DefaultThinkingEnabled: 提供方明确声明省略 ThinkingLevel 时默认开启思考。
	DefaultThinkingEnabled  DefaultThinkingState = "ENABLED"
)

// ProviderTokenBounder 允许 ModelProvider 与 Invoke 共用完整请求构造器（含 jsonMode），
// 基于实际线上 wire 请求载荷计算可信输入 Token 保守上界（覆盖提供方真实序列化格式、JSON 模式字段、工具 Schema 展开、RawModelParts 与模板帧开销，Spec F4）。
type ProviderTokenBounder interface {
	EstimateWireInputUpperBound(systemInstruction string, messages []Message, tools []registry.ComponentDescriptor, params ModelParams, jsonMode bool) (upperTokens int, reliable bool, reason string)
}

// ModelCapabilities / ModelParams 增量兼容字段（runtime/model.go、runtime/types.go）
type ModelCapabilities struct {
	// ... 既有 ToolCalling, StructuredOutput, MaxContextTokens 保持不变 ...
	DefaultThinking            DefaultThinkingState `json:"default_thinking,omitempty"`              // 省略 ThinkingLevel 时的三态默认思考行为（零值=未知=故障安全）
	SupportsDisableThinking    bool                 `json:"supports_disable_thinking,omitempty"`     // 提供方是否真实支持通过 DISABLED/NONE 关闭思考
	ThinkingBudgetMode         ThinkingBudgetMode   `json:"thinking_budget_mode,omitempty"`          // 思考 Token 硬封顶能力
	ConservativeByteBoundValid bool                 `json:"conservative_byte_bound_valid,omitempty"` // 未实现 ProviderTokenBounder 时，是否允许纯文本/JSON 字节保守上界生效
}

type ModelParams struct {
	// ... 既有 ModelID, Temperature, MaxOutputTokens, ThinkingLevel 保持不变 ...
	MaxThinkingTokens int `json:"max_thinking_tokens,omitempty"` // 仅在 ThinkingBudgetExplicitCap 下由提供方硬强制的思考 Token 上界
}

// ParentCancelMarkerStore（扩展至 runtime.CheckpointStore，与既有 ClaimLatest / SaveWithFence / VerifyFence 共用权威存储锁与 OS 文件锁）：
// 严格分离“普通执行写回（SaveWithFence）”与“仅留痕受限写回（SaveAuditOnlyWithFence）”两条提交契约：
//  1. MarkParentCancelled：单次原子发布 parent-cancel-<parentRunID>.json（temp + fsync + Rename），冻结该根任务下全部子检查点；
//  2. ClaimLatest / SaveWithFence / VerifyFence（实际执行路径，涵盖 PEP 预写意图、审批派发检查点与调用前模型/工具围栏复检）：
//     在同一权威存储锁内检查 IsParentCancelled 与既有检查点的 ResumeForbidden，命中即直接拒绝（ErrParentCancelled / ErrResumeForbidden）；
//  3. ClaimLatestForAuditOnly / SaveAuditOnlyWithFence（仅留痕路径，专供 RecordSideEffectVerificationOnly 与 MarkCheckpointResumeForbidden）：
//     允许领取并写回父已取消的检查点以持久化终态并清除或保留 PendingIntent，但在存储层强制校验受限写回不变量：
//     - 禁止写入非受限执行态（StateRunning / StateWaitingTool / StatePendingToolApproval / StateReady）；
//     - 父已取消或原 ResumeForbidden==true 时，强制要求写入 ckpt.ResumeForbidden==true 且 ckpt.State ∈ {StateCancelled, StateTimedOut}；
//     - 仅允许清除或保留既有 PendingIntent（严禁新增 PendingIntent、严禁递增 ToolCallsDispatched）；
//     写入后重开仍保持 ResumeForbidden=true，无法再经 ClaimLatest / SaveWithFence 继续执行（Spec F6/F8）。
type ParentCancelMarkerStore interface {
	MarkParentCancelled(ctx context.Context, parentRunID, reason string, cancelledAt time.Time) error
	IsParentCancelled(ctx context.Context, parentRunID string) (cancelled bool, reason string, err error)
	ClaimLatestForAuditOnly(ctx context.Context, runID string, expectedSeq int64, holderID string, leaseTTL time.Duration) (Checkpoint, error)
	SaveAuditOnlyWithFence(ctx context.Context, ckpt Checkpoint, holderID string, fencingToken int64) (Checkpoint, error)
}

// RuntimeFaultHooks 增量测试钩子（生产为 nil，零开销）：
// BeforeModelInvoke 在 ClaimLatest/步骤边界之后、首次或下一次 provider.Invoke 准入检查之前触发，
// 用于确定性验证“已领取租约后、模型调用前发布父取消 -> 模型与工具调用增量均为 0”。
type RuntimeFaultHooks struct {
	// ... 既有 5 个钩子保持不变 ...
	BeforeModelInvoke func(ctx context.Context, step int) error
}

// MarkCheckpointResumeForbidden 供 CancelSession 在发布原子父取消标记后，逐分支同步补充单调 ResumeForbidden=true 审计状态
// （保留 PendingIntent 供事后留痕，不调用 runLoop）。
func (rt *HeadlessRuntime) MarkCheckpointResumeForbidden(ctx context.Context, runID, traceID, reason string, kernel SecurityKernelConfig) error

// Checkpoint 增量持久化字段（全部 omitempty，纳入 EnvelopeDigest 完整性校验）
type Checkpoint struct {
	// ... 既有字段保持不变 ...
	ParentRunID           string               `json:"parent_run_id,omitempty"`           // 关联根任务取消标记（跨重启 O(1) 校验父取消）
	ExecutedTools         []ExecutedToolRecord `json:"executed_tools,omitempty"`          // 随检查点保存与恢复的客观执行记录
	ResumeForbidden       bool                 `json:"resume_forbidden,omitempty"`        // 单调不可逆标记：一旦置 true，永久禁止恢复执行
	ResumeForbiddenReason string               `json:"resume_forbidden_reason,omitempty"` // 如 "PARENT_CANCELLED" | "TASK_EXPIRED"
}

// SecurityKernelConfig / PEPConfig 增量可选字段
type SecurityKernelConfig struct {
	// ... 既有字段保持不变 ...
	ToolQuotaCommitter ToolQuotaCommitter // 可选：将 PEP 单次派发提交点直接绑定到 BudgetLedger
	CaseInsensitiveFS  *bool              // 可选：透传给 PEP 真实目标路径校验（默认按宿主 OS）
}

// ManagedRunRequest 增量可选字段（零值时 100% 保持 G2-Sec 既有行为）
type ManagedRunRequest struct {
	// ... 既有字段保持不变 ...
	TraceID          string                  // 全链路关联追踪标识
	ParentRunID      string                  // 父运行标识（Main Agent 为空，SubAgent 指向 Main RunID）
	LogicalSubtaskID string                  // 逻辑子任务标识
	DelegationDepth  int                     // 0=Main Agent, 1=SubAgent（>1 直接拒绝）
	InitialTaint     security.TaintState     // 预置继承污点（来自染污主代理、前序接力实例或引用产物）
	ModelBudgetGuard ModelBudgetGuard        // 单次模型调用前在途预占守卫
	UnderProvisioned *UnderProvisionedConfig // 仅当 Enabled=true 时由内核自身挂载 sys.runtime.report_under_provisioned
	DeadlineOverride *time.Time              // 精确透传父/子较早截止时间（避免与 clock 重算偏移）
}

// ResumeRequest 增量可选字段
type ResumeRequest struct {
	// ... 既有字段保持不变 ...
	TraceID          string
	ModelBudgetGuard ModelBudgetGuard
	UnderProvisioned *UnderProvisionedConfig
}

// SideEffectResolveRequest（继续执行路径）增量可选字段
type SideEffectResolveRequest struct {
	// ... 既有字段保持不变 ...
	TraceID          string
	ModelBudgetGuard ModelBudgetGuard
	UnderProvisioned *UnderProvisionedConfig
}

// SideEffectAuditOnlyRequest 专用于仅留痕核实入口（父取消后、任务到期后、或 NOT_OBSERVED / ABORTED 场景），
// 结构上不包含恢复执行所需参数，严禁进入 runLoop 或派发任何新动作（Spec F6/F8）。
type SideEffectAuditOnlyRequest struct {
	RunID           string
	TraceID         string
	HolderID        string
	Resolution      SideEffectResolution
	ParentCancelled bool   // true 表示父任务已取消，核实后收口为 StateCancelled；false 表示父仍活跃
	CancelNote      string
	Kernel          SecurityKernelConfig
}

// ExecutionResult 增量可选字段（全部 omitempty）
type ExecutionResult struct {
	// ... 既有字段保持不变 ...
	TraceID            string                  `json:"trace_id,omitempty"`
	WaitingCallID      string                  `json:"waiting_call_id,omitempty"` // StateWaitingSubagent 时记录挂起的派发 CallID
	Taint              security.TaintState     `json:"taint,omitempty"`
	ExecutedTools      []ExecutedToolRecord    `json:"executed_tools,omitempty"`
	UnderProvisioned   *UnderProvisionedReport `json:"under_provisioned,omitempty"`
}
```

### 2. Assembler 最小扩展（`assembly/assembler.go`）

```go
// AssemblerOptions 增量可选字段（零值时 100% 保持 Gate 1 与 G2-Sec 行为）
type AssemblerOptions struct {
	// ... 既有字段保持不变 ...
	ModelBudgetGuard    runtime.ModelBudgetGuard // 复用同一预算准入与在途预占守卫（Spec F4）
	Clock               runtime.Clock            // 可控虚拟时钟，替代 time.Now() 精确计量组装耗时
	ForcedCapabilities  []string                 // UNDER_PROVISIONED 接力重组装时合并注入已核验的缺失能力
	AdditionalWritePool []registry.PermissionGrant // 可选：用于校验接力后写范围不越出已持预留
}
```

### 3. 编排内核核心数据结构（`orchestrator/`）

```go
package orchestrator

// RouteMode 控制用户入口的 L0/L2 路径行为（Spec F2）。
type RouteMode string

const (
	RouteAuto    RouteMode = "AUTO"     // 默认：首轮直答即 L0，调用派发原语即 L2
	RouteForceL0 RouteMode = "FORCE_L0" // 禁止派生子代理，尝试派发结构化拒绝
	RouteForceL2 RouteMode = "FORCE_L2" // 必须至少成功触发动态组装与子代理执行；直答报错、组装失败不降级
)

// WriteConflictPolicy 控制多个逻辑子任务申请重叠实际写入目标时的冲突处置（Spec F3）。
type WriteConflictPolicy string

const (
	WriteConflictQueue  WriteConflictPolicy = "QUEUE"  // 默认：先到先得、冲突排队等待释放（受取消与截止时间约束）
	WriteConflictReject WriteConflictPolicy = "REJECT" // 冲突即拒绝，返回结构化 ORCH_WRITE_CONFLICT
)

// SubtaskState 描述逻辑子任务在编排状态表中的生命周期状态。
type SubtaskState string

const (
	SubtaskQueued              SubtaskState = "QUEUED"
	SubtaskBlockedByDeps       SubtaskState = "BLOCKED_BY_DEPS"
	SubtaskWaitingSlot         SubtaskState = "WAITING_SLOT"
	SubtaskWaitingWriteLease   SubtaskState = "WAITING_WRITE_LEASE"
	SubtaskAssembling          SubtaskState = "ASSEMBLING"
	SubtaskRunning             SubtaskState = "RUNNING"
	SubtaskPendingApproval     SubtaskState = "PENDING_TOOL_APPROVAL"
	SubtaskSuspended           SubtaskState = "SUSPENDED"
	SubtaskUncertainSideEffect SubtaskState = "UNCERTAIN_SIDE_EFFECT"
	SubtaskResuming            SubtaskState = "RESUMING"
	SubtaskCompleted           SubtaskState = "COMPLETED"
	SubtaskUnderProvisioned    SubtaskState = "UNDER_PROVISIONED"
	SubtaskDependencyFailed    SubtaskState = "DEPENDENCY_FAILED" // 终态：前置逻辑子任务永久失败/取消/超时后级联收口（执行 0 次）
	SubtaskFailed              SubtaskState = "FAILED"
	SubtaskCancelled           SubtaskState = "CANCELLED"
	SubtaskLingering           SubtaskState = "CANCEL_LINGERING"
	SubtaskTimedOut            SubtaskState = "TIMED_OUT"
)

// IsTerminal reports whether the logical subtask has settled for batch closure (including DEPENDENCY_FAILED).
func (s SubtaskState) IsTerminal() bool {
	switch s {
	case SubtaskCompleted, SubtaskUnderProvisioned, SubtaskDependencyFailed,
		SubtaskFailed, SubtaskCancelled, SubtaskTimedOut:
		return true
	default:
		return false
	}
}

// WriteTargetSpec 描述逻辑子任务声明的共享写入目标或隔离副本合入目标（Spec F3）。
type WriteTargetSpec struct {
	Domain          string `json:"domain"`                     // filesystem | database | external_api ...
	ScopePrefix     string `json:"scope_prefix"`               // 如 "dir_a" 或 "table:orders"
	Action          string `json:"action,omitempty"`           // 如 "write" / "delete" / "mutate_dml"
	IsolatedCopyDir string `json:"isolated_copy_dir,omitempty"`// 非空表示在独立副本工作，完成后串行合入 ScopePrefix
}

// CanonicalWriteTarget 是解析符号链接、大小写与非文件规范标识后的真实底层目标。
type CanonicalWriteTarget struct {
	Domain        string `json:"domain"`
	Action        string `json:"action"`
	RawScope      string `json:"raw_scope"`
	CanonicalPath string `json:"canonical_path"` // 相对受控根的规范真实路径（或非文件规范目标）
	CanonicalKey  string `json:"canonical_key"`  // 用于冲突判定的规范键（含宿主大小写折叠）
}

// SubtaskDispatchSpec 是 Main Agent 通过内置原语提交的单个逻辑子任务定义。
type SubtaskDispatchSpec struct {
	LogicalSubtaskID     string                    `json:"logical_subtask_id,omitempty"` // 缺省自动生成确定性 ID
	Goal                 string                    `json:"goal"`
	RequiredCapabilities []string                  `json:"required_capabilities,omitempty"`
	DependsOn            []string                  `json:"depends_on,omitempty"`
	WriteTargets         []WriteTargetSpec         `json:"write_targets,omitempty"`
	NarrowedScope        *registry.AuthorizationScope `json:"narrowed_scope,omitempty"`  // 允许比父可委派上限更窄
	Budget               *runtime.BudgetConfig     `json:"budget,omitempty"`             // 缺省按父剩余余额确定性切分
	InputArtifactRefs    []string                  `json:"input_artifact_refs,omitempty"`
	SuspendAfterStep     int                       `json:"suspend_after_step,omitempty"` // 便于主动挂起场景
}

// SubtaskStructuredResult 是子代理向主代理回传的隔离结构化结果（不含子代理原始对话历史，Spec F5）。
type SubtaskStructuredResult struct {
	LogicalSubtaskID  string                        `json:"logical_subtask_id"`
	RunID             string                        `json:"run_id"`
	State             SubtaskState                  `json:"state"`
	ExitReason        runtime.ExitReason            `json:"exit_reason"`
	Summary           string                        `json:"summary"`
	StructuredOutput  map[string]any                `json:"structured_output,omitempty"`
	ArtifactRefs      []string                      `json:"artifact_refs,omitempty"`
	EvidenceRefs      []string                      `json:"evidence_refs,omitempty"`
	SourceTaint       security.TaintState           `json:"source_taint"`
	Usage             runtime.UsageMetrics          `json:"usage"`
	AssemblyUsage     runtime.UsageMetrics          `json:"assembly_usage"`
	ExecutionDuration time.Duration                 `json:"execution_duration"`
	ReassemblyCount   int                           `json:"reassembly_count"`
	ErrorCode         string                        `json:"error_code,omitempty"`
	ErrorMessage      string                        `json:"error_message,omitempty"`
	PendingApproval   *PendingApprovalView          `json:"pending_approval,omitempty"`
	PendingSideEffect *PendingSideEffectView        `json:"pending_side_effect,omitempty"`
	AssemblyTraces    []assembly.AssemblyDecisionTrace `json:"assembly_traces,omitempty"`
	UnderProvisioned  *runtime.UnderProvisionedReport  `json:"under_provisioned,omitempty"`
}

// PendingApprovalView 暴露给外部有权审批人的待批票据视图（主代理与模型无权代批，Spec F6）。
type PendingApprovalView struct {
	LogicalSubtaskID string                 `json:"logical_subtask_id"`
	RunID            string                 `json:"run_id"`
	CheckpointSeq    int64                  `json:"checkpoint_seq"`
	Ticket           runtime.ApprovalTicket `json:"ticket"`
}

// PendingSideEffectView 暴露给外部操作员的未决副作用核实视图（Spec F6）。
type PendingSideEffectView struct {
	LogicalSubtaskID string                          `json:"logical_subtask_id"`
	RunID            string                          `json:"run_id"`
	CheckpointSeq    int64                           `json:"checkpoint_seq"`
	Intent           runtime.PendingSideEffectIntent `json:"intent"`
	TaskExpired      bool                            `json:"task_expired"`
	ParentCancelled  bool                            `json:"parent_cancelled"`
	BlockedDownstream []string                       `json:"blocked_downstream,omitempty"`
}

// LingeringBranchInfo 记录取消宽限期届满仍未退出的滞留分支及持续锁定的写范围（Spec F8）。
type LingeringBranchInfo struct {
	LogicalSubtaskID   string                 `json:"logical_subtask_id"`
	RunID              string                 `json:"run_id"`
	LockedWriteTargets []CanonicalWriteTarget `json:"locked_write_targets,omitempty"`
	MarkedAt           time.Time              `json:"marked_at"`
}

// OrchestratorConfig 配置 G2-Orch 编排器实例。
type OrchestratorConfig struct {
	MaxConcurrentSubagents int
	MaxAutoReassemblies    int                 // 默认 1（每个 LogicalSubtaskID 上限，换 RunID 不重置）
	WriteConflictPolicy    WriteConflictPolicy // 默认 WriteConflictQueue
	CancelGracePeriod      time.Duration       // 默认 2s（测试中由可控 Clock 驱动）
	RouteMode              RouteMode           // 默认 RouteAuto
	CaseInsensitiveFS      *bool               // nil 时按宿主 OS 自动判定；测试可显式指定
	TokenEstimator         runtime.TokenEstimator
	ApprovalMode           runtime.ApprovalMode // 默认 runtime.ApprovalModeSuspend
	ApprovalHandler        runtime.ApprovalHandler
	ApprovalTTL            time.Duration
	LeaseTTL               time.Duration
	Clock                  runtime.Clock
	AuditSink              security.AuditSink
	CheckpointStore        runtime.CheckpointStore
	PolicyEngine           *security.PolicyEngine
	TaintEngine            *security.TaintEngine
	AuthorityProvider      runtime.AuthorityProvider
	AssemblerOpts          assembly.AssemblerOptions
	EnvCapabilities        []string
	TopK                   int
	FaultHooks             *runtime.RuntimeFaultHooks
	SubagentFaultHooks     func(logicalSubtaskID string, runAttempt int) *runtime.RuntimeFaultHooks
	IsolatedCopyMerger     IsolatedCopyMerger  // 可选：独立隔离副本串行合入实现（默认内置安全文件合入器）
}

// OrchestrationRequest 是用户侧 Main Agent 任务入口参数。
type OrchestrationRequest struct {
	TraceID            string
	RootRunID          string
	Task               runtime.TaskSpec
	ModelParams        runtime.ModelParams
	MainSystemPrompt   string
	SubSystemPrompt    string
	RouteModeOverride  RouteMode
}

// OrchestrationResult 是根任务执行或暂停等待外部输入时的结构化输出。
type OrchestrationResult struct {
	TraceID             string                            `json:"trace_id"`
	RootRunID           string                            `json:"root_run_id"`
	RouteTaken          string                            `json:"route_taken"` // "L0" | "L2" | "REJECTED"
	State               runtime.InstanceState             `json:"state"`
	ExitReason          runtime.ExitReason                `json:"exit_reason"`
	FinalText           string                            `json:"final_text,omitempty"`
	ErrorCode           string                            `json:"error_code,omitempty"`
	ErrorMessage        string                            `json:"error_message,omitempty"`
	Subtasks            map[string]SubtaskStructuredResult `json:"subtasks,omitempty"`
	PendingApprovals    []PendingApprovalView             `json:"pending_approvals,omitempty"`
	PendingSideEffects  []PendingSideEffectView           `json:"pending_side_effects,omitempty"`
	LingeringBranches   []LingeringBranchInfo             `json:"lingering_branches,omitempty"`
	MainUsage           runtime.UsageMetrics              `json:"main_usage"`
	AssemblyUsage       runtime.UsageMetrics              `json:"assembly_usage"`
	SubagentExecUsage   runtime.UsageMetrics              `json:"subagent_exec_usage"`
	TotalUsage          runtime.UsageMetrics              `json:"total_usage"` // 严格单次记账等于三者之和
	AssemblyModelCalls  int                               `json:"assembly_model_calls"`
	SubagentsDispatched int                               `json:"subagents_dispatched"`
	WallClockDuration   time.Duration                     `json:"wall_clock_duration"`
	CumulativeExecTime  time.Duration                     `json:"cumulative_exec_time"`
	MainTaint           security.TaintState               `json:"main_taint"`
	BudgetSnapshot      BudgetLedgerSnapshot              `json:"budget_snapshot"`
}
```

### 4. 核心接口契约

```go
// Main Agent 挂起与恢复的运行时契约（runtime/managed_loop.go）：
// 1. 当 Main Agent（DelegationDepth==0）调用 sys.orch.dispatch_subagent 返回 *WaitingSubagentError 时，
//    ManagedInstance 不追加该 CallID 的 ToolCallReply、保持 activeCallIndex 指向该未结清调用，
//    将状态切至 StateWaitingSubagent 并返回 ExecutionResult{State: StateWaitingSubagent, WaitingCallID: callID}，
//    由 OrchestrationSession 持有该活跃 *ManagedInstance 句柄。
// 2. 当对应批次全部逻辑子任务收口后，Orchestrator 合并全部 SourceTaint 并调用以下方法恢复 Main Agent 推理：
func (m *ManagedInstance) CompleteWaitingSubagent(ctx context.Context, callID string, out registry.ToolOutput, sourceTaint security.TaintState) ExecutionResult

// Orchestrator 对外暴露清晰分离的执行、异步挂起恢复与仅留痕核实接口：
type Orchestrator interface {
	// 启动根任务（承载 Main Agent 通用 Runtime 循环；遇挂起子分支时 Main Agent 停留在 StateWaitingSubagent 并返回待处理视图）
	RunTask(ctx context.Context, req OrchestrationRequest) (*OrchestrationSession, OrchestrationResult)

	// 推进处于 StateWaitingSubagent 的会话：
	// 1. 先同步推进已到期无人审批分支并调度新解除阻塞的就绪下游子任务；
	// 2. 对前置任务已进入永久非成功终态（FAILED / CANCELLED / TIMED_OUT / 终局 UNDER_PROVISIONED / DEPENDENCY_FAILED）
	//    的依赖阻塞下游，确定性级联收口为终态 SubtaskDependencyFailed（组装 0 次、执行 0 次、写入审计）；
	//    若前置仅处于临时挂起态（PENDING_TOOL_APPROVAL / SUSPENDED / UNCERTAIN_SIDE_EFFECT），下游仍保持非终态 SubtaskBlockedByDeps；
	// 3. 若当前批次仍有非终态分支，原样返回 StateWaitingSubagent 及待处理视图（不调用 Main Agent 模型）；
	// 4. 仅当当前批次全部逻辑子任务均已进入终态（含 SubtaskDependencyFailed）时，受 batch.mainResumedOnce 保护，
	//    合并全部 SourceTaint 并【严格仅调用一次】mainInst.CompleteWaitingSubagent 续接主代理推理；
	//    批次已续接且根任务已达终态时重复调用 ContinueSession 幂等返回既有终态结果，不再唤醒主代理。
	ContinueSession(ctx context.Context, sessionID string) OrchestrationResult

	// 1. 待审批分支：提交外部人工批准或拒绝，经统一取消/恢复线性化边界与并发名额池调用 G2-Sec ResumeFromCheckpoint
	SubmitSubtaskApproval(ctx context.Context, sessionID, logicalSubtaskID string, decision runtime.ApprovalDecision) (SubtaskStructuredResult, error)

	// 2. 无人审批超时推进的所有权与同步入口：
	// 所有权归属 OrchestrationSession 内部的 approvalExpiryManager：
	// 任一子任务进入 PENDING_TOOL_APPROVAL 时，会话自动通过 runtime.AfterDeadline(clk, ticket.ExpiresAt, ...)
	// 登记一次性触发器，在时钟越过票据过期时刻（早于根截止时间）时无需人工回调即自动经统一边界与名额池推进默认拒绝；
	// 会话终态或 CancelSession 时统一 StopAll() 清理全部未触发定时器，保证零泄漏。
	// DriveExpiredApprovals 作为同步辅助入口（同时被 ContinueSession 内部调用），确保同步推进无竞态遗漏。
	DriveExpiredApprovals(ctx context.Context, sessionID string) ([]SubtaskStructuredResult, error)

	// 3. 主动挂起分支：调度条件满足后经统一边界与名额池调用 G2-Sec ResumeFromCheckpoint（不附审批决定）
	ResumeSuspendedSubtask(ctx context.Context, sessionID, logicalSubtaskID string) (SubtaskStructuredResult, error)

	// 4. 未决副作用【继续执行】核实入口：
	// 仅允许在父未取消、未到期且结论可继续执行（CONFIRMED_EXECUTED / CONFIRMED_NOT_EXECUTED_FENCED）时恢复：
	// 必须先取并发名额并在统一线性化边界内登记活跃分支后调用 G2-Sec ResolveUncertainSideEffect；
	// 若结论为 NOT_OBSERVED 或 ABORTED，自动分流至仅留痕入口（见下表）；若父已取消则拒绝恢复执行。
	ResumeSubtaskAfterSideEffectVerification(ctx context.Context, sessionID, logicalSubtaskID string, res runtime.SideEffectResolution) (SubtaskStructuredResult, error)

	// 5. 未决副作用【仅留痕】核实入口（专用于父已取消/已到期后、或 NOT_OBSERVED / ABORTED 场景）：
	// 绝不申请并发执行名额、绝不调用 runLoop、绝不派发任何新工具；
	// 严格按「父任务状态 × 核实结论」分流决定状态收口与资源释放（详见模块 1 决策表）。
	RecordSubtaskSideEffectVerificationOnly(ctx context.Context, sessionID, logicalSubtaskID string, res runtime.SideEffectResolution) (SubtaskStructuredResult, error)

	// 6. 根任务级联取消：与全部恢复入口共享同一线性化生效边界，等待已入列活跃分支协作退出并在宽限期后标记滞留
	CancelSession(ctx context.Context, sessionID, reason string) OrchestrationResult
}

// MergeSerialRequest 封装隔离副本串行合入所需的全部安全复验上下文（Spec F3 / 不做的事）。
type MergeSerialRequest struct {
	WorkspaceDir      string
	IsolatedCopyDir   string
	TargetRelDir      string
	LogicalSubtaskID  string
	RunID             string
	TraceID           string
	Deadline          time.Time
	Clock             runtime.Clock
	AuthorityProvider runtime.AuthorityProvider
	PolicyEngine      *security.PolicyEngine
	AuditSink         security.AuditSink
	ArtifactStore     *ArtifactStore
	ScopedWriter      registry.ScopedFileWriter // 绑定至已取得预留的目标目录内核句柄
	BaselineDigests   map[string]string         // 副本创建时目标目录文件基线 SHA-256（用于冲突检测）
}

// IsolatedCopyMerger 定义独立隔离副本向实际目标目录的串行合入契约（Spec F3 / 不做的事）：
//  1. 合入前置条件：调用方已通过 WriteReservationTable.AcquireForMerge 持有目标目录共享写预留；
//  2. 提交前最新授权与活性复验：修改目标任何字节前，必须校验父未取消、now < Deadline，并经 AuthorityProvider + PolicyEngine
//     复验当前最新三方授权上限仍允许对目标目录执行 filesystem:write（撤权则返回 ORCH_MERGE_AUTH_REVOKED、0 修改目标、保留产物并审计）；
//  3. 仅支持单步可原子发布（单文件原子替换）：本阶段 DefaultIsolatedCopyMerger 在只读预检阶段扫描变更集，
//     若变更集包含超过 1 个目标文件（无法由单次内核 renameat / FileRenameInfo 保证失败时目标内容完全不变），
//     在修改目标任何字节前直接拒绝并返回 ORCH_MERGE_MULTI_FILE_UNSUPPORTED，同时保留全部待合入产物引用；
//  4. 冲突保护：只读预检检测到目标文件相对 BaselineDigests 已被外部修改或校验失败时，0 字节修改目标，
//     保留待合入产物引用并返回 ErrMergeConflict；单文件合入经 ScopedFileWriter 内核句柄原子替换落盘。
type IsolatedCopyMerger interface {
	MergeSerial(ctx context.Context, req MergeSerialRequest) ([]string, error)
}
```

---

## 模块设计

### 模块 1：Runtime 内核扩展（`runtime/`）

**职责：**
1. **`runtime/budget_guard.go`**：实现 `ModelBudgetGuard` 接口、可信保守上界估算器 `ConservativeTokenEstimator` 及 **`ClassifyModelCallUsage(err error, resp ModelResponse, prices PriceSheet, maxCostUSD float64) (ModelCallSettlementStatus, UsageMetrics)`**：
   - **调用准入可信计费上界定义（强绑定 Provider 完整请求配置与三态默认思考契约）**：
     - **Provider 实际输入 Token 保守上界（$T_{\text{in}}$，共用含 `jsonMode` 的真实请求构造器）**：当存在 `MaxTotalTokens > 0` 或 `MaxCostUSD > 0` 约束时，按以下严格故障安全优先级确定 $T_{\text{in}}$：
       1. 若当前 `ModelProvider` 实现 `ProviderTokenBounder`：`OpenAICompatProvider` 抽取共享 `buildChatCompletionRequestBody(..., jsonMode)`、`GeminiProvider` 抽取共享 `buildGenerateContentRequestBody(..., jsonMode)`，使 `EstimateWireInputUpperBound(..., jsonMode)` 与 `Invoke(..., jsonMode)` 共用**逐字节一致的完整请求体构造逻辑**（包含 JSON 模式 `response_format` / `responseMimeType`、工具定义、系统提示词与 `RawModelParts`），据此计算保守字节上界 + 帧开销（遇不可编码/不透明非文本二进制 `RawModelParts` 或溢出返回 `reliable=false`）；`FakeModelProvider` 同步实现该接口；`assembly/assembler.go` 透传 `jsonMode=true`，`runtime/managed_loop.go` 透传 `jsonMode=false`；`reliable=false` 则调用前阻断（0 调用）；
       2. 否则，仅当 `caps.ConservativeByteBoundValid == true`、请求不含未建模的 `RawModelParts` 且已配置 `TokenEstimator` 时，方可使用 `ConservativeTokenEstimator.EstimateInputUpperBound`（规范 JSON 序列化字节数 + JSON 模式额外约束开销 + 帧开销）；
       3. 若以上均不满足（未知 Provider 既未实现实际 wire 输入上界估算，也未声明 `ConservativeByteBoundValid`），因无法可靠限定实际输入用量，直接判 `reliable=false` 故障安全阻断（0 调用）；若超出 `caps.MaxContextTokens` 同样阻断；
     - **三态默认思考与 Provider 保证的思考 Token 上界（$T_{\text{think}}$）**：先依据三态枚举 `caps.DefaultThinking` 严格判定思考是否确认为关闭——**仅当**（`caps.DefaultThinking == DefaultThinkingDisabled` 且 `ThinkingLevel` 为空/`DISABLED`/`NONE`）或（`ThinkingLevel` 显式为 `DISABLED`/`NONE` 且 `caps.SupportsDisableThinking == true`）时，思考才确认为关闭（$T_{\text{think}} = 0$）；在**其余全部情形**——包括**未声明默认思考（`caps.DefaultThinking == DefaultThinkingUnknown`）且省略 `ThinkingLevel`**、明确开启默认思考（`DefaultThinkingEnabled`）、显式开启 `ThinkingLevel`，或尝试在 `SupportsDisableThinking == false` 模型上关闭思考——均按思考可能开启处理：当存在 `MaxTotalTokens > 0` 或 `MaxCostUSD > 0` 约束时，必须依据 `caps.ThinkingBudgetMode` 判定：
       1. `ThinkingBudgetIncludedInMaxOutput`（提供方保证 `ThoughtsTokens + CandidatesTokens <= params.MaxOutputTokens`）：令 $T_{\text{think}} = 0$（由裁剪后的 $M$ 统一封顶）；
       2. `ThinkingBudgetExplicitCap`（提供方在底层请求中硬强制 `params.MaxThinkingTokens` 上界）：要求 `params.MaxThinkingTokens > 0` 并令 $T_{\text{think}} = \text{params.MaxThinkingTokens}$（`ModelProvider.Invoke` 必须将 `MaxThinkingTokens` 透传至请求参数）；若 `params.MaxThinkingTokens <= 0` 则判 `reliable=false` 阻断；
       3. `ThinkingBudgetUnsupported`（默认）：因提供方无法保证思考 Token 上界，直接判 `reliable=false` 故障安全阻断（0 调用），确保“能估算输入但未声明默认思考且无硬封顶”的 Provider 在受预算约束时调用增量为 0；
     - **零缓存假设 + 费率合法性 + 统一预占公式**：当 `MaxCostUSD > 0` 时，强制要求 `PriceSheet.InputPerMTokUSD > 0`、`OutputPerMTokUSD > 0` 且均有限非 NaN/Inf，否则 `reliable=false`（0 调用）。固定前置最坏费用（0% 缓存命中，思考 Token 按 `PriceSheet.ComputeCost` 同口径以 `OutputPerMTokUSD` 计费）：
       $$C_{\text{fixed}} = \frac{T_{\text{in}}}{10^6}\cdot\text{InputPerMTokUSD} + \frac{T_{\text{think}}}{10^6}\cdot\text{OutputPerMTokUSD}$$
       剩余 Token 输出空间 $\text{remTok} = B_{\text{avail,tok}} - T_{\text{in}} - T_{\text{think}}$；当 `MaxCostUSD > 0` 时剩余费用输出空间 $\text{remCostOut} = \lfloor \frac{B_{\text{avail,usd}} - C_{\text{fixed}}}{\text{OutputPerMTokUSD}} \times 10^6 \rfloor$；当 `MaxTotalTokens > 0` 或 `MaxCostUSD > 0` 且 `params.MaxOutputTokens <= 0` 时收口至剩余可覆盖上限（严禁无界 `0` 放行），令裁剪后输出上限 $M = \min(\text{reqMaxOut}, \text{remTok}, \text{remCostOut})$；
     - **准入阻断与在途锁定**：若剩余步数 $< 1$、或 $M < \text{minOutputTokens}$（默认 1）、或（当 `MaxCostUSD > 0` 时）$B_{\text{avail,usd}} < C_{\text{fixed}} + \frac{\text{minOutputTokens}}{10^6}\cdot\text{OutputPerMTokUSD}$，则在 `provider.Invoke` 前直接阻断（模型调用次数增量为 0）；通过时原子锁定在途预占：`ReservedSteps = 1`、`ReservedTokens = T_in + T_think + M`、`ReservedCostUSD = C_fixed + (M / 1e6) * OutputPerMTokUSD`（同时覆盖独立计费思考 Token 的 Token 与费用预占）。
   - **调用后三态判定（覆盖成功响应缺少可靠用量）**：
     - 请求未发往模型即中止 → `CallNotInvoked`（0 消耗，全额退还预占）；
     - 请求已发往模型且 `err == nil`：必须校验 `resp.Usage` 可靠性——若存在负值/NaN/Inf、对真实请求返回 `TotalTokens <= 0`、分项与总量矛盾、或 `MaxCostUSD > 0` 时无法由 `resp.Usage` 与 `PriceSheet` 得到合法正费用，均判定为 **`CallUsageUnknown`**（按 `max(actual, reserved)` 故障安全入账，绝不把缺少可靠用量的成功响应当作零消耗退还）；仅当全部用量与费用字段可靠合法时判定为 `CallUsageKnown`；
     - 请求已发往模型且 `err != nil`：除非 `resp.Usage` 已携带经上述校验通过的可靠计费用量，否则一律判定为 `CallUsageUnknown`。
2. **`runtime/managed_loop.go`**：
   - 在 `NewManagedInstance` 中强制校验 `DelegationDepth <= 1`（超限直接拒绝并写入 `ORCH_DEPTH_EXCEEDED` 审计），支持绑定 `InitialTaint` 与 `DeadlineOverride`；Main Agent 专用编排原语（`sys.orch.dispatch_subagent`、`sys.orch.read_artifact`）由编排层在构造 Main Agent 独立只读 `Registry` / `HeadlessRuntime` 时注册，与冻结 30 工具业务注册表完全物理隔离，确保 `NewManagedInstance` 仍 100% 仅信任注册表中的权威描述符（保持 `G2-Sec` 权威描述符不变量，且不改变 `reg-b8218308dfcd9b95`）；
   - **主代理 `WAITING_SUBAGENT` 挂起与恢复契约**：当 `DelegationDepth == 0` 且内置 `sys.orch.dispatch_subagent` handler 返回 `*WaitingSubagentError` 时，`invokeCommittedHandler` 不写入 `ToolCallReply`、保持 `activeCallIndex` 指向当前 `CallID`，将实例状态切换为 `StateWaitingSubagent`（`ExitWaitingSubagent`）并退出 `runLoop`；后续由 `CompleteWaitingSubagent(ctx, callID, out, sourceTaint)` 校验 `state == StateWaitingSubagent` 与 `CallID` 匹配、合并 `sourceTaint`、以 `TrustUntrustedData` 写入 `ToolCallReply`、推进 `activeCallIndex++` 后切换至 `StateRunning` 重新进入 `runLoop`；
   - **单次模型调用前取消准入边界、在途预占与三态结算**：在 `runLoop` 每次进入 `m.rt.provider.Invoke` 前（**在释放 `m.mu` 之后、不持有任何 runtime 锁**），必须严格区分**取消后尝试新准入**与**已准入在途调用**：
     1. 触发可选测试钩子 `BeforeModelInvoke(ctx, currentStep)` 后，第一时间检查 `ctx.Err()` 与 `m.deadline`，并若配置了 `CheckpointStore` 则调用 **`store.VerifyFence(ctx, m.runID, m.holderID, m.fencingToken)`**（在同一权威存储锁内校验租约围栏 + `IsParentCancelled(m.parentRunID)` + `!latest.ResumeForbidden`）；
     2. **取消后尝试新准入**：若上述检查或随后 `ModelBudgetGuard.AdmitModelCall(..., jsonMode=false)` 检出取消/父取消标记/围栏失效，立即阻断准入、**绝不进入 `provider.Invoke`**（模型调用增量为 0、工具调用增量为 0、预算预占为 0），写 `MODEL_CALL_CANCELLED_PRE_ADMIT` 审计并释放租约收口为 `StateCancelled`（绝不调用 `SaveWithFence` 覆盖取消状态）；
     3. **已准入且在途的模型调用**：准入通过并锁定在途预占后，向 `provider.Invoke` 传入受根取消树与 `min(taskDeadline, leaseExpiresAt)` 约束的 `boundedCtx`；若调用在途期间发生父取消，`boundedCtx` 实时传播取消信号，调用返回后经 `ClassifyModelCallUsage` 按 `CallUsageKnown` / `CallUsageUnknown` 结清，且随后若返回了 `ToolCalls` 也会在进入派发前被 `ctx.Err()` 与 `VerifyFence` / `SaveWithFence` 100% 阻断（工具调用增量为 0）；
   - **工具次数预算与 PEP 二阶段提交 + 全路径权威对账协议**：`PEP` 接入可选 `ToolQuotaCommitter`——`CheckPreconditions` 仅调用只读 `CanCommitToolCall()`；在 `CommitDirectDispatch` / `CommitApprovedDispatch` 临界区内先 `ReserveToolCall()` 锁定 1 次配额（释放 `BudgetLedger.mu` 后执行 `commitFn` 返回 `(committed bool, err error)`）：对有检查点发布的派发，`committed == true` 当且仅当 `head.json` 已原子发布成功（即使随后触发 post-publish 钩子或崩溃仍为 `true`）；对无检查点发布的派发（常规幂等工具或未启用 `CheckpointStore` 的主/子代理派发），`committed == true` 当且仅当放行审计写入成功且 PEP 内存提交点完成。`committed == true` 时调用 `ConfirmToolCall(tokenID)` 绝不回滚，`committed == false` 时调用 `RollbackToolCall(tokenID)` 与 PEP 内存配额同步回滚（净扣减为 0）；恢复/核实或运行段结束时均调用 `ReconcileRunToolCalls(runID, authoritativeDispatched)` 完成幂等对账与残留预扣清理；
   - 明确区分 `errors.Is(ctx.Err(), context.Canceled)`（进入 `StateCancelled / ExitCancelled`）与 `DeadlineExceeded` / `!now.Before(m.deadline)`（进入 `StateTimedOut / ExitTimedOut`）；
   - **客观执行记录持久化与恢复**：每次工具 handler 实际成功返回后（以及 `ResolveUncertainSideEffect` 收到 `SideEffectConfirmedExecuted` 时），在 `m.mu` 下向 `m.executedTools` 追加 `ExecutedToolRecord`，随每次 `Checkpoint` 序列化并计入 `EnvelopeDigest`，在 `hydrateInstanceFromCheckpoint` 中完整恢复，并在 `ExecutionResult` 返回 `Taint`、`ExecutedTools` 与 `UnderProvisioned`；
   - 支持内核动态向运行中的 `ManagedInstance` 单调合并外部传入污点（`MergeExternalTaint(taint security.TaintState)`），供 Main Agent 接收子任务结构化结果或读取受控产物时立即更新主代理实例级污点。
3. **`runtime/under_provisioned.go`**：实现内核保留原语 `sys.runtime.report_under_provisioned`（当 `UnderProvisionedConfig.Enabled == true` 时挂载，绕过业务写权限但受确定性内核核验；执行时**不持有任何 runtime 锁**）：
   - 核验 1（可信任务能力约束相关性，绝不退化为模型自填非空理由）：对 `missing_capabilities` 规范化去重后，逐项校验每个能力标签 `c` 格式合法且满足编排内核注入的可信约束——`c ∈ TaskExpectedCapabilities` 或（`c` 匹配 `AllowedCapabilityPrefixes` 且在 `RegistryCapabilityVocab` 合法词表内）；任何不满足可信约束的标签（即使模型填了长篇 `reason`）一律剔除并拒绝报缺；
   - 核验 2（产物归属与完整性）：遍历拟移交 `artifact_refs`，调用 `ArtifactVerifier.VerifyOwnedArtifact` 验证存在、SHA-256 校验和有效且归属当前 `LogicalSubtaskID`；
   - 核验 3（逐项集合并集差集）：合并当前已挂载全部业务工具的 `EffectiveCapabilities()` 为集合 $C_{\text{mounted}}$，计算逐项差集 $\Delta = C_{\text{valid}} \setminus C_{\text{mounted}}$；若 $\Delta = \emptyset$（例如工具 1 覆盖 X、工具 2 覆盖 Y、报缺 `[X, Y]`），拒绝报缺并向模型返回已覆盖工具列表，原实例继续运行；仅当 $\Delta \neq \emptyset$ 时，以 $\Delta$、已核验产物引用与随检查点连续累积的内核客观 `ExecutedToolRecord` 构建 `UnderProvisionedReport` 并干净终止为 `StateUnderProvisioned / ExitUnderProvisioned`。
4. **`runtime/recovery.go`**：
   - 在 `ResumeFromCheckpoint` 的 `StatePendingToolApproval` 分支补齐**无人审批超时推进**：当 `req.ApprovalDecision == nil` 且 `inst.pendingApproval != nil && !now.Before(inst.pendingApproval.ExpiresAt)`（票据已先于任务截止时间过期）时，经 `ApprovalCoordinator` 将票据原子置为 `ApprovalExpired`、写 `APPROVAL_EXPIRED` 审计（工具执行与配额扣减均为 0），并按 `HardAbortOnDeny` 转 `StateCancelled` 或回传 `APPROVAL_TIMEOUT_DENIED` 结构化工具错误继续运行 `runLoop`；
   - 新增显式独立入口 **`RecordSideEffectVerificationOnly(ctx, SideEffectAuditOnlyRequest) ExecutionResult`**，**结构上绝不调用 `tightenPolicyOnResume`、`inst.runLoop` 或任何工具/模型**。**入口受理条件与禁止恢复持久化**：
     - 允许受理任意满足 `ckpt.PendingIntent != nil` 且 `ckpt.State ∈ {StateUncertainSideEffect, StateCancelled, StateTimedOut}` 的检查点（确保父取消或到期后因 `NOT_OBSERVED` 保留 `PendingIntent` 的检查点仍可接收后续确定性核实结论并清除未决意图）；
     - **持久化禁止恢复决定（单调不可逆）**：当 `req.ParentCancelled == true` 或 `expired == true` 时，`RecordSideEffectVerificationOnly` 必须将 **`ckpt.ResumeForbidden = true`**（及 `ResumeForbiddenReason = "PARENT_CANCELLED" / "TASK_EXPIRED"`）连同核实结果原子持久化到检查点（纳入 `EnvelopeDigest`），且后续任何检查点更新都只能单调保持 `ResumeForbidden == true` 绝不可重置为 `false`；
     - 严格按「父任务/到期状态 × 核实结论」二维决策表执行：

   | 父任务 / 到期状态 | 核实结论（`Outcome`） | `PendingIntent` 处理 | 持久化状态与 `ResumeForbidden` | 后续可否继续核实 | 编排层资源与下游处理 |
   |---|---|---|---|---|---|
   | 活跃（未取消且未到期且原 `ResumeForbidden==false`） | `NOT_OBSERVED` | **保留** | **保持 `StateUncertainSideEffect`**（`ResumeForbidden=false`） | **是**（待核实） | **保持待核实、保持下游阻塞、继续锁定写预留与预算** |
   | 活跃（未取消且未到期且原 `ResumeForbidden==false`） | `ABORTED` | 清除 | `StateCancelled`（`ResumeForbidden=true`） | 否（已结清） | 终态收口、下游级联 `DEPENDENCY_FAILED`、释放非滞留写预留并结清预算 |
   | 活跃（未取消且未到期且原 `ResumeForbidden==false`） | `CONFIRMED_EXECUTED` / `CONFIRMED_NOT_EXECUTED_FENCED` | 不修改（拒绝） | 拒绝受理（引导走继续执行入口） | 是（原状不变） | 返回结构化错误，防止活跃可恢复分支误走仅留痕路径 |
   | 父已取消（或已到期，或原 `ResumeForbidden==true`） | `NOT_OBSERVED` | **保留（可续核）** | `StateCancelled`（到期为 `StateTimedOut`）+ **`ResumeForbidden=true`** | **是**（仅可经仅留痕入口提交终局核实） | 严禁新派发；分支对外仍保留在待核实取证视图；若存在滞留执行器则继续锁定写预留 |
   | 父已取消（或已到期，或原 `ResumeForbidden==true`） | `ABORTED` | 清除 | `StateCancelled`（到期为 `StateTimedOut`）+ **`ResumeForbidden=true`** | 否（已结清） | 写核实审计、清除待核实视图、释放非滞留写预留并结清预算 |
   | 父已取消（或已到期，或原 `ResumeForbidden==true`） | `CONFIRMED_EXECUTED` / `CONFIRMED_NOT_EXECUTED_FENCED` | 清除 | `StateCancelled`（到期为 `StateTimedOut`）+ **`ResumeForbidden=true`** | 否（已结清） | 仅写故障安全核实审计、清除待核实视图、**0 模型/工具执行**、释放非滞留写预留并结清预算 |

   - **持久取消标记、执行写回与仅留痕写回的权威存储边界（进程内 + 跨进程/重启零窗口）**：
     - **CheckpointStore 权威互斥边界**：每个子代理检查点均在 `EnvelopeDigest` 内持久化其 `ParentRunID`。`CheckpointStore` 将 `MarkParentCancelled`、`ClaimLatest`、`SaveWithFence`（PEP 预写意图、审批派发与普通运行写回的实际入口）、`VerifyFence`、`ClaimLatestForAuditOnly` 与 `SaveAuditOnlyWithFence` 全部纳入**同一权威存储锁（内存锁 + OS 文件锁）**：
       1. `CancelSession` 先在 `session.mu` 置位 `cancelling = true`（立即阻断所有进程内新恢复准入，同时不持 `session.mu` 执行磁盘 I/O 以严格遵守锁序）、释放 `session.mu` 后同步调用 `CheckpointStore.MarkParentCancelled(ctx, rootRunID, reason, now)` 完成**单次原子落盘**（`parent-cancel-<rootRunID>.json` 经 `fsync` + 原子 `Rename`；写盘失败遵循故障安全原则报错，不谎称已持久冻结）；随后重获 `session.mu` 完成 `cancelled = true`、`rootCancel()` 与快照 `activeRuns`，再逐分支经 `ClaimLatestForAuditOnly` + `SaveAuditOnlyWithFence` 补充 `MarkCheckpointResumeForbidden` 审计状态；
       2. **继续执行路径权威拦截（`ClaimLatest` / `SaveWithFence` / `VerifyFence`）**：
          - `ResumeFromCheckpoint` 与 `ResolveUncertainSideEffect` 调用 `store.ClaimLatest` 时，存储层在**同一权威锁内**检查 `ckpt.ParentRunID` 对应的 `IsParentCancelled`（I/O 错误故障安全拒绝）与 `ckpt.ResumeForbidden`——若任一为真，直接拒绝授予执行租约（`ErrParentCancelled` / `ErrResumeForbidden`，写 `RECOVERY_PARENT_CANCELLED_DENIED` 审计，0 模型/工具执行）；
          - 即使恢复在 `MarkParentCancelled` 发布前已领取租约，一旦 `MarkParentCancelled` 落盘，该实例下一次 **`provider.Invoke` 前的 `VerifyFence` 准入检查**、以及任何 **`SaveWithFence`**（含 PEP 非幂等预写意图发布、审批派发检查点发布与常规步骤落盘）和 **`invokeCommittedHandler` 调用前 `VerifyFence`** 均在同一权威锁内检出 `IsParentCancelled == true` 并立即阻断（模型与工具调用增量均为 0，普通写回被拒）；
       3. **仅留痕受限写回契约（`ClaimLatestForAuditOnly` + `SaveAuditOnlyWithFence`）**：
          - `RecordSideEffectVerificationOnly` 与 `MarkCheckpointResumeForbidden` 专走 `ClaimLatestForAuditOnly` 领取并经 **`SaveAuditOnlyWithFence`** 持久化终态及清除/保留 `PendingIntent`；
          - `SaveAuditOnlyWithFence` 在权威存储锁内强制校验租约/围栏及受限写回不变量：当父已取消或原检查点 `ResumeForbidden == true` 时，强制要求写入 `ckpt.ResumeForbidden == true` 且 `ckpt.State ∈ {StateCancelled, StateTimedOut}`，严禁写入任意可执行态（`StateRunning` / `StateWaitingTool` / `StatePendingToolApproval` / `StateReady`），严禁新增 `PendingIntent` 或递增 `ToolCallsDispatched`；写回成功后重开检查点仍持久化保持 `ResumeForbidden == true`，`ClaimLatest` 与 `SaveWithFence` 均永久拒绝继续执行；
     - 在 `ResumeFromCheckpoint` Step 2 暴露 `PendingIntent` 时，单调保留 `ResumeForbidden = ckpt.ResumeForbidden || parentCancelled`（绝不覆写清除），且禁止经 `ResumeFromCheckpoint` 审批派发或进入 `runLoop`；仅允许经 `RecordSideEffectVerificationOnly` 完成事后留痕核实；收到 `SideEffectConfirmedExecuted` 且允许继续时同步将已确认执行记录追加至 `inst.executedTools`。
5. **`runtime/scope_validator.go`、`runtime/scoped_fs_{linux,windows,unsupported}.go` 与 `runtime/pep.go`（OS 内核句柄级固定创建与替换目标）**：
   - 抽取可复用真实目标解析函数 `ResolveRealPathUnderRoot(workspaceDir, rawPath string, caseInsensitive bool) (canonicalRel, canonicalKey, absRealPath string, err error)`，对最长存在祖先路径执行 `filepath.EvalSymlinks` 再拼接剩余子路径，符号链接逃逸受控根目录一律返回错误；
   - `PEP` 在放行写类权限前强制校验：(a) 共享写类权限必须声明可校验的 `ScopeParam`（无 `ScopeParam` 的无界写工具在持有受限写预留时故障安全拒绝）；(b) 经 `ResolveRealPathUnderRoot` 解析后的实际目标必须落在收紧后的 `EffectivePolicy` 预留范围内；(c) 校验通过后，将 `ValidatedWriteTarget` 映射与基于 OS 内核句柄固定的 **`ScopedFileWriter`** 注入 `registry.ToolExecutionContext` 传递给工具 handler；
   - **OS 内核句柄级固定遍历、创建与替换（纯 Go 1.22 标准库，零外部依赖）**：
     - **Linux（`runtime/scoped_fs_linux.go`，`//go:build linux`）**：打开并固定受控工作区根 `rootFD`，逐路径分量执行 `syscall.Openat(dirFD, part, O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC, 0)` 固定目标父目录 `parentFD`（内核拒绝任何符号链接分量），复验围栏后直接基于 `parentFD` 执行 `Openat(..., O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW)` 创建临时文件刷盘；替换前通过标准导出的 `syscall.Openat(parentFD, leaf, O_RDONLY|O_NOFOLLOW|O_CLOEXEC, 0)` 校验叶节点（`ELOOP` 拒绝末级符号链接、`ENOENT` 允许新文件、否则 `syscall.Fstat` 校验为常规文件并关闭 fd），再经 `syscall.Renameat(parentFD, tmp, parentFD, leaf)` 原子落盘，全程仅使用 Go `syscall` 标准导出调用，跨 `linux/amd64` 与 `linux/arm64` 零未导出 `fstatat` 依赖；非 Windows/Linux 平台通过 `runtime/scoped_fs_unsupported.go`（`//go:build !windows && !linux`）故障安全返回 `ErrScopedFSUnsupportedPlatform`；
     - **Windows（`runtime/scoped_fs_windows.go`）**：借助标准库 `syscall.NewLazyDLL("ntdll.dll")` 与 `"kernel32.dll"`，从固定受控根目录句柄逐段调用 **`NtCreateFile`**（`OBJECT_ATTRIBUTES{RootDirectory: curDirHandle, ObjectName: part}` + `FILE_OPEN` + `FILE_DIRECTORY_FILE|FILE_OPEN_REPARSE_POINT`）定位并保持目标父目录内核句柄 `parentDirHandle` 打开（每级经 `GetFileInformationByHandle` 拒绝 `FILE_ATTRIBUTE_REPARSE_POINT`）；创建临时文件时**绝不按路径字符串调用 `CreateFileW`**，而是直接以 **`NtCreateFile`**（`OBJECT_ATTRIBUTES{RootDirectory: parentDirHandle, ObjectName: tmpLeaf}` + `FILE_CREATE` + `FILE_NON_DIRECTORY_FILE|FILE_OPEN_REPARSE_POINT|FILE_SYNCHRONOUS_IO_NONALERT` + `GENERIC_WRITE|DELETE|SYNCHRONIZE`）在已固定 `parentDirHandle` 下原位创建，使**创建动作本身即绑定到目标目录内核句柄**；刷盘、核验围栏并以 `NtCreateFile(RootDirectory: parentDirHandle, ObjectName: leafName, FILE_OPEN, FILE_OPEN_REPARSE_POINT)` 校验叶节点非重解析点后，调用 `SetFileInformationByHandle(tmpHandle, FileRenameInfo, ...)` 传入 **`FILE_RENAME_INFO{ReplaceIfExists: true, RootDirectory: parentDirHandle, FileName: leafName}`** 完成原子替换；只读打开同样基于 `parentDirHandle` 经 `NtCreateFile(..., FILE_OPEN_REPARSE_POINT)` 完成；
     - 受控写工具与 `DefaultIsolatedCopyMerger` 一律经 `ScopedFileWriter` 执行实际打开、创建与替换，彻底消除校验、创建与替换之间的字符串路径漂移。

**对外接口：** 既有 `HeadlessRuntime` 方法签名 100% 保持不变；新增 `RecordSideEffectVerificationOnly`、`ResolveRealPathUnderRoot`、`ModelBudgetGuard`、`ToolQuotaCommitter`、`ConservativeTokenEstimator`、`ManagedInstance.CompleteWaitingSubagent` 及 `ManagedInstance.MergeExternalTaint`。
**依赖：** `registry`、`security`。

---

### 模块 2：统一预算账本（`orchestrator/budget_ledger.go`）

**职责：** 维护根任务四项互不重叠口径的原子预算账本（Spec F4）：
- $U_{\text{main}}$：主代理已结清实际消耗（含模型调用与经 `PEP` 提交点扣减的主代理原语调用次数）；
- $I_{\text{main}}$：主代理所有当前在途模型调用预占额度之和；
- $U_{\text{settled}}$：已结清逻辑子任务累计实际消耗（含其全生命周期内全部组装与执行消耗，单次记账）；
- $\sum R_i$：全部未结清逻辑子任务持有的预留额度之和（每子任务内部再独立追踪 `slot.consumed` 与 `slot.inFlight`，满足 `slot.consumed + sum(slot.inFlight) <= slot.reserved`）。

**对外接口：**
- `NewBudgetLedger(total runtime.BudgetConfig, deadline time.Time, estimator runtime.TokenEstimator) *BudgetLedger`
- `MainModelGuard() runtime.ModelBudgetGuard`（为 Main Agent 的每一次模型调用执行估算、裁剪、锁定 $I_{\text{main}}$ 与三态结清）
- `SubtaskModelGuard(logicalSubtaskID string) runtime.ModelBudgetGuard`（为指定逻辑子任务的动态组装调用与子代理模型调用执行估算、裁剪、锁定 `slot.inFlight` 与三态结清）
- `MainToolQuotaCommitter() runtime.ToolQuotaCommitter`（直接绑定至 Main Agent 的 `PEP` 提交点，在 `CommitDirectDispatch`/`CommitApprovedDispatch` 临界区内原子扣减 1 次根未预占 `MaxToolCalls`）
- `SubtaskToolQuotaCommitter(logicalSubtaskID string) runtime.ToolQuotaCommitter`（直接绑定至 SubAgent 的 `PEP` 提交点，在 `CommitDirectDispatch`/`CommitApprovedDispatch` 临界区内原子扣减 1 次 `slot.reserved.MaxToolCalls`；彻底消除事后增量同步与重复扣账）
- `ReserveSubtask(logicalSubtaskID string, requested *runtime.BudgetConfig) (runtime.BudgetConfig, error)`（**必须在触发任何动态组装调用前执行**；严禁挪用 $I_{\text{main}}$）
- `ExpandSubtaskReservation(logicalSubtaskID string, delta runtime.BudgetConfig) error`（`UNDER_PROVISIONED` 重组装前按需增量预占）
- `SettleSubtask(logicalSubtaskID string) (actual runtime.UsageMetrics, refunded runtime.BudgetConfig)`（仅在确认终止进入终态后调用，将 `slot.consumed` 一次性转入 $U_{\text{settled}}$ 并释放未用预留）
- `Snapshot() BudgetLedgerSnapshot`（供测试与结果断言四口径守恒与 `UnknownUsageCharged` 统计）

**依赖：** `runtime`。

---

### 模块 3：并发执行名额池与实际目标共享写范围预留表（`orchestrator/slots.go`, `orchestrator/write_reservations.go`）

**职责：** 将并发执行名额与共享写入范围预留彻底解耦（Spec F3 / F8）：
1. **`SlotPool`**：基于互斥锁与 FIFO 等待队列的有界并发信号量（容量 `MaxConcurrentSubagents`），支持 `Acquire(ctx)`、`Release()` 及观测 `ActiveCount()` / `PeakActiveCount()`。子代理进入 `PENDING_TOOL_APPROVAL`、`SUSPENDED` 或 `UNCERTAIN_SIDE_EFFECT` 时立即调用 `Release()` 归还名额；恢复继续执行前必须重新 `Acquire(ctx)`；宽限期滞留未退出期间不提前 `Release()`。
2. **`WriteReservationTable`**：
   - `ResolveTargets(workspaceDir string, specs []WriteTargetSpec) ([]CanonicalWriteTarget, error)`：调用 `runtime.ResolveRealPathUnderRoot` 解析文件系统真实路径（含符号链接/别名与大小写折叠）及非文件资源规范目标；非法或逃逸目标立即故障安全拒绝并记录审计；
   - `Acquire(ctx context.Context, ownerID string, targets []CanonicalWriteTarget, policy WriteConflictPolicy) error`：无冲突即刻预留；重叠时按 `WriteConflictQueue` 排队（FIFO 且响应 `ctx.Done()`）或 `WriteConflictReject` 返回 `ErrWriteConflict`；
   - `AcquireForMerge(ctx context.Context, mergeOwnerID string, target CanonicalWriteTarget, policy WriteConflictPolicy) error`：供独立隔离副本在产物就绪后串行合入目标目录前申请目标写预留，与活跃/挂起/滞留写者共用同一冲突表；
   - `MarkLingering(ownerID string)`：宽限期届满仍滞留时锁定预留不释放并记录 `LingeringBranchInfo`；
   - `Release(ownerID string)`：仅当持有者确认退出终止时释放并唤醒排队等待者；
   - `ClampAuthorityToReservations(chain security.AuthorityChain, held []CanonicalWriteTarget) security.AuthorityChain`：将写类权限严格收紧至 `held` 覆盖的实际范围（无预留则移除全部共享写权限），强绑定下发给 `Assembler` 与 `G2-Sec`。

**对外接口：** `SlotPool`、`WriteReservationTable`、`ClampAuthorityToReservations`、`DefaultIsolatedCopyMerger`。
**依赖：** `registry`、`security`、`runtime`。

---

### 模块 4：DAG 校验器、受控产物存储与全通道污点协调（`orchestrator/dag.go`, `orchestrator/artifacts.go`）

**职责：**
1. **`dag.go`**：对单步或多步提交的 `[]SubtaskDispatchSpec` 执行确定性静态验证：重复 ID 检测、未知前置 `DependsOn` 检测、Kahn 拓扑排序环检测，以及上游失败/取消/超时/未决副作用分支对下游的确定性阻塞判定。
2. **`artifacts.go`**：实现任务级受控 `ArtifactStore`（同时实现 `runtime.ArtifactVerifier`）：
   - 登记子代理产出的产物内容并计算 SHA-256 摘要，绑定 `OwnerLogicalSubtaskID` 与来源 `security.TaintState`；
   - `VerifyOwnedArtifact(logicalSubtaskID, artifactID)` 核验存在性、完整性摘要与归属权；
   - `ReadArtifact(artifactID)` 供 Main Agent 内置 `sys.orch.read_artifact` 原语按需读取，返回内容的同时强制返回来源污点集合，由调用包装器立即合并至 Main Agent 实例污点状态并将返回消息标记为 `TrustUntrustedData`。

**对外接口：** `ValidateDispatchDAG`、`ArtifactStore`。
**依赖：** `security`、`runtime`。

---

### 模块 5：Main Agent 入口与确定性编排协调器（`orchestrator/orchestrator.go`, `orchestrator/main_agent.go`, `orchestrator/reassembly.go`, `orchestrator/suspend.go`, `orchestrator/cancel.go`）

**职责：**
1. **Main Agent 权限与原语构造（`main_agent.go`）**：
   - 构造仅包含 2 个内置原语（`sys.orch.dispatch_subagent`、`sys.orch.read_artifact`）的 Main Agent `AgentSpec` 与独立只读编排 `EffectivePolicy`（`DirectExecution` 仅含 `orchestration:dispatch_subagent`、`artifact:read`；`DelegatableCeiling` 接收用户业务授权与系统上限交集）；
   - 通过既有 `HeadlessRuntime.NewManagedInstance` 运行 Main Agent，挂载 `BudgetLedger.MainModelGuard()`；
   - L0/L2 路由守卫：`RouteForceL0` 下 `dispatch_subagent` 返回结构化 `ORCH_ROUTE_FORCE_L0_DENIED`；`RouteForceL2` 下 Main Agent 若未成功派发子代理即直接输出文本答复，由 `RunTask` 收口校验拒绝为 `ORCH_ROUTE_FORCE_L2_VIOLATION` 并记录审计；若 L2 组装失败，保持失败终态并完整附带 `AssemblyDecisionTrace`，绝不降级为 L0。
2. **有界并行调度与 `UNDER_PROVISIONED` 单次接力（`orchestrator.go`, `reassembly.go`）**：
   - 每个 `dispatch_subagent` 批次先经 `ValidateDispatchDAG` 校验；
   - 调度就绪逻辑子任务：
     1. 校验依赖全部 `COMPLETED`；
     2. 解析并申请实际目标写预留（隔离副本执行期不占共享目标预留）；
     3. **在任何组装调用前**经 `BudgetLedger.ReserveSubtask` 预占预算；
     4. 获取 `SlotPool` 并发执行名额并在统一线性化边界内登记 `activeRunHandle`；
     5. 构造子任务 `AuthorityChain`（三方交集 + `NarrowedScope` + `ClampAuthorityToReservations`），调用 `assembly.Assembler.Assemble`（携带 `SubtaskModelGuard` 与可控 `Clock`）；
     6. 预置继承污点 `InitialTaint` = `MainAgent.Taint` ∪ 上游结构化结果污点 ∪ 引用产物污点（彻底封堵改写委派输入洗白污点）；
     7. 以 `DelegationDepth = 1`、默认 `ApprovalModeSuspend` 启动子代理 `HeadlessRuntime.RunManaged`；
     8. 若返回 `StateUnderProvisioned`：校验 `branch.ReassemblyCount < MaxAutoReassemblies`（默认 1，按 `LogicalSubtaskID` 计数、换 `RunID` 不重置）且无 `PendingIntent` → 合并 `VerifiedMissingCapabilities`、以 `ObjectiveExecutedTools` 与 `VerifiedArtifactRefs` 构造权威客观接力输入（模型自报文本标记为 `UNTRUSTED_ADVISORY`）→ 校验最新三方授权、原截止时间、当前写预留与剩余预留预算（组装前按需校验/预占）→ 重跑 `Assembler.Assemble` 并用新 `RunID` 继承全部污点接力执行；若不可满足或次数耗尽则保留已核验产物并返回缺口与 `AssemblyDecisionTrace`。
   - 每个子代理结果返回给 Main Agent 时，均以 `SubtaskStructuredResult`（标记 `TrustUntrustedData`）注入，并立即将 `res.SourceTaint` 单调合并至 Main Agent 的 `ManagedInstance.taint`。
3. **异步挂起协调与统一取消/恢复生效边界（`suspend.go`, `cancel.go`）**：
   - 严格区分五类协调动作：
     - `SubmitSubtaskApproval`：校验票据归属 → 取 `SlotPool` 名额 → 在 `session.mu` 线性化边界内确认 `!cancelled && now < deadline` 并登记 `activeRunHandle` → 携实时 `rootCtx` 调用 `rt.ResumeFromCheckpoint`；
     - `DriveExpiredApprovals`：扫描处于 `SubtaskPendingApproval` 且 `!now.Before(ticket.ExpiresAt)`（先于根截止时间过期）的分支 → 经同一线性化边界与 `SlotPool` 调用 `rt.ResumeFromCheckpoint`（`ApprovalDecision: nil`），驱动 `G2-Sec` 执行默认拒绝超时推进；
     - `ResumeSuspendedSubtask`：同线性化边界 + `SlotPool` 调用 `rt.ResumeFromCheckpoint`（`ApprovalDecision: nil`）；
     - `ResumeSubtaskAfterSideEffectVerification`：
       - 若核实结论为 `NOT_OBSERVED` 或 `ABORTED`：走 `rt.RecordSideEffectVerificationOnly`（不占名额、不跑 `runLoop`；`NOT_OBSERVED` 维持待核实与下游阻塞，`ABORTED` 终态释放写预留与预算）；
       - 若核实结论为 `CONFIRMED_EXECUTED` 或 `CONFIRMED_NOT_EXECUTED_FENCED`：必须先校验 `!cancelled && now < deadline`、取 `SlotPool` 名额、在 `session.mu` 线性化边界内登记 `activeRunHandle` 后调用 `rt.ResolveUncertainSideEffect`（携实时 `rootCtx`）；若父已取消则拒绝恢复并提示改走仅留痕入口；
     - `RecordSubtaskSideEffectVerificationOnly`：专用于父已取消/已到期后或 `NOT_OBSERVED` / `ABORTED` 场景，**不申请 `SlotPool`、不登记恢复执行**，直接调用 `rt.RecordSideEffectVerificationOnly` 并严格按模块 1 二维决策表分流（活跃态 `NOT_OBSERVED` 保持 `SubtaskUncertainSideEffect` 且继续锁定写预留、预算与下游阻塞；仅在确认收口终态且无滞留执行器时才释放写预留与结清预算）。
   - `CancelSession` 与**两级分离的唯一清理所有权规则**：
     - **第一级：单次运行段清理（`activeRunHandle.segmentOnce`，唯一归属执行 goroutine 自身的 `defer finalizeRunSegment`）**：无论本次运行段是**挂起退出**还是**终态退出**，都在关闭 `handle.doneCh` 之前必然且仅执行一次：归还本次占用的 `SlotPool` 并发执行名额、将 `handle` 从 `activeRuns` 摘除；
       - **挂起退出（`PENDING_TOOL_APPROVAL` / `SUSPENDED` / `UNCERTAIN_SIDE_EFFECT` 且父未取消）**：**仅归还 `SlotPool` 并发执行名额**，**绝不触发**逻辑子任务级终态清理（继续保留共享写预留与预算预留）；若是 `PENDING_TOOL_APPROVAL`，同时向会话 `approvalExpiryManager` 注册该票据的 `runtime.AfterDeadline` 无人到期触发器；
       - **确认终态退出（`COMPLETED` / `FAILED` / `CANCELLED` / `TIMED_OUT` / 终局 `UNDER_PROVISIONED`，或父取消后确认退出/滞留 goroutine 最终真实退出）**：在归还 `SlotPool` 名额的同时，经 `branch.terminalReleaseOnce` 触发唯一一次逻辑子任务级终态清理（释放共享写预留 + 调用 `BudgetLedger.SettleSubtask`）；若为滞留退出，追加 `ORCH_LINGERING_EXITED` 审计。
     - **第二级：非运行态分支清理（`branch.terminalReleaseOnce`，在 `session.mu` 确认 `activeRuns[logicalID] == nil` 后由 `CancelSession` 或终态收口入口唯一触发）**：`CancelSession` 先在 `session.mu` 置位 `cancelling = true`（立即阻止所有进程内新恢复准入）、释放 `session.mu` 后同步调用 `CheckpointStore.MarkParentCancelled(ctx, rootRunID, reason, now)` 在权威存储边界完成**单次原子落盘**（与 `ClaimLatest` / `SaveWithFence` / `VerifyFence` / `SaveAuditOnlyWithFence` 共用同一权威存储锁，消除进程内与跨进程/重启竞态窗口）；随后重获 `session.mu` 置位 `cancelled = true`、调用 `rootCancel()`、`approvalExpiryManager.StopAll()`、冻结全部挂起分支并快照 `activeRuns` 后释放锁，**绝不抢先释放仍在运行 goroutine 的任何资源**，仅等待各 `handle.doneCh` 至多 `CancelGracePeriod`（超期未闭则调用 `WriteReservationTable.MarkLingering` 并返回 `LingeringBranches`）。对于确认无活跃 goroutine 且已落盘检查点的挂起/待核实分支，再逐分支补充 `rt.MarkCheckpointResumeForbidden` 审计状态（经 `ClaimLatestForAuditOnly` + `SaveAuditOnlyWithFence` 落盘，保留 `PendingIntent` 供事后留痕）；随后对排队中、待批或主动挂起分支由 `CancelSession` 经 `branch.terminalReleaseOnce` 唯一一次释放其写预留与结清预算；处于 `UNCERTAIN_SIDE_EFFECT` 的分支保留待核实元数据与审计标识，待后续经 `RecordSubtaskSideEffectVerificationOnly` 终局核实清除 `PendingIntent` 后按二维表收口。

**依赖：** `registry`、`security`、`runtime`、`assembly`。

---

## 模块交互

### 1. 主代理 L2 派发、预算预占、写预留与污点传播主链路

```mermaid
sequenceDiagram
    participant Caller as 调用方
    participant Orch as Orchestrator (确定性编排内核)
    participant MainRT as Main Agent (HeadlessRuntime)
    participant Ledger as BudgetLedger (四口径账本)
    participant WLock as WriteReservationTable (实际目标)
    participant Asm as assembly.Assembler
    participant SubRT as SubAgent (HeadlessRuntime + G2-Sec)

    Caller->>Orch: RunTask(req)
    Orch->>MainRT: NewManagedInstance(受限 DirectExecution + MainModelGuard)
    MainRT->>Ledger: AdmitModelCall(Main) -> 估算/裁剪/锁定 I_main
    MainRT->>MainRT: provider.Invoke (若无工具调用且非强制L2 -> L0直答返回)
    MainRT->>Ledger: SettleModelCall(Main) -> 入账 U_main 并归还差额
    MainRT->>Orch: 调用内置原语 sys.orch.dispatch_subagent(batch)
    Orch->>Orch: ValidateDispatchDAG(环检测与依赖校验)
    loop 每个就绪逻辑子任务 (有界并行)
        Orch->>WLock: ResolveTargets + Acquire(实际底层目标, QUEUE/REJECT)
        Orch->>Ledger: ReserveSubtask(组装前原子预占, 严禁挪用 I_main)
        Orch->>Orch: SlotPool.Acquire + 线性化边界登记 activeRun
        Orch->>Asm: Assemble(ClampWriteAuthority + SubtaskModelGuard)
        Asm->>Ledger: AdmitModelCall/SettleModelCall (在子预留内单次记账)
        Orch->>SubRT: RunManaged(Depth=1, InitialTaint=MainTaint∪上游污点, ApprovalMode=SUSPEND)
        SubRT-->>Orch: ExecutionResult(含 SourceTaint, ExecutedTools, 状态)
        alt 终态 (COMPLETED / FAILED / CANCELLED / TIMED_OUT)
            Orch->>WLock: Release(仅确认退出后释放)
            Orch->>Ledger: SettleSubtask(单次转入 U_settled 并归还余额)
        else 挂起态 (PENDING_TOOL_APPROVAL / SUSPENDED / UNCERTAIN_SIDE_EFFECT)
            Orch->>Orch: SlotPool.Release (归还执行名额, 保留写预留与预算预留)
        else UNDER_PROVISIONED (且 ReassemblyCount < 1 且无未决副作用)
            Orch->>Asm: 以最新授权+客观进度+已核验产物重组装 (计数+1, 换 RunID 不重置)
            Orch->>SubRT: RunManaged(新 RunID, 继承全部污点与写预留)
        end
    end
    Orch->>MainRT: MergeExternalTaint(SourceTaint) + 回传 SubtaskStructuredResult(UNTRUSTED_DATA)
    MainRT-->>Caller: 汇总最终结果或返回待批/待核实挂起视图
```

### 2. 取消与恢复的统一线性化生效边界及双核实入口

```mermaid
flowchart TD
    subgraph LinearBoundary["统一原子生效边界 (session.mu)"]
        Cancel["CancelSession: cancelled=true, rootCancel(), 冻结挂起分支, 快照 activeRuns"]
        Admit["继续执行恢复准入: 校验 !cancelled && now < deadline -> 登记 activeRun"]
    end

    Approve["SubmitSubtaskApproval / DriveExpiredApprovals / ResumeSuspended"] --> AcquireSlot1["SlotPool.Acquire(rootCtx)"] --> Admit
    VerifyResume["ResumeSubtaskAfterSideEffectVerification (继续执行类结论)"] --> AcquireSlot2["SlotPool.Acquire(rootCtx)"] --> Admit

    Admit -->|"取消先生效"| Reject["直接拒绝恢复 (释放名额, 工具执行=0, 写审计)"]
    Admit -->|"恢复先生效"| RunG2Sec["携实时 rootCtx 调用 G2-Sec ResumeFromCheckpoint / ResolveUncertainSideEffect"]

    Cancel --> WaitGrace["等待已登记 activeRuns.doneCh (至多 GracePeriod)"]
    WaitGrace -->|"已确认退出"| SafeRelease["释放名额 + 共享写预留 + 结清预算"]
    WaitGrace -->|"宽限期届满仍滞留"| KeepLocked["标记 CANCEL_LINGERING, 继续锁定写预留/名额/预算直至真实退出"]

    AuditOnly["RecordSubtaskSideEffectVerificationOnly (取消后仅留痕入口)"] --> NoSlot["不申请名额, 不入 runLoop"] --> G2Audit["调用 G2-Sec RecordSideEffectVerificationOnly -> 审计留痕 + StateCancelled 收口"]
```

### 3. 全局锁顺序、回调持锁边界与清理所有权（防死锁不变式）

全仓严格遵循单向锁顺序，**所有叶子锁（`BudgetLedger.mu`、`WriteReservationTable.mu`、`ArtifactStore.mu`、`SlotPool.mu`）内部绝不调用任何其他子系统或外部回调，也绝不持锁执行阻塞等待**：

```
1. OrchestrationSession.mu      (取消/恢复线性化边界与逻辑子任务状态表)
2. ManagedInstance.mu           (G2-Sec 既有锁序起点)
3. ApprovalCoordinator.mu
4. PEP.mu
5. 纯叶子锁组（彼此互不嵌套，绝不向外回调）：
   - BudgetLedger.mu            (可由 Orchestrator 或 PEP 提交点合法获取，无出边)
   - WriteReservationTable.mu   (仅由 Orchestrator 在无其他锁或持 Level 1 后获取，排队等待前先解锁)
   - ArtifactStore.mu           (无出边)
   - SlotPool.mu                (排队等待前先解锁，无出边)
6. CheckpointStore.mu
7. AuditSink 路径锁 -> OS 文件锁
```

**Runtime 回调编排层钩子时的持锁声明（无锁反转证明）：**

| 回调入口 | 触发位置 | Runtime 侧当时持有的锁 | 编排层侧获取的锁 | 锁序合法性 |
|---|---|---|---|---|
| `ModelBudgetGuard.AdmitModelCall` / `SettleModelCall` | `ManagedInstance.runLoop`（`provider.Invoke` 前后）及 `Assembler` | **无**（`ManagedInstance.mu` 已提前释放） | `BudgetLedger.mu` (Level 5 叶子锁) | 无锁 → Level 5，合法 |
| `ToolQuotaCommitter.CanCommitToolCall` / `ReserveToolCall` / `ConfirmToolCall` / `RollbackToolCall` | `PEP.CheckPreconditions` 与 `PEP.CommitDirectDispatch` / `CommitApprovedDispatch` 二阶段提交（`persistFn` 期间不持有 `BudgetLedger.mu`） | `PEP.mu` (Level 4) | `BudgetLedger.mu` (Level 5 叶子锁) | Level 4 → Level 5，严格单向无环 |
| `ArtifactVerifier.VerifyOwnedArtifact` | `sys.runtime.report_under_provisioned` handler | **无**（handler 在释放全部 runtime 锁后执行） | `ArtifactStore.mu` (Level 5 叶子锁) | 无锁 → Level 5，合法 |
| `sys.orch.dispatch_subagent` / `sys.orch.read_artifact` handler | Main Agent `invokeCommittedHandler` | **无**（handler 在释放全部 runtime 锁后执行） | `OrchestrationSession.mu` (Level 1) 及各叶子锁 | 无锁 → Level 1 → Level 5，合法 |

**资源清理所有权不变式（两级分离、唯一一次释放）：**
- **单次运行段名额清理（`activeRunHandle.segmentOnce`）**：唯一责任方为当前活跃执行 goroutine 自身的 `defer finalizeRunSegment`，在关闭 `handle.doneCh` 之前必然且仅释放一次 `SlotPool` 并发执行名额并移出 `activeRuns`。**当本次运行段因挂起态正常退出且父未取消时，仅归还执行名额，绝不释放共享写预留或结清预算**。
- **逻辑子任务级终态清理（`branch.terminalReleaseOnce`，释放共享写预留 + `BudgetLedger.SettleSubtask`）**：
  - 活跃运行段以确认终态退出（或滞留 goroutine 后续真实退出）时，由该 goroutine 的 `defer` 在关闭 `doneCh` 前触发唯一一次清理；
  - 无活跃 goroutine 的非运行态分支（排队中、待批/主动挂起分支）在取消或终局收口时，由 `CancelSession` 或终态收口入口在 `session.mu` 确认 `activeRuns[logicalID] == nil` 后触发唯一一次清理，与执行 goroutine 无并发竞争。

---

## 文件组织

```
d:\Code\agent\TAAF\
├── registry/
│   └── types.go                 — 修改：ToolExecutionContext 新增 ValidatedTargets 与 ScopedWriter（ScopedFileWriter）
│                                  （不参与 ComponentDescriptor 与冻结注册表哈希 reg-b8218308dfcd9b95）
├── runtime/
│   ├── types.go                 — 修改：新增 StateWaitingSubagent/ExitWaitingSubagent、StateUnderProvisioned/ExitUnderProvisioned、
│   │                              ThinkingBudgetMode、ModelParams.MaxThinkingTokens、ModelCallSettlementStatus、ToolQuotaCommitter（全路径二阶段提交+对账）、
│   │                              ExecutedToolRecord、UnderProvisionedReport、WaitingSubagentError、SideEffectAuditOnlyRequest 及
│   │                              Checkpoint.{ParentRunID,ExecutedTools,ResumeForbidden} 等兼容字段
│   ├── model.go                 — 修改：新增 ProviderTokenBounder（含 jsonMode），ModelCapabilities 新增三态 DefaultThinking / SupportsDisableThinking /
│   │                              ThinkingBudgetMode / ConservativeByteBoundValid；FakeModelProvider 实现实际 wire 输入上界估算
│   ├── openai_compat.go         — 修改：声明三态默认思考与封顶能力，抽取共享 buildChatCompletionRequestBody(..., jsonMode) 供 Invoke 与 ProviderTokenBounder 共用
│   ├── gemini.go                — 修改：声明三态默认思考与封顶能力，抽取共享 buildGenerateContentRequestBody(..., jsonMode) 供 Invoke 与 ProviderTokenBounder 共用
│   ├── clock.go                 — 修改：导出 AfterDeadline(clk, deadline, onFire) stop 可控一次性到期触发器
│   ├── budget_guard.go          — 新建：ModelBudgetGuard（含 jsonMode）、TokenEstimator、ConservativeTokenEstimator（按三态默认思考与 Provider 上界预占）、
│   │                              ClassifyModelCallUsage 及费用上界裁剪
│   ├── under_provisioned.go     — 新建：内核保留报缺原语（可信任务能力约束相关性、产物核验与逐项差集核验）
│   ├── scope_validator.go       — 修改：抽取 ResolveRealPathUnderRoot（符号链接+大小写规范化）与 ScopedFileWriter 公共入口
│   ├── scoped_fs_linux.go       — 新建（//go:build linux）：Linux 内核 dirfd 逐段 Openat(O_NOFOLLOW) + Openat(O_NOFOLLOW) 拒末级符号链接 + Renameat 固定遍历、创建与替换
│   ├── scoped_fs_windows.go     — 新建（//go:build windows）：Windows ntdll.NtCreateFile(RootDirectory, FILE_OPEN_REPARSE_POINT) 固定目录遍历与原位创建临时文件 +
│   │                              SetFileInformationByHandle(FILE_RENAME_INFO{RootDirectory: parentDirHandle}) 原子替换
│   ├── scoped_fs_unsupported.go — 新建（//go:build !windows && !linux）：非支持平台故障安全返回 ErrScopedFSUnsupportedPlatform
│   ├── pep.go                   — 修改：PEP 接入可选 ToolQuotaCommitter（覆盖有/无检查点发布两类派发），校验通过后注入 ValidatedTargets 与 ScopedWriter
│   ├── checkpoint.go            — 修改：Checkpoint 持久化与 EnvelopeDigest 纳入 ParentRunID、ExecutedTools 与单调 ResumeForbidden
│   ├── checkpoint_store.go      — 修改：实现 ParentCancelMarkerStore（MarkParentCancelled / IsParentCancelled / ClaimLatestForAuditOnly / SaveAuditOnlyWithFence），
│   │                              并将父取消与禁恢检查纳入 ClaimLatest / SaveWithFence / VerifyFence 同一权威存储锁与 OS 文件锁边界
│   ├── managed_loop.go          — 修改：接入 provider.Invoke 前 VerifyFence 父取消准入检查 + ModelBudgetGuard（三态结清含成功缺用量检测）、
│   │                              BeforeModelInvoke 测试钩子、InitialTaint、DelegationDepth 守卫、StateWaitingSubagent/CompleteWaitingSubagent、
│   │                              区分 Canceled/TimedOut、记录与持久化 ExecutedTools 及 MergeExternalTaint
│   └── recovery.go              — 修改：补充无人审批超时推进、恢复 ExecutedTools、MarkCheckpointResumeForbidden、
│                                  经 ClaimLatest/SaveWithFence 权威边界硬拦截父取消及经 ClaimLatestForAuditOnly/SaveAuditOnlyWithFence 受理 RecordSideEffectVerificationOnly
├── assembly/
│   └── assembler.go             — 修改：AssemblerOptions 接入可选 ModelBudgetGuard（三态结清）、Clock 与 ForcedCapabilities
└── orchestrator/                — 新建包 `taaf/orchestrator`
    ├── types.go                 — 编排配置、RouteMode、SubtaskState、结构化结果、挂起/滞留视图与错误码
    ├── budget_ledger.go         — 四口径原子预算账本、Main/Subtask ModelBudgetGuard 与 ToolQuotaCommitter、预占与单次结清回收
    ├── slots.go                 — 有界并发执行名额池 SlotPool（支持取消、峰值统计与同步点测试观测）
    ├── write_reservations.go    — 实际目标规范化、WriteReservationTable、排队/直拒、滞留锁定、策略收紧与隔离副本合入器
    ├── dag.go                   — 逻辑子任务 DAG 校验（环检测、未知依赖检测、前置失败/待核实阻塞）
    ├── artifacts.go             — 受控任务级 ArtifactStore（归属校验、SHA-256 完整性、来源污点存储）
    ├── main_agent.go            — Main Agent 独立编排原语 Registry/Runtime、受限策略与 L0/L2 路由守卫
    ├── reassembly.go            — UNDER_PROVISIONED 单次接力重组装（按逻辑子任务计数、检查点客观进度凭证与污点继承）
    ├── suspend.go               — 异步挂起协调（待批/无人超时/主动挂起/继续执行核实/仅留痕二维分流核实）
    ├── cancel.go                — 统一取消/恢复线性化边界、宽限期等待与唯一所有权滞留分支追踪清理
    ├── orchestrator.go          — Orchestrator 主实现、WAITING_SUBAGENT 续接循环、全通道污点传播与全链路审计封装
    └── g2_orch_test.go          — 覆盖 AC1–AC10 及全部边界/竞态场景的确定性离线验收测试套件
```

---

## 技术决策

| 决策点 | 选择 | 理由 |
|---|---|---|
| **1. Main Agent 内置原语挂载方式** | 为 Main Agent 构造独立只读的编排原语 `Registry` + `HeadlessRuntime`（仅注册 `sys.orch.dispatch_subagent` 与 `sys.orch.read_artifact`），与冻结 30 工具业务注册表完全物理隔离 | 彻底保障 Gate 1 冻结 30 工具注册表哈希 `reg-b8218308dfcd9b95` 与 B1 冻结哈希零漂移，同时保持 `G2-Sec` 的“仅信任权威注册表描述符”不变量，使 Main Agent 完整受通用 `HeadlessRuntime` 与 `PEP` 约束 |
| **2. 未决副作用核实双入口设计** | 在 `runtime.HeadlessRuntime` 与 `orchestrator.Orchestrator` 同时显式区分「继续执行恢复入口」与「仅留痕核实入口」 | 从类型与调用链结构上杜绝父任务取消后核实留痕误入 `runLoop` 或派发工具；仅留痕入口无需申请并发执行名额，满足 F6/F8/AC9.3 强约束 |
| **3. 取消与恢复线性化机制** | 在 `OrchestrationSession.mu` 内统一线性化 `CancelSession` 置位与全部恢复准入登记 `activeRunHandle`，并向 `G2-Sec` 传入绑定根取消树的实时 `context.Context` | 消除“先检查未取消、后排队取名额期间父取消生效”的 TOCTOU 竞态窗口，确保父取消要么先拒恢复、要么等待已准入分支退出或标记滞留 |
| **4. 宽限期滞留保护策略** | 通过每个活跃分支独立的 `doneCh` 观测真实退出；宽限期超时仅标记 `CANCEL_LINGERING` 并持续锁定其共享写预留、名额与预算，由 goroutine `defer` 在真实退出后释放 | Go 无法强杀任意阻塞工具 goroutine；绝不将宽限期到期等同于写入已停止，彻底防止滞留写者与新写者并发破坏共享目标 |
| **5. 四口径单次记账与在途模型预占** | `BudgetLedger` 将主代理在途调用锁定为 $I_{\text{main}}$，子任务组装与执行统一在预占槽 `slot` 内单次记账并于终态一次性转入 $U_{\text{settled}}$；`ModelBudgetGuard` 在 `provider.Invoke` 前故障安全估算并裁剪 `MaxOutputTokens` | 避免主代理在途调用与并发派发互相透支，杜绝组装消耗重复记账，且在估算器或计价信息不可靠时以零模型调用故障安全拦截 |
| **6. 实际底层目标写预留与 OS 句柄固定** | `WriteReservationTable` 与 `PEP` 共用 `ResolveRealPathUnderRoot` 收紧 `AuthorityChain`，并由 `scoped_fs_{unix,windows}.go` 通过 Unix `openat(O_NOFOLLOW)/renameat` 与 Windows `ntdll.NtCreateFile(RootDirectory, FILE_OPEN_REPARSE_POINT)` 固定遍历与原位创建临时文件 + `SetFileInformationByHandle(FILE_RENAME_INFO{RootDirectory: parentDirHandle})` 原子替换 | 杜绝相对路径、符号链接别名、Windows 大小写差异及遍历/创建/替换三阶段的任意字符串 TOCTOU 漂移；隔离副本串行合入同样复验最新授权、仅支持单文件原子替换并在多文件或冲突时 0 修改目标、完整保留产物 |
| **7. 全通道污点传递机制** | 子代理返回 `SubtaskStructuredResult` 强制带 `SourceTaint` 并立即 `MergeExternalTaint` 到 Main Agent；Main Agent 派发任意后续子任务时自动将 `MainAgent.Taint ∪ 上游/产物污点` 写入 `InitialTaint` | 同时封堵“不读产物仅看结构化摘要”与“主代理改写自然语言委派输入”两条污点洗白旁路 |
| **8. `UNDER_PROVISIONED` 报缺防偷懒与客观接力** | 内核保留原语做逐项差集 `missing \ union(mounted)` + 产物归属/完整性核验；接力输入由内核客观 `ExecutedToolRecord` 与已核验产物构建，模型自报文本仅标为不可信辅助说明；按 `LogicalSubtaskID` 限 1 次自动重组装 | 阻止双工具已覆盖时误报缺、阻止模型幻觉摘要导致跳步或重做已完成写入，并确保换 `RunID` 无法绕过单次重组装上限 |
| **9. 零第三方依赖与离线可复现** | 全部采用 Go 1.22 标准库实现，依赖注入可控 `runtime.Clock`、`FakeModelProvider` 与同步点（barrier）钩子 | 遵守项目零外部依赖铁律，确保并发重叠观测、无人审批超时与宽限期滞留验收在 `-race` 下 100% 确定可重现 |
