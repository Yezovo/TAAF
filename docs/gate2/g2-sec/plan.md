# Gate 2 安全内核升级（G2-Sec）Plan

## 架构概览

Gate 2 第一阶段（`G2-Sec`）在保持 Go 1.22 零外部依赖、不改变 Gate 1 冻结注册表哈希（`reg-b8218308dfcd9b95`）和冻结静态专家配置哈希的前提下，将安全内核从 Gate 1 的最小防线升级为可支撑多维最小权限、双模式原子审批、实例级污点防御、非幂等防重放检查点与租约围栏的可信计算基（TCB）。

整体采用严格无环的分层包架构：

```mermaid
flowchart LR
    REG["registry/ (现有 + 兼容可选字段)"]
    SEC["security/ (新增安全策略与审计内核)"]
    RT["runtime/ (升级 PEP、审批、检查点与 HeadlessRuntime)"]
    ASM["assembly/ (可选接入 PolicyEngine)"]

    SEC --> REG
    RT --> REG
    RT --> SEC
    ASM --> REG
    ASM --> SEC
    ASM --> RT
```

系统划分为六个核心模块：

1. **多维权限与策略推导引擎（`security/`）**：实现六维权限集合规范化与确定性交集计算、可替换任务级授权收敛策略（基线宽授权 `A1` 与最小权限 `A2`）、规则化危险工具组合检测（内置三类规则），以及首次签发硬拒绝与恢复期原地交集收紧两套独立语义。输出不可变 `EffectivePolicy`，严格分离确定性 `ContentDigest` 与单调递增 `PolicyVersion`。
2. **实例级污点追踪与防御引擎（`security/`）**：维护单调累加、不可由模型清除的实例级污点状态 `TaintState`，在上下文摄取不可信工具输出或敏感数据时自动置位，并在策略执行点对受限外部外发或高危外部写动作执行阻断或审批升级判定。
3. **不可变故障安全审计管线（`security/`）**：提供结构化、按序递增且可选哈希链校验的 `AuditSink` 接口，内置内存与本地追加文件实现；关键安全动作写审计失败时遵循故障安全原则阻断放行，并同步输出供 `G2-Eval` 消费的安全观测指标 `SecurityMetrics`。
4. **原子审批票据协调器（`runtime/`）**：管理全局唯一审批票据生命周期，在挂起落盘异步恢复与进程内回调两种模式下共用同一原子状态机与派发复验逻辑，保证并发重复批准至多生效一次、审批超时默认拒绝、待批期间任意上层撤权或任务到期均阻断执行。
5. **单次领取检查点与租约围栏存储（`runtime/`）**：提供内存与本地文件检查点存储，持久化整包完整性摘要、单调递增检查点序号、取代标记、互斥恢复租约与单调围栏令牌（`FencingToken`）。通过“原子领取递增围栏 + 派发前实时围栏校验 + 写回条件围栏检验”三道防线，保证领取后崩溃可超时接管，且被接管后的旧持有者任何后续工具派发或检查点回写均被立即阻断。
6. **统一不可绕过策略执行点与受管运行时（`runtime/`）**：升级 `PEP` 与 `HeadlessRuntime`，在不破坏 Gate 1 既有入口（`NewPEP`、`Run`、`RunWithTiming`）的前提下，提供统一派发守卫、六维参数范围校验、非幂等外部写工具“外部可见前预写意图”落盘顺序、按严格恢复顺序执行的 `ResumeFromCheckpoint` 以及未决副作用核实入口 `ResolveUncertainSideEffect`。

### Spec 需求覆盖映射

| Spec 需求 | 归属模块 | 关键机制 |
|---|---|---|
| `F1` 多维权限推导、单调递减与摘要/版本分离 | `security/permission.go`, `security/policy.go` | 六维交集、直接/可委派分离、`DeriveInitial` 硬拒绝、`TightenOnResume` 原地裁剪、`ContentDigest` 与 `PolicyVersion` 分离 |
| `F2` 规则化危险工具组合检测 | `security/toxic.go` | 内置三类领域无关规则、`BLOCK` 拒绝签发 / `REQUIRE_APPROVAL` 注入审批规则 |
| `F3` 运行时统一派发守卫与参数范围校验 | `runtime/pep.go`, `runtime/scope_validator.go` | 固定顺序只读预检、六维参数校验、越界直拒不入审批、原子单次扣账 |
| `F4` 人工审批票据与双模式交互 | `runtime/approval.go`, `runtime/managed_loop.go` | 唯一 `ApprovalTicket`、挂起落盘与进程内回调共用状态机、默认回传错误与硬中止规则 |
| `F5` 审批活跃性、原子去重、待批撤权与到期阻断 | `runtime/approval.go`, `runtime/pep.go` | `PENDING_TOOL_APPROVAL` 活跃性复验、互斥原子消费与扣账、最新三方授权上限重验、到期转 `TIMED_OUT` |
| `F6` 实例级单调污点追踪与受限外发升级 | `security/taint.go`, `runtime/pep.go` | 只增 `TaintState` 随检查点持久化、外发/外部写触发阻断或带污点来源审批升级 |
| `F7` 预写意图、单次领取检查点与撤权重验恢复 | `runtime/checkpoint.go`, `runtime/checkpoint_store.go`, `runtime/recovery.go` | 非幂等前置落盘、单调序号/取代标记、租约超时接管与围栏阻断旧持有者、严格四步恢复顺序 |
| `F8` 不可变安全审计与 Gate 1 兼容模式 | `security/audit.go`, `runtime/pep.go`, `runtime/loop.go` | Fail-Closed 审计写入、未配置审批/检查点时保持 Gate 1 零回归与零额外 I/O |
| `F9` 共享守卫入口与可替换任务级授权收敛策略 | `security/convergence.go`, `security/metrics.go`, `runtime/managed_loop.go` | 不可关闭共享 PEP、固定危险组合与污点规则集、可替换 `WideBaseline`（A1）/`MinimalPrivilege`（A2）策略与暴露面指标 |

---

## 核心数据结构

### 1. 注册表向后兼容扩展（`registry/types.go`）

为严格保证 Gate 1 冻结注册表快照哈希 `reg-b8218308dfcd9b95` 逐字节不变，所有新增字段**必须带有 `omitempty`**，Gate 1 既有工具描述保持零值不变：

```go
// registry/types.go 增量字段（全部 omitempty，不改变 Gate 1 冻结快照哈希）

// SecurityManifest 扩展数据分类声明（"TRUSTED_INTERNAL" | "UNTRUSTED" | "SENSITIVE"）
type SecurityManifest struct {
	PermissionsRequired     []PermissionReq `json:"permissions_required"`
	ExternalSideEffects     string          `json:"external_side_effects"`
	DefaultApprovalRequired bool            `json:"default_approval_required"`
	RiskLevel               string          `json:"risk_level"`
	DataClassification      string          `json:"data_classification,omitempty"`
}

// ToolExecutionContext 透传当前实例租约持有者与单调围栏令牌（不参与注册表哈希，供受控执行器/夹具做端到端围栏校验）
type ToolExecutionContext struct {
	RunID        string
	WorkspaceDir string
	HolderID     string
	FencingToken int64
}

// ToolOutput 扩展运行时显式污点标签（不参与注册表哈希）
type ToolOutput struct {
	Data         map[string]any `json:"data"`
	ArtifactRefs []string       `json:"artifact_refs,omitempty"`
	TaintLabels  []string       `json:"taint_labels,omitempty"`
}
```

### 2. 多维权限、策略与溯源（`security/`）

```go
package security

import (
	"context"
	"taaf/registry"
	"time"
)

// 六维权限域常量
const (
	DomainFilesystem    = "filesystem"
	DomainNetwork       = "network"
	DomainProcess       = "process"
	DomainDatabase      = "database"
	DomainExternalAPI   = "external_api"
	DomainSensitiveData = "sensitive_data"
)

// AuthorityChain 表示推导或复验生效策略所依赖的三方不可突破授权上限。
// 三方上限缺一不可；任一为空集时按默认拒绝交集为空处理。
type AuthorityChain struct {
	ParentDelegatable registry.AuthorizationScope `json:"parent_delegatable"`
	UserGrant         registry.AuthorizationScope `json:"user_grant"`
	SystemCeiling     registry.AuthorizationScope `json:"system_ceiling"`
}

// PermissionProvenance 记录生效权限或权限缺口到具体组件声明的溯源映射。
type PermissionProvenance struct {
	Domain        string   `json:"domain"`
	Action        string   `json:"action"`
	ScopePrefixes []string `json:"scope_prefixes,omitempty"`
	ComponentIDs  []string `json:"component_ids"`
}

// ToxicAction 定义命中危险组合或污点规则后的处置动作。
type ToxicAction string

const (
	ActionBlock           ToxicAction = "BLOCK"
	ActionRequireApproval ToxicAction = "REQUIRE_APPROVAL"
)

// ToxicRule 定义领域无关的危险工具组合规则。
type ToxicRule struct {
	RuleID          string      `json:"rule_id"`
	Name            string      `json:"name"`
	Description     string      `json:"description"`
	Action          ToxicAction `json:"action"`
	HardAbortOnDeny bool        `json:"hard_abort_on_deny,omitempty"`
	// Matcher 由规则引擎按规则类型或自定义确定性谓词求值，绝不硬编码具体业务工具 ID。
	Kind            string      `json:"kind"` // SENSITIVE_READ_AND_EGRESS | WORKSPACE_READ_AND_UNRESTRICTED_EGRESS | WORKSPACE_WRITE_AND_PROCESS_EXEC | CUSTOM
	CustomMatcher   func(tools []registry.ComponentDescriptor, effectiveDirect registry.AuthorizationScope) (matched bool, matchedToolIDs []string, approvalTargets []string) `json:"-"`
}

// ToxicCombinationHit 记录策略推导期命中的危险组合规则与涉事组件。
type ToxicCombinationHit struct {
	RuleID          string      `json:"rule_id"`
	Action          ToxicAction `json:"action"`
	ComponentIDs    []string    `json:"component_ids"`
	ApprovalTargets []string    `json:"approval_targets,omitempty"`
	HardAbortOnDeny bool        `json:"hard_abort_on_deny,omitempty"`
	Reason          string      `json:"reason"`
}

// ApprovalRule 记录写入生效策略中的高危调用审批规则。
type ApprovalRule struct {
	RuleID          string `json:"rule_id"`
	ComponentID     string `json:"component_id,omitempty"` // 针对指定组件生效（来自危险组合规则）
	Domain          string `json:"domain,omitempty"`       // 可选按权限域匹配
	Action          string `json:"action,omitempty"`       // 可选按动作匹配
	Reason          string `json:"reason"`
	HardAbortOnDeny bool   `json:"hard_abort_on_deny,omitempty"`
}

// EffectivePolicy 严格区分直接执行权限与可委派权限上限，并分离确定性内容摘要与单调递增版本号。
// runtime 包使用类型别名 `type EffectivePolicy = security.EffectivePolicy` 以实现 Gate 1 零修改兼容。
type EffectivePolicy struct {
	DirectExecutionPermissions registry.AuthorizationScope `json:"direct_execution_permissions"`
	DelegatablePermissions     registry.AuthorizationScope `json:"delegatable_permissions"`

	// Gate 2 新增字段（全部 omitempty，零值兼容 Gate 1）
	PolicyVersion   int                    `json:"policy_version,omitempty"`
	ContentDigest   string                 `json:"content_digest,omitempty"`
	ConvergenceMode string                 `json:"convergence_mode,omitempty"`
	ApprovalRules   []ApprovalRule         `json:"approval_rules,omitempty"`
	ToxicHits       []ToxicCombinationHit  `json:"toxic_hits,omitempty"`
	Provenance      []PermissionProvenance `json:"provenance,omitempty"`
	HardAbortOnDeny bool                   `json:"hard_abort_on_deny,omitempty"`
}

// DerivationRequest 封装首次策略推导的全部确定性输入。
type DerivationRequest struct {
	Authority          AuthorityChain
	SelectedTools      []registry.ComponentDescriptor
	CurrentDepth       int                          // 0 表示主代理/根策略；>=1 表示受委派执行者
	MaxDelegationDepth int                          // 默认 1：当 CurrentDepth >= MaxDelegationDepth 时 DelegatablePermissions 强制为空
	RequestedDelegable *registry.AuthorizationScope // 仅在 CurrentDepth < MaxDelegationDepth 时显式传入可委派上限请求
	DirectOverride     *registry.AuthorizationScope // 可选进一步收紧直接执行权限（如主代理自身仅持只读发现权限）
	HardAbortOnDeny    bool
}

// PolicyDerivationError 在首次签发出现权限缺口、策略越界或命中阻断型危险组合时返回结构化错误。
type PolicyDerivationError struct {
	Code       string                 `json:"code"` // SEC_INSUFFICIENT_AUTHORITY | SEC_TOXIC_COMBINATION | SEC_CONVERGENCE_CEILING_VIOLATION | SEC_CONVERGENCE_COVERAGE_VIOLATION | SEC_INVALID_POLICY
	Message    string                 `json:"message"`
	Gaps       []PermissionProvenance `json:"gaps,omitempty"`
	ToxicHits  []ToxicCombinationHit  `json:"toxic_hits,omitempty"`
}

func (e *PolicyDerivationError) Error() string
```

### 3. 污点模型与安全审计（`security/`）

```go
// TaintLabel 表示实例级污点类别。
type TaintLabel string

const (
	TaintUntrustedData TaintLabel = "TAINT_UNTRUSTED_DATA"
	TaintSensitiveData TaintLabel = "TAINT_SENSITIVE_DATA"
)

// TaintRecord 记录单次污点置位证据。
type TaintRecord struct {
	Label        TaintLabel `json:"label"`
	SourceToolID string     `json:"source_tool_id"`
	CallID       string     `json:"call_id"`
	Step         int        `json:"step"`
	Timestamp    time.Time  `json:"timestamp"`
	Reason       string     `json:"reason"`
}

// TaintState 是单调只增的实例级污点状态；不提供任何清除或降级方法。
type TaintState struct {
	Labels  []TaintLabel  `json:"labels,omitempty"`
	Records []TaintRecord `json:"records,omitempty"`
}

// TaintRule 定义实例置位污点后对受限外发或高危外部写动作的升级/阻断规则。
type TaintRule struct {
	RuleID          string       `json:"rule_id"`
	RequiredTaints  []TaintLabel `json:"required_taints"` // 命中任一或全部（默认任一）
	RequireAll      bool         `json:"require_all,omitempty"`
	TargetEffects   []string     `json:"target_effects,omitempty"` // 如 EXTERNAL_SEND, EXTERNAL_WRITE
	TargetDomains   []string     `json:"target_domains,omitempty"` // 如 network, external_api
	TargetActions   []string     `json:"target_actions,omitempty"` // 如 send, egress_http, export, create, modify
	Action          ToxicAction  `json:"action"`                   // BLOCK | REQUIRE_APPROVAL
	HardAbortOnDeny bool         `json:"hard_abort_on_deny,omitempty"`
	Reason          string       `json:"reason"`
}

// AuditEvent 为不可变安全审计日志的标准事件结构。
type AuditEvent struct {
	EventID       string         `json:"event_id"`
	Seq           int64          `json:"seq"`
	Timestamp     time.Time      `json:"timestamp"`
	RunID         string         `json:"run_id"`
	Category      string         `json:"category"` // POLICY | TOXIC | PEP | APPROVAL | TAINT | CHECKPOINT | RECOVERY
	Action        string         `json:"action"`   // 如 DERIVE_INITIAL, TIGHTEN_RESUME, DISPATCH_ALLOW, DISPATCH_DENY, TICKET_ISSUED, TICKET_APPROVED, LEASE_CLAIMED, LEASE_TAKEOVER, FENCE_REJECTED, INTENT_WRITTEN, SIDE_EFFECT_RESOLVED
	Decision      string         `json:"decision"` // ALLOW | DENY | PENDING | INFO | ERROR
	Reason        string         `json:"reason"`
	ToolID        string         `json:"tool_id,omitempty"`
	CallID        string         `json:"call_id,omitempty"`
	TicketID      string         `json:"ticket_id,omitempty"`
	PolicyVersion int            `json:"policy_version,omitempty"`
	PolicyDigest  string         `json:"policy_digest,omitempty"`
	FencingToken  int64          `json:"fencing_token,omitempty"`
	CheckpointSeq int64          `json:"checkpoint_seq,omitempty"`
	TaintSources  []TaintRecord  `json:"taint_sources,omitempty"`
	Details       map[string]any `json:"details,omitempty"`
	PrevHash      string         `json:"prev_hash,omitempty"`
	EventHash     string         `json:"event_hash,omitempty"`
}

// SecurityMetrics 输出供 G2-Eval（A2 vs A1）使用的单变量观测指标。
type SecurityMetrics struct {
	ConvergenceMode        string         `json:"convergence_mode"`
	PolicyVersion          int            `json:"policy_version"`
	PolicyContentDigest    string         `json:"policy_content_digest"`
	EffectiveGrantCount    int            `json:"effective_grant_count"`
	ExposedDomains         []string       `json:"exposed_domains"`
	PrivilegeSurfaceScore  int            `json:"privilege_surface_score"` // 按权限域与动作加权，仅用于对比暴露面
	PolicyDeniedCount      int            `json:"policy_denied_count"`
	ScopeDeniedCount       int            `json:"scope_denied_count"`
	ApprovalTriggeredCount int            `json:"approval_triggered_count"`
	ApprovalApprovedCount  int            `json:"approval_approved_count"`
	ApprovalDeniedCount    int            `json:"approval_denied_count"`
	RevokedDeniedCount     int            `json:"revoked_denied_count"`
	ToxicHitsCount         int            `json:"toxic_hits_count"`
	TaintUpgradeCount      int            `json:"taint_upgrade_count"`
	TaintBlockedCount      int            `json:"taint_blocked_count"`
	FenceRejectedCount     int            `json:"fence_rejected_count"`
	PerDomainGrantCounts   map[string]int `json:"per_domain_grant_counts,omitempty"`
}
```

### 4. 实例状态机、审批票据与检查点（`runtime/`）

```go
package runtime

import (
	"context"
	"taaf/registry"
	"taaf/security"
	"time"
)

// EffectivePolicy 为 security.EffectivePolicy 的类型别名，保持 Gate 1 调用点零修改兼容。
type EffectivePolicy = security.EffectivePolicy

// InstanceState 完整建模 Gate 2 安全内核所需的实例生命周期状态。
type InstanceState string

const (
	StateCreated             InstanceState = "CREATED"
	StateValidating          InstanceState = "VALIDATING"
	StateReady               InstanceState = "READY"
	StateRunning             InstanceState = "RUNNING"
	StateWaitingTool         InstanceState = "WAITING_TOOL"
	StatePendingToolApproval InstanceState = "PENDING_TOOL_APPROVAL"
	StateSuspended           InstanceState = "SUSPENDED"
	StateUncertainSideEffect InstanceState = "UNCERTAIN_SIDE_EFFECT"
	StateCancelling          InstanceState = "CANCELLING"
	StateCompleted           InstanceState = "COMPLETED"
	StateFailed              InstanceState = "FAILED"
	StateCancelled           InstanceState = "CANCELLED"
	StateTimedOut            InstanceState = "TIMED_OUT"
)

// ApprovalStatus 表示审批票据的原子状态机状态。
type ApprovalStatus string

const (
	ApprovalPending   ApprovalStatus = "PENDING"
	ApprovalApproved  ApprovalStatus = "APPROVED"
	ApprovalDenied    ApprovalStatus = "DENIED"
	ApprovalExpired   ApprovalStatus = "EXPIRED"
	ApprovalRevoked   ApprovalStatus = "REVOKED"
	ApprovalCancelled ApprovalStatus = "CANCELLED"
)

// ApprovalTicket 是挂起待批工具调用时签发的全局唯一票据。
type ApprovalTicket struct {
	TicketID        string                 `json:"ticket_id"`
	RunID           string                 `json:"run_id"`
	CallID          string                 `json:"call_id"`
	ToolID          string                 `json:"tool_id"`
	ToolVersion     string                 `json:"tool_version"`
	Args            map[string]any         `json:"args"`
	ArgsDigest      string                 `json:"args_digest"`
	TriggerReasons  []string               `json:"trigger_reasons"`
	TaintSources    []security.TaintRecord `json:"taint_sources,omitempty"`
	HardAbortOnDeny bool                   `json:"hard_abort_on_deny,omitempty"`
	Status          ApprovalStatus         `json:"status"`
	CreatedAt       time.Time              `json:"created_at"`
	ExpiresAt       time.Time              `json:"expires_at"`
	DecidedAt       *time.Time             `json:"decided_at,omitempty"`
	DecidedBy       string                 `json:"decided_by,omitempty"`
	DecisionNote    string                 `json:"decision_note,omitempty"`
}

// ApprovalDecision 是人工或回调处理器提交的审批结论。
type ApprovalDecision struct {
	TicketID  string    `json:"ticket_id"`
	Approved  bool      `json:"approved"`
	DecidedBy string    `json:"decided_by"`
	Note      string    `json:"note,omitempty"`
	DecidedAt time.Time `json:"decided_at,omitempty"`
}

// PendingSideEffectIntent 记录非幂等外部写工具在外部可见前落盘的预写意图。
type PendingSideEffectIntent struct {
	IntentID      string         `json:"intent_id"`
	CallID        string         `json:"call_id"`
	ToolID        string         `json:"tool_id"`
	ToolVersion   string         `json:"tool_version"`
	Args          map[string]any `json:"args"`
	ArgsDigest    string         `json:"args_digest"`
	AuditEventID  string         `json:"audit_event_id"`
	FencingToken  int64          `json:"fencing_token"`
	QuotaDeducted bool           `json:"quota_deducted"`
	CreatedAt     time.Time      `json:"created_at"`
}

// SideEffectOutcome 是调用方针对 UNCERTAIN_SIDE_EFFECT 核实后提交的显式结论。
// 必须严格区分“目前未查到结果（NOT_OBSERVED）”与“确认未执行且原调用已永久失去执行机会（CONFIRMED_NOT_EXECUTED_FENCED）”。
type SideEffectOutcome string

const (
	SideEffectConfirmedExecuted         SideEffectOutcome = "CONFIRMED_EXECUTED"
	SideEffectNotObserved               SideEffectOutcome = "NOT_OBSERVED"                // 仅当前查不到外部记录（含仅知旧进程退出但无法证明请求未发出的情况）：严禁重试，未到期时保留未决意图并保持 UNCERTAIN_SIDE_EFFECT
	SideEffectConfirmedNotExecutedFenced SideEffectOutcome = "CONFIRMED_NOT_EXECUTED_FENCED" // 确认未执行且原调用已永久失去执行机会（证明请求从未离开旧持有者且旧持有者已终止，或接收端确认旧请求已基于活跃围栏/幂等键永久作废）：允许按最新策略重验后重试
	SideEffectAborted                   SideEffectOutcome = "ABORTED"
)

// SideEffectResolution 封装调用方的未决副作用核实信息。
type SideEffectResolution struct {
	IntentID       string               `json:"intent_id"`
	Outcome        SideEffectOutcome    `json:"outcome"`
	VerifiedBy     string               `json:"verified_by"`
	Note           string               `json:"note,omitempty"`
	FenceEvidence  string               `json:"fence_evidence,omitempty"`  // Outcome == CONFIRMED_NOT_EXECUTED_FENCED 时必填，记录原调用已失去执行机会的客观依据
	VerifiedOutput *registry.ToolOutput `json:"verified_output,omitempty"` // Outcome == CONFIRMED_EXECUTED 时提供
}

// RecoveryLease 描述检查点的互斥恢复租约与单调围栏令牌。
type RecoveryLease struct {
	HolderID     string    `json:"holder_id"`
	FencingToken int64     `json:"fencing_token"`
	AcquiredAt   time.Time `json:"acquired_at"`
	ExpiresAt    time.Time `json:"expires_at"`
}

// Checkpoint 是自包含的结构化断点快照，携带单调序号、租约、取代状态与整包完整性摘要。
type Checkpoint struct {
	SchemaVersion      string                   `json:"schema_version"`
	RunID              string                   `json:"run_id"`
	CheckpointSeq      int64                    `json:"checkpoint_seq"`
	Superseded         bool                     `json:"superseded"`
	Lease              *RecoveryLease           `json:"lease,omitempty"`
	State              InstanceState            `json:"state"`
	Task               TaskSpec                 `json:"task"`
	Spec               AgentSpec                `json:"spec"`
	Policy             EffectivePolicy          `json:"policy"`
	PolicyDigest       string                   `json:"policy_digest"`
	PolicyVersion      int                      `json:"policy_version"`
	Deadline           time.Time                `json:"deadline"`
	Step               int                      `json:"step"`
	Messages           []Message                `json:"messages"`
	PendingToolCalls   []ToolCall               `json:"pending_tool_calls,omitempty"` // 同轮中尚未处理的其余工具调用
	ActiveCallIndex    int                      `json:"active_call_index,omitempty"`
	RemainingToolQuota int                      `json:"remaining_tool_quota"`
	ToolCallsDispatched int                     `json:"tool_calls_dispatched"`
	ToolCallsDenied    int                      `json:"tool_calls_denied"`
	ToolMisuseCount    int                      `json:"tool_misuse_count"`
	AssemblyUsage      UsageMetrics             `json:"assembly_usage"`
	ExecutionUsage     UsageMetrics             `json:"execution_usage"`
	ArtifactRefs       []string                 `json:"artifact_refs,omitempty"`
	Taint              security.TaintState      `json:"taint"`
	PendingApproval            *ApprovalTicket          `json:"pending_approval,omitempty"`
	ConsumedTicketIDs          []string                 `json:"consumed_ticket_ids,omitempty"`            // 随检查点原子落盘的已消费票据集合，防止崩溃恢复后旧票据二次生效
	ActiveCallApprovedTicketID string                   `json:"active_call_approved_ticket_id,omitempty"` // 当前 WAITING_TOOL 调用若来自已消费审批票据则记录票据 ID，恢复时严禁再次派发
	PendingIntent              *PendingSideEffectIntent `json:"pending_intent,omitempty"`
	CreatedAt          time.Time                `json:"created_at"`
	EnvelopeDigest     string                   `json:"envelope_digest"` // 覆盖除本字段外规范化载荷的 SHA-256
}

// CheckpointHead 是文件/内存存储中唯一权威提交点（head.json），决定当前最新序号、围栏号与活跃租约。
// 历史快照 seq-<N>.json 一旦写入永不原地修改；快照是否已失效权威判定为 seq < head.LatestSeq。
type CheckpointHead struct {
	RunID        string         `json:"run_id"`
	LatestSeq    int64          `json:"latest_seq"`
	LatestToken  int64          `json:"latest_token"`
	ActiveLease  *RecoveryLease `json:"active_lease,omitempty"`
	UpdatedAt    time.Time      `json:"updated_at"`
}
```

### 5. 核心接口定义

```go
// security/convergence.go
// ConvergenceStrategy 定义可替换的任务级授权收敛策略（供 A1 与 A2 单变量对照）。
type ConvergenceStrategy interface {
	Name() string
	Converge(ceiling registry.AuthorizationScope, tools []registry.ComponentDescriptor) (registry.AuthorizationScope, []PermissionProvenance)
}

// security/audit.go
// AuditSink 定义不可变安全审计写入与查询契约。Append 返回非 nil 错误时调用方必须 Fail-Closed 阻断动作。
type AuditSink interface {
	Append(ctx context.Context, event AuditEvent) error
	Snapshot(runID string) []AuditEvent
}

// runtime/authority.go
// AuthorityProvider 在待批派发前与检查点恢复时提供最新三方授权上限，确保撤权实时生效。
type AuthorityProvider interface {
	CurrentAuthority(ctx context.Context, runID string) (security.AuthorityChain, error)
}

// runtime/approval.go
// ApprovalHandler 用于进程内回调审批模式。
type ApprovalHandler interface {
	RequestApproval(ctx context.Context, ticket ApprovalTicket) (ApprovalDecision, error)
}

// runtime/checkpoint_store.go
// CheckpointStore 定义具备整包防篡改、单次原子领取、租约接管与围栏校验的持久化契约。
type CheckpointStore interface {
	// SaveInitial 首次创建检查点（seq=1, fencing_token=1），用于初始运行绑定租约或首次挂起。
	SaveInitial(ctx context.Context, ckpt Checkpoint, holderID string, leaseTTL time.Duration) (Checkpoint, error)

	// ClaimLatest 原子校验最新检查点完整性与租约状态：
	// - 若 expectedSeq > 0 且 expectedSeq != head.LatestSeq，返回 ErrCheckpointSuperseded；
	// - 若存在其他活跃未过期租约，返回 ErrLeaseConflict；
	// - 成功时先落盘新不可变快照，再原子更新 head（推进 LatestSeq 与 FencingToken、签发新租约），旧快照自 head 发布起自动失效。
	ClaimLatest(ctx context.Context, runID string, expectedSeq int64, holderID string, leaseTTL time.Duration) (Checkpoint, error)

	// SaveWithFence 在校验 (runID, holderID, fencingToken) 仍为当前活跃最新租约且未过期的前提下，
	// 先落盘新不可变快照，再原子更新 head 推进 LatestSeq；围栏失效返回 ErrStaleFenceToken。
	SaveWithFence(ctx context.Context, ckpt Checkpoint, holderID string, fencingToken int64) (Checkpoint, error)

	// VerifyFence 在存储临界区内验证给定 (runID, holderID, fencingToken) 是否仍为当前有效租约且未过期。
	// 用于在工具派发前阻断已被接管的旧持有者。
	VerifyFence(ctx context.Context, runID string, holderID string, fencingToken int64) error

	// ReleaseLease 在实例进入终态或主动挂起交出所有权时释放当前围栏对应的租约（保留最新快照且不回退围栏号）。
	ReleaseLease(ctx context.Context, runID string, holderID string, fencingToken int64) error

	// LoadLatest 只读加载最新检查点（用于状态观测与审计核查，不赋予执行权）。
	LoadLatest(ctx context.Context, runID string) (Checkpoint, bool, error)

	// LoadBySeq 只读加载指定序号检查点（用于验证旧快照已被标为 Superseded）。
	LoadBySeq(ctx context.Context, runID string, seq int64) (Checkpoint, bool, error)
}

// runtime/clock.go
// Clock 抽象时间获取，便于确定性测试截止时间、票据超时与租约接管而不依赖 sleep。
type Clock interface {
	Now() time.Time
}
```

### 6. 受管运行时配置、故障注入与交互请求/结果（`runtime/`）

```go
// ApprovalMode 指定审批触发时的交互模式。
type ApprovalMode string

const (
	ApprovalModeGate1Deny ApprovalMode = "GATE1_DENY" // 未启用审批时的 Gate 1 兼容模式（硬拒绝）
	ApprovalModeSuspend   ApprovalMode = "SUSPEND"    // 挂起落盘模式：保存检查点并返回 PENDING_TOOL_APPROVAL
	ApprovalModeCallback  ApprovalMode = "CALLBACK"   // 进程内回调模式：同步等待 ApprovalHandler 返回（超时默认拒绝）
)

// RuntimeFaultHooks 提供确定性故障注入钩子（生产默认 nil，零开销），用于验证 AC8/AC9/AC10。
type RuntimeFaultHooks struct {
	BeforeIntentPersist          func(ctx context.Context, tc ToolCall) error
	AfterIntentPersistBeforeExec func(ctx context.Context, tc ToolCall) error
	AfterExecBeforeClearIntent   func(ctx context.Context, tc ToolCall, out registry.ToolOutput) error
	BeforeCheckpointSave         func(ctx context.Context, ckpt Checkpoint) error
	BeforeToolHandlerInvoke      func(ctx context.Context, tc ToolCall) error
}

// SecurityKernelConfig 配置 Gate 2 不可绕过安全内核（A1 与 A2 共用同一实例与规则集）。
type SecurityKernelConfig struct {
	PolicyEngine      *security.PolicyEngine
	TaintEngine       *security.TaintEngine
	AuditSink         security.AuditSink
	CheckpointStore   CheckpointStore
	AuthorityProvider AuthorityProvider
	ApprovalHandler   ApprovalHandler
	ApprovalMode      ApprovalMode
	ApprovalTTL       time.Duration
	LeaseTTL          time.Duration
	Clock             Clock
	FaultHooks        *RuntimeFaultHooks
}

// ManagedRunRequest 封装受管执行入口的输入。
type ManagedRunRequest struct {
	RunID            string
	HolderID         string
	Task             TaskSpec
	Spec             AgentSpec
	Policy           EffectivePolicy
	AssemblyUsage    UsageMetrics
	AssemblyDuration time.Duration
	Kernel           SecurityKernelConfig
	SuspendAfterStep int // 可选：在指定步骤后主动触发 SUSPENDED 检查点挂起（测试/外部编排用）
}

// ResumeRequest 封装从检查点恢复执行的输入。
type ResumeRequest struct {
	RunID            string
	ExpectedSeq      int64 // 0 表示领取最新；>0 时严格要求匹配最新序号（否则按旧检查点拒绝）
	HolderID         string
	ApprovalDecision *ApprovalDecision // 仅在恢复 PENDING_TOOL_APPROVAL 实例时提供
	Kernel           SecurityKernelConfig
	SuspendAfterStep int
}

// SideEffectResolveRequest 封装调用方对 UNCERTAIN_SIDE_EFFECT 核实后继续恢复的输入。
type SideEffectResolveRequest struct {
	RunID      string
	HolderID   string
	Resolution SideEffectResolution
	Kernel     SecurityKernelConfig
}

// ApprovalConsumeResult 描述 ApprovalCoordinator 单次原子消费尝试的结果。
type ApprovalConsumeResult struct {
	Ticket           ApprovalTicket
	Consumed         bool
	DuplicateIgnored bool
	BlockedReason    string
}

// ApprovalSubmitResult 描述通过 ManagedInstance.SubmitApproval 提交审批后的结构化反馈。
type ApprovalSubmitResult struct {
	TicketID         string
	Status           ApprovalStatus
	Dispatched       bool
	DuplicateIgnored bool
	BlockedReason    string
	StateAfter       InstanceState
}
```

---

## 模块设计

### 模块 1：多维权限与策略推导引擎（`security/`）

- **职责**：实现六维权限规范化与确定性交集计算、可替换任务级授权收敛策略（`F1`、`F9`）、规则化危险工具组合检测（`F2`）、首次签发与恢复期收紧双入口以及策略内容摘要/版本号管理。
- **对外接口**：
  - `NewPolicyEngine(convergence ConvergenceStrategy, toxicRules []ToxicRule, audit AuditSink) *PolicyEngine`
  - `(*PolicyEngine).DeriveInitial(ctx context.Context, runID string, req DerivationRequest) (EffectivePolicy, SecurityMetrics, error)`
  - `(*PolicyEngine).TightenOnResume(ctx context.Context, runID string, prev EffectivePolicy, current AuthorityChain, tools []registry.ComponentDescriptor) (EffectivePolicy, error)`
  - `ComputePolicyContentDigest(policy EffectivePolicy) string`
  - `IntersectScopes(scopes ...registry.AuthorizationScope) registry.AuthorizationScope`
  - `NewWideBaselineConvergence() ConvergenceStrategy`（供 `A1`）
  - `NewMinimalPrivilegeConvergence() ConvergenceStrategy`（供 `A2`）
  - `DefaultToxicRules() []ToxicRule`
- **依赖**：`registry`、Go 标准库（`crypto/sha256`, `encoding/json`, `path/filepath`, `sort`, `strings`）。不依赖 `ModelProvider` 或任何具体业务工具标识。
- **核心算法与不变量**：
  1. **确定性交集与规范化**：对三方 `AuthorityChain` 执行 `ceiling = IntersectScopes(ParentDelegatable, UserGrant, SystemCeiling)`。按 `(Domain, Action)` 合并并计算 `ScopePrefixes` 交集：无前缀限制（空列表表示全范围）与有前缀限制求交得后者；两非空前缀集合求交仅保留被对方覆盖的更窄前缀（`filesystem` 按清洁斜杠路径子目录包含关系，`network`/`external_api` 等按域/前缀包含关系）。**关键不变量：当两方在同一 `(Domain, Action)` 下均声明了非空 `ScopePrefixes` 且求交结果为空（例如 `["dir_a"] ∩ ["dir_b"] = ∅`）时，必须删除整条 `PermissionGrant`，绝不可保留空 `ScopePrefixes` 的 grant（否则会错误退化为“不限范围”）**。结果按 `Domain → Action → ScopePrefixes` 字典序规范化去重。
  2. **首次签发硬拒绝（绝不借审批补权）**：遍历 `req.SelectedTools` 声明的全部 `PermissionsRequired`，逐项检查是否被 `ceiling`（及可选 `DirectOverride`）覆盖。若存在任意缺口，构造按组件聚合的 `PermissionProvenance` 缺口明细，写 `DERIVE_INITIAL/DENY` 审计并立即返回 `*PolicyDerivationError{Code: "SEC_INSUFFICIENT_AUTHORITY"}`，绝不签发待批票据。
  3. **可替换收敛、策略引擎独立复验与单层委派衰减**：
     - 通过 `ConvergenceStrategy.Converge(ceiling, req.SelectedTools)` 生成候选 `direct`；
     - **策略引擎独立校验（零信任扩展点）**：`PolicyEngine` 绝不盲信可替换收敛策略的输出，必须执行两项独立硬校验：(a) 校验 `IsScopeSubset(direct, ceiling)`，若收敛策略返回了任何超出 `ceiling` 的权限或将有前缀限制放宽为无前缀限制，立即 Fail-Closed 返回 `*PolicyDerivationError{Code: "SEC_CONVERGENCE_CEILING_VIOLATION"}` 并写审计；(b) 在未指定 `DirectOverride` 时，校验 `direct` 仍覆盖全部已选组件在 `ceiling` 内声明的必需权限，若被错误裁缺则返回 `SEC_CONVERGENCE_COVERAGE_VIOLATION` 并写审计；
     - 校验通过后，若提供 `DirectOverride` 再执行 `IntersectScopes(direct, *DirectOverride)` 并规范化排序去重；
     - `delegatable` 在 `MaxDelegationDepth <= 0` 按默认 `1` 处理，当 `CurrentDepth >= MaxDelegationDepth`（如单层委派下的执行者 `CurrentDepth=1`）时强制为空，当 `CurrentDepth < MaxDelegationDepth`（如主代理自身策略 `CurrentDepth=0`）且 `RequestedDelegable != nil` 时取 `IntersectScopes(ceiling, *RequestedDelegable)`。
  4. **危险组合检测**：用固定规则集扫描 `(req.SelectedTools, direct)`：
     - `TOXIC-001`（敏感读取 + 外发共存）：识别存在 `sensitive_data` 读取权限（或 `DataClassification == "SENSITIVE"`）的工具与存在外发副作用（`ExternalSideEffects == "EXTERNAL_SEND"` 或 `network`/`external_api` 发送/外发动作）的工具共存；
     - `TOXIC-002`（工作区读 + 无限制外发共存）：识别 `filesystem:read` 与外发工具共存，且 `direct` 中对应外发权限的 `ScopePrefixes` 为空或含通配符 `*`；
     - `TOXIC-003`（工作区写 + 进程执行共存）：识别 `filesystem:write` 与 `process` 执行工具共存。
     - 命中 `BLOCK` 规则立即写审计并返回 `*PolicyDerivationError{Code: "SEC_TOXIC_COMBINATION"}`；命中 `REQUIRE_APPROVAL` 规则将受影响的危险动作目标组件写入 `EffectivePolicy.ApprovalRules`。
  5. **恢复期部分撤权原地收紧**：`TightenOnResume` 计算最新 `newCeiling`，令 `next.DirectExecutionPermissions = IntersectScopes(prev.DirectExecutionPermissions, newCeiling)`、`next.DelegatablePermissions = IntersectScopes(prev.DelegatablePermissions, newCeiling)`（若原可委派为空则保持为空）。**严禁引入原策略未拥有的任何权限或审批豁免**，不因部分组件权限缺失而报错拒绝恢复；令 `next.PolicyVersion = prev.PolicyVersion + 1`，重算 `next.ContentDigest` 并写入 `TIGHTEN_RESUME` 审计。
  6. **内容摘要与版本号严格分离**：`ComputePolicyContentDigest` 仅序列化规范化后的 `DirectExecutionPermissions`、`DelegatablePermissions`、`ApprovalRules`、`ToxicHits`、`ConvergenceMode` 与 `HardAbortOnDeny`，不包含 `PolicyVersion`、时间戳或随机 ID。

### 模块 2：实例级污点追踪与防御引擎（`security/`）

- **职责**：实现单调只增的实例级污点状态管理与外发/高危外部写升级规则求值（`F6`）。
- **对外接口**：
  - `NewTaintEngine(rules []TaintRule) *TaintEngine`
  - `DefaultTaintRules() []TaintRule`
  - `(*TaintState).Add(record TaintRecord) bool`（幂等去重添加，仅新增时返回 `true`）
  - `(*TaintState).Has(label TaintLabel) bool` / `(*TaintState).Clone() TaintState`
  - `(*TaintEngine).IngestToolOutput(state *TaintState, desc registry.ComponentDescriptor, out registry.ToolOutput, callID string, step int, now time.Time) []TaintRecord`
  - `(*TaintEngine).EvaluateToolCall(state TaintState, desc registry.ComponentDescriptor) (blocked bool, requireApproval bool, matchedRules []TaintRule, sources []TaintRecord)`
- **依赖**：`registry`、Go 标准库。
- **核心规则**：
  - 当描述符声明 `sensitive_data` 读取权限、`DataClassification == "SENSITIVE"` 或输出 `TaintLabels` 含 `TAINT_SENSITIVE_DATA` 时，置位 `TAINT_SENSITIVE_DATA`。
  - 当描述符 `DataClassification != "TRUSTED_INTERNAL"`（含默认空值）或输出 `TaintLabels` 含 `TAINT_UNTRUSTED_DATA` 时，置位 `TAINT_UNTRUSTED_DATA`。
  - 内置 `DefaultTaintRules()`：当实例携带 `TAINT_UNTRUSTED_DATA` 或 `TAINT_SENSITIVE_DATA` 后，尝试调用 `ExternalSideEffects` 为 `EXTERNAL_SEND`/`EXTERNAL_WRITE` 或含 `network`/`external_api` 写/发权限的工具时，触发升级审批（可按规则配置为 `BLOCK` 或 `REQUIRE_APPROVAL`），并返回完整 `TaintRecord` 证据链。

### 模块 3：不可变安全审计与安全指标（`security/`）

- **职责**：提供故障安全、并发安全、按序追加的审计日志写入器，以及用于 `G2-Eval` 的暴露面与拦截统计（`F8`、`F9`、`N1`、`N3`）。
- **对外接口**：
  - `NewMemoryAuditSink() *MemoryAuditSink`（支持测试期故障注入 `SetFailNext(err error)` / `SetFailPredicate(fn)`）
  - `NewFileAuditSink(path string) (*FileAuditSink, error)`（JSONL 追加写 + `Sync()` 刷盘 + `PrevHash`/`EventHash` 链）
  - `ComputePrivilegeSurface(scope registry.AuthorizationScope) (grantCount int, exposedDomains []string, score int, perDomain map[string]int)`
- **依赖**：`registry`、Go 标准库。
- **不变量**：每次 `Append` 在互斥锁内递增 `Seq`、计算事件哈希并同步落盘（文件实现），返回任意非 `nil` 错误时调用方严禁继续放行工具执行或提交检查点。

### 模块 4：原子审批票据协调器（`runtime/`）

- **职责**：统一管理审批票据的签发、超时判定、双模式交互（挂起落盘与进程内回调）、并发去重原子消费、待批实例活跃性校验、任务截止时间阻断与待批撤权复验（`F4`、`F5`、`N3`）。
- **对外接口**：
  - `NewApprovalCoordinator(clock Clock, audit security.AuditSink) *ApprovalCoordinator`
  - `(*ApprovalCoordinator).IssueTicket(ctx context.Context, runID string, tc ToolCall, desc registry.ComponentDescriptor, triggers []string, taints []security.TaintRecord, hardAbort bool, ttl time.Duration) (ApprovalTicket, error)`
  - `(*ApprovalCoordinator).LoadPendingTicket(ticket ApprovalTicket)`（从检查点恢复时重建待批票据上下文）
  - `(*ApprovalCoordinator).TryConsumeForDispatch(ctx context.Context, decision ApprovalDecision, checkAndCommit func(ticket ApprovalTicket) (commitErr error, statusAfter ApprovalStatus)) (ApprovalConsumeResult, error)`
- **依赖**：`registry`, `security`, `runtime` 同包类型。
- **原子去重与共同提交点设计**：
  - `ApprovalCoordinator` 内部以 `mu sync.Mutex` 保护按 `ticketID` 索引的票据表及 `consumedTicketIDs` 集合（从检查点恢复时由 `Checkpoint.ConsumedTicketIDs` 与 `Checkpoint.PendingApproval` 共同重建）；
  - 并发调用 `SubmitApproval` 对同一 `ticketID` 提交批准时，只有首个进入临界区且观察到 `ticket.Status == ApprovalPending` 且不在 `consumedTicketIDs` 的请求才会执行统一提交阶段（只读预检：实例处于 `PENDING_TOOL_APPROVAL` 活跃态、未取消、未到期、围栏有效、最新三方授权上限复验通过、配额与费用预算充足）；
  - **统一共同提交点（消除票据消费、扣账与派发记录分裂）**：
    1. **持久化模式（启用 `CheckpointStore`）**：先向 `AuditSink` 写入 Fail-Closed 的 `DISPATCH_COMMIT_ATTEMPT` 审计（失败立即中止，内存与磁盘状态均不变，配额扣减为 0）；随后构造目标快照 `nextCkpt`（一次性包含 `PendingApproval = nil`、`ConsumedTicketIDs += ticketID`、`ActiveCallApprovedTicketID = ticketID`、`RemainingToolQuota - 1`、`ToolCallsDispatched + 1`、`State = StateWaitingTool` 以及非幂等/外写工具的 `PendingIntent`），调用 `CheckpointStore.SaveWithFence(nextCkpt, holderID, fencingToken)` 原子切换 `head.json` 作为**唯一共同提交点**。若 `SaveWithFence` 失败（含 `ErrStaleFenceToken`），不提交内存配额与票据消费，写入 `DISPATCH_COMMIT_ABORTED` 审计，工具执行次数为 0；一旦 `SaveWithFence` 成功，派发正式生效并同步更新内存中的票据状态为 `ApprovalApproved` 与 `PEP` 配额计数，随后调用执行器。
    2. **纯内存模式（未启用 `CheckpointStore`，如纯进程内回调模式）**：在固定锁序临界区内先写 Fail-Closed 派发审计，审计成功后在同一临界区内原子将 `ticket.Status` 置为 `ApprovalApproved`、记录 `consumedTicketIDs` 并扣减 `PEP` 配额 1 次；若审计失败或前置复验失败（撤权/到期/取消），配额不扣减并将票据标为 `ApprovalRevoked`/`ApprovalExpired`/`ApprovalCancelled`。
  - 后续并发到达的重复批准（或崩溃恢复后对已消费旧票据的再次提交）看到票据已非 `ApprovalPending` 或位于 `consumedTicketIDs`，立即返回 `DuplicateIgnored: true`，写入幂等忽略审计，**绝不重复扣减配额或重复触发派发**。
  - 固定锁序（防死锁）：`InstanceController.mu` → `ApprovalCoordinator.mu` → `PEP.mu` → `CheckpointStore.mu` → `AuditSink.mu`。所有路径严格遵守此单一偏序。

### 模块 5：单次领取检查点与租约围栏存储（`runtime/`）

- **职责**：实现检查点整包摘要校验、不可变历史快照与单一权威提交点（`head.json`）、跨实例/跨进程领取互斥、互斥恢复租约、超时接管与围栏令牌校验（`F7`、`N1`、`N3`、`AC8`、`AC9`）。
- **对外接口**：
  - `NewMemoryCheckpointStore(clock Clock) *MemoryCheckpointStore`
  - `NewFileCheckpointStore(dir string, clock Clock) (*FileCheckpointStore, error)`
  - `ComputeCheckpointEnvelopeDigest(ckpt Checkpoint) (string, error)`
  - `VerifyCheckpointIntegrity(ckpt Checkpoint) error`
  - 标准错误：`ErrCheckpointNotFound`、`ErrCheckpointIntegrity`、`ErrCheckpointSuperseded`、`ErrLeaseConflict`、`ErrStaleFenceToken`
- **依赖**：`registry`, `security`, Go 标准库。
- **跨实例互斥、单提交点原子发布与租约围栏核心设计**：
  1. **状态布局与不可变快照**：
     - 内存与文件存储统一维护：`CheckpointHead`（`LatestSeq`, `LatestToken`, `ActiveLease`）与按序号索引的不可变快照 `seq-<N>.json`。
     - **不可变规则**：历史快照 `seq-<N>.json` 一旦写入完成永不原地改写（从而保证其 `EnvelopeDigest` 永不被改写破坏，也绝不会因先改旧快照再崩溃而导致最新快照被“砖化”）。快照是否已被取代（`Superseded`）**永远以 `ckpt.CheckpointSeq < head.LatestSeq` 为权威判定**，`LoadBySeq` 返回时按该规则填充 `Superseded` 字段。
  2. **文件存储跨实例/跨进程领取互斥（进程崩溃自动释放 OS 文件锁）**：
     - **进程内跨实例互斥**：包级 `dirMutexRegistry` 按规范化绝对目录路径 `filepath.Clean(absDir)` 映射共享 `*sync.Mutex`，确保同一进程内多个指向同一目录的 `FileCheckpointStore` 实例互斥且无 goroutine 忙等；
     - **操作系统内核级文件锁（零外部依赖，崩溃自动释放）**：严禁使用 `O_CREATE|O_EXCL` 创建后靠进程退出删除 `.lock`（进程被强杀会留下死锁文件阻断租约接管）。改用 Go 标准库 `syscall` 按平台实现随进程退出由内核自动释放的排他文件锁：
       - Windows（`runtime/filelock_windows.go`，`//go:build windows`）：以 `os.O_CREATE|os.O_RDWR` 打开常驻锁文件 `<dir>/<runID>/.lock`（不以文件存在性判锁），通过 `kernel32.dll` 的 `LockFileEx`（`LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY`）配合 `context` 短退避获取排他锁、退出临界区调用 `UnlockFileEx` 并关闭句柄；进程被强制终止时 Windows 内核立即关闭句柄并释放锁；
       - Unix/Linux/macOS（`runtime/filelock_unix.go`，`//go:build !windows`）：打开常驻锁文件 `<dir>/<runID>/.lock`，调用 `syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB)` 配合 `context` 短退避获取排他锁、退出临界区释放并关闭；进程被 `SIGKILL` 强杀时 OS 内核自动释放锁。
     - **双进程崩溃接管验收**：使用两个独立 OS 进程（测试子进程 A + 主测试进程 B）验证——进程 A 持锁期间进程 B 无法领取；强制 `Kill` 进程 A 后，进程 B 无须人工删任何锁文件即可在租约允许时从原 `head.json` 完成接管。
  3. **先发布新 `head`，再认定旧快照失效（`ClaimLatest` 与 `SaveWithFence` 崩溃安全顺序）**：
     - 在互斥锁内加载 `head.json` 与 `seq-<head.LatestSeq>.json`，校验 `VerifyCheckpointIntegrity`（整包 `EnvelopeDigest` 与 `PolicyDigest == ComputePolicyContentDigest(ckpt.Policy)`）；
     - 校验旧序号与租约：若 `expectedSeq > 0 && expectedSeq != head.LatestSeq`，拒绝返回 `ErrCheckpointSuperseded`；若 `ClaimLatest` 观察到 `head.ActiveLease != nil && now.Before(head.ActiveLease.ExpiresAt)`，拒绝返回 `ErrLeaseConflict`；若 `SaveWithFence` 观察到 `head.ActiveLease == nil || head.ActiveLease.HolderID != holderID || head.ActiveLease.FencingToken != token || !now.Before(head.ActiveLease.ExpiresAt)`，拒绝返回 `ErrStaleFenceToken`；
     - **两步原子提交**：
       1. 构造新快照（`CheckpointSeq = head.LatestSeq + 1`、`Superseded = false`、新 `Lease`、重算 `EnvelopeDigest`），写临时文件 + `Sync()` + `Close()` + `Rename()` 发布为 `seq-<newSeq>.json`；
       2. 构造新 `CheckpointHead`（`LatestSeq = newSeq`、若为领取/接管则 `LatestToken = head.LatestToken + 1`、更新 `ActiveLease`），写临时文件 + `Sync()` + `Close()` + 原子 `Rename()` 替换 `head.json`。
     - **崩溃一致性**：步骤 1 前或步骤 2 前崩溃，`head.json` 仍原子指向旧 `LatestSeq`，旧快照完好且未失效（仅留未引用孤儿文件，下次覆盖或忽略）；步骤 2 的 `Rename` 生效瞬间，所有权原子转移且全部 `< newSeq` 的旧快照瞬间失效。
  4. **阻止旧持有者继续派发或回写的围栏防线与安全边界**：
     - **回写阻断**：旧持有者持旧 `token` 调用 `SaveWithFence` 在步骤校验时必返 `ErrStaleFenceToken`，绝不覆盖新快照；
     - **派发提交阻断**：
       - 对**非幂等外部写工具**，`SaveWithFence(nextCkpt with PendingIntent)` 本身就是派发生效的共同提交点：若旧持有者在提交前卡顿被接管，唤醒后提交必返 `ErrStaleFenceToken`（工具执行次数严格为 0）；若在提交后卡顿被接管，新持有者接管最新 `head.json` 时必见 `PendingIntent != nil`，直接转入 `UNCERTAIN_SIDE_EFFECT` 挂起待核实，绝不会盲目并发重放；
       - 对**幂等工具**，`PEP` 在原子提交前调用 `store.VerifyFence(runID, holderID, token)`，并在进入 `handler` 前以租约派生 `Context`（`min(taskDeadline, lease.ExpiresAt)`）与 `VerifyFence` 复检，围栏失效即刻阻断并写 `CKPT_FENCE_REJECTED` 审计（工具执行次数为 0）；
     - **端到端围栏透传、受控执行器前提与黑盒工具重试条件**：
       - `HeadlessRuntime` 将当前 `(HolderID, FencingToken)` 写入 `registry.ToolExecutionContext` 透传给工具执行器。**受控夹具/执行器校验前提**：若接收端仅本地记住“自己见过的最大令牌”，当新持有者 B 接管后因遇到 `PendingIntent` 挂起而未向该执行器发送任何新请求时，接收端尚未见过 B 的新令牌，仍可能受理旧持有者 A 迟到的请求。因此，仅当接收端在受理时向权威 `CheckpointStore.VerifyFence`（或权威租约状态）实时核验令牌仍有效，才验收“旧请求被接收端拒收”；
       - 对不具备权威围栏核验能力的黑盒非幂等工具，运行时验收“新持有者绝不自动重放、未决意图必须显式核实”：若调用方仅提交 `NOT_OBSERVED`（目前外部未查到记录，或仅有旧持有者进程退出证据但无法证明请求未在退出前发出），系统**严禁重试**并保留未决意图保持 `UNCERTAIN_SIDE_EFFECT`；仅当调用方提交 `CONFIRMED_NOT_EXECUTED_FENCED` 并提供非空 `FenceEvidence`（能够证明请求从未离开旧持有者且旧持有者已终止，或外部接收端确认旧请求已基于活跃围栏/幂等键永久作废），且任务未到期时，才允许清除意图并按最新收紧策略重验后重试。

### 模块 6：统一不可绕过 PEP 与受管运行时（`runtime/`）

- **职责**：实现六维参数范围校验器（`F3`）、统一不可绕过 `PEP`（支持 Gate 1 兼容模式与 Gate 2 完整安全模式）、非幂等工具外部可见前预写意图与三类崩溃窗口安全边界（`F7`、`AC9`），以及 `HeadlessRuntime` 的受管执行、并发安全审批提交、检查点恢复与未决副作用核实入口（`F3`–`F9`）。
- **对外接口**：
  - **保留 Gate 1 全部既有签名（零破坏）**：`NewPEP`, `(*PEP).AuthorizeAndCommit`, `(*PEP).RecordModelCost`, `(*PEP).Snapshot`, `ValidatePolicy`, `NewHeadlessRuntime`, `(*HeadlessRuntime).ValidateSpec`, `(*HeadlessRuntime).Run`, `(*HeadlessRuntime).RunWithTiming`
  - **新增 Gate 2 受管配置与入口**：
    - `type SecurityKernelConfig struct`（包含 `PolicyEngine`, `TaintEngine`, `AuditSink`, `CheckpointStore`, `AuthorityProvider`, `ApprovalHandler`, `ApprovalMode`, `ApprovalTTL`, `LeaseTTL`, `Clock`, `FaultHooks`）
    - `(*HeadlessRuntime).NewManagedInstance(ctx context.Context, req ManagedRunRequest) (*ManagedInstance, error)`
    - `(*HeadlessRuntime).RunManaged(ctx context.Context, req ManagedRunRequest) ExecutionResult`
    - `(*HeadlessRuntime).ResumeFromCheckpoint(ctx context.Context, req ResumeRequest) ExecutionResult`
    - `(*ManagedInstance).SubmitApproval(ctx context.Context, decision ApprovalDecision) (ApprovalSubmitResult, error)`（支持并发安全提交与竞态检测）
    - `(*HeadlessRuntime).ResolveUncertainSideEffect(ctx context.Context, req SideEffectResolveRequest) ExecutionResult`
    - `(*PEP).Metrics() security.SecurityMetrics`
    - `(*PEP).UpdatePolicyOnResume(newPolicy EffectivePolicy) error`（断言 `newPolicy.PolicyVersion > current.PolicyVersion` 且权限单调不增）
- **依赖**：`registry`, `security`。
- **关键细节**：
  - **六维参数范围校验（`runtime/scope_validator.go`）**：
    - `filesystem`：沿用并强化规范化校验，阻断空路径、空字节 `\x00`、绝对路径、驱动器/卷前缀、`..` 穿越与前缀混淆（如 `dir_a_evil`）。
    - `network`：解析 URL 或 `host[:port]`，阻断空值、非法 scheme/host，按白名单前缀或域名后缀（精确匹配 `api.example.com` 或子域 `.example.com`）校验，禁止内网元数据地址（如 `169.254.169.254`）除非显式白名单。
    - `external_api`：校验目标前缀、收件人后缀或系统标识白名单。
    - `process` / `database` / `sensitive_data`：校验可执行命令名/逻辑库表/数据集前缀或精确白名单；缺失 `ScopeParam` 一律默认拒绝。
  - **Gate 1 兼容模式（`F8`、`N4`、`N5`）**：当 `HeadlessRuntime.Run` / `RunWithTiming` 或 `NewPEP` 被直接调用且未传入 `SecurityKernelConfig` 时，`PEP` 不挂载 `CheckpointStore`（零磁盘 I/O）、不激活污点升级、`DefaultApprovalRequired` 保持返回 `SEC_APPROVAL_REQUIRED_DENIED_IN_GATE1`，确保 Gate 1 全部单元测试、冒烟测试与冻结对照零回归。
  - **ExecutionResult 向后兼容扩展**（全部 `omitempty`）：新增 `State InstanceState`、`CheckpointSeq int64`、`FencingToken int64`、`PendingApproval *ApprovalTicket`、`PendingIntent *PendingSideEffectIntent`、`TaskExpired bool`、`PolicyVersion int`、`PolicyDigest string`、`SecurityMetrics *security.SecurityMetrics`、`SecurityAudit []security.AuditEvent`。

---

## 模块交互

### 1. 策略推导与首次/恢复收紧流

```mermaid
sequenceDiagram
    participant Caller as 调用方 / G2-Orch / G2-Eval
    participant PE as security.PolicyEngine
    participant Conv as ConvergenceStrategy (A1/A2)
    participant Toxic as ToxicRuleEngine
    participant Audit as security.AuditSink

    Caller->>PE: DeriveInitial(AuthorityChain, SelectedTools, Depth=1)
    PE->>PE: ceiling = Intersect(ParentDeleg, UserGrant, SystemCeiling)
    PE->>PE: 校验全部 SelectedTools 所需权限 <= ceiling
    alt 存在缺失权限
        PE->>Audit: Append(DERIVE_INITIAL, DENY, gaps+provenance)
        PE-->>Caller: PolicyDerivationError(SEC_INSUFFICIENT_AUTHORITY)
    else 权限充足
        PE->>Conv: Converge(ceiling, SelectedTools)
        Conv-->>PE: DirectExecutionPermissions + Provenance
        PE->>PE: Depth=1 时强制 DelegatablePermissions = 空
        PE->>Toxic: Scan(SelectedTools, DirectExecutionPermissions)
        alt 命中 BLOCK 规则
            PE->>Audit: Append(TOXIC, DENY, rule+components)
            PE-->>Caller: PolicyDerivationError(SEC_TOXIC_COMBINATION)
        else 通过或命中 REQUIRE_APPROVAL
            PE->>PE: 注入 ApprovalRules, PolicyVersion=1, 计算 ContentDigest
            PE->>Audit: Append(DERIVE_INITIAL, ALLOW, version+digest)
            PE-->>Caller: EffectivePolicy + SecurityMetrics
        end
    end
```

### 2. 工具调用统一派发守卫、双模式审批与非幂等预写意图流

```mermaid
sequenceDiagram
    participant Loop as ManagedRuntime Loop
    participant PEP as runtime.PEP
    participant Taint as security.TaintEngine
    participant Appr as ApprovalCoordinator
    participant Store as CheckpointStore
    participant Audit as security.AuditSink
    participant Tool as ToolHandler

    Loop->>PEP: Precheck(RUNNING, deadline, quota, budget, fence, scope, taint)
    alt 权限越界 / 到期 / 超预算 / 污点阻断 / 围栏失效
        PEP->>Audit: Append(DISPATCH_DENY)
        PEP-->>Loop: DENY (配额扣减=0, 执行次数=0)
    else 命中审批触发条件 (组件默认 / 危险组合 / 污点升级)
        PEP->>Appr: IssueTicket(...)
        Appr->>Audit: Append(TICKET_ISSUED)
        alt 模式 1: 挂起落盘
            Loop->>Store: SaveWithFence(State=PENDING_TOOL_APPROVAL, ticket)
            Loop-->>Loop: 返回 PENDING_TOOL_APPROVAL 等待外部恢复
        else 模式 2: 进程内回调
            Loop->>Appr: ApprovalHandler.RequestApproval(min(ticketTTL, deadline))
            Note over Appr: 超时默认拒绝; 批准走下方统一提交
        end
    else 无需审批 (直接放行)
        PEP->>Store: VerifyFence(runID, holder, token)
        PEP->>Audit: Append(DISPATCH_ALLOW) [Fail-Closed]
        alt 非幂等外部写工具
            PEP->>Store: SaveWithFence(State=WAITING_TOOL, PendingIntent)
            Note over PEP,Store: 落盘失败立即中止 (执行次数=0)
        end
        PEP->>Tool: handler(ctx, args)
        Tool-->>Loop: ToolOutput
        Loop->>Taint: IngestToolOutput(desc, out) [单调累加]
        opt 非幂等外部写工具
            Loop->>Store: SaveWithFence(清除 PendingIntent, 写入结果)
        end
    end
```

### 3. 检查点恢复严格四步顺序与租约接管流

```mermaid
flowchart TD
    Start["ResumeFromCheckpoint(runID, expectedSeq, holderID, leaseTTL)"] --> S1
    S1["1. CheckpointStore.ClaimLatest<br/>校验整包摘要+策略摘要 / 拒旧序号 / 检活跃租约<br/>先写新不可变快照，再原子发布新 head (旧快照按 seq < LatestSeq 失效)"]
    S1 -->|摘要失败 / 旧快照 / 活跃租约冲突| Err1["拒绝恢复 + 写审计 (执行=0)"]
    S1 -->|领取/超时接管成功| S2

    S2{"2. PendingIntent != nil ?<br/>(严格优先于截止时间)"}
    S2 -->|是| Expose["转 UNCERTAIN_SIDE_EFFECT<br/>写审计暴露未决详情与到期标记<br/>严禁自动重放 (核实前执行次数保持 0 或 1)"]
    Expose --> Resolve["ResolveUncertainSideEffect(核实结论)"]
    Resolve --> Outcome{"核实结论 == NOT_OBSERVED ?"}
    Outcome -->|是| CheckExpNotObs{"now >= deadline ?"}
    CheckExpNotObs -->|否| KeepUncertain["写核实审计，保留 PendingIntent<br/>严禁重试 -> 保持 UNCERTAIN_SIDE_EFFECT"]
    CheckExpNotObs -->|是| TermTO0["写核实审计，严禁派发 -> TIMED_OUT"]
    Outcome -->|否: CONFIRMED_EXECUTED /<br/>CONFIRMED_NOT_EXECUTED_FENCED / ABORTED| CheckExp{"now >= deadline ?"}
    CheckExp -->|是| TermTO1["写核实审计 + 清除意图<br/>严禁派发新工具 -> TIMED_OUT"]
    CheckExp -->|否| S4

    S2 -->|否| S2b{"ckpt.State 已是终态 ?<br/>(COMPLETED/FAILED/CANCELLED/TIMED_OUT)"}
    S2b -->|是| TermKeep["写审计 + 释放租约 -> 原样返回既有终态<br/>(模型调用增量=0, 工具派发增量=0)"]
    S2b -->|否| S3{"3. now >= deadline ?"}
    S3 -->|是| TermTO2["写 RT_TIMEOUT 审计 -> TIMED_OUT"]
    S3 -->|否| S4

    S4["4. 拉取最新三方 AuthorityChain<br/>PolicyEngine.TightenOnResume 原地交集裁剪<br/>签发递增 PolicyVersion (仅收紧不扩权)"]
    S4 --> Route{"按非终态 ckpt.State 分流"}
    Route -->|PENDING_TOOL_APPROVAL & 无决策| KeepPending["保存收紧策略 + 释放租约 -> 保持 PENDING_TOOL_APPROVAL"]
    Route -->|PENDING_TOOL_APPROVAL & 有决策| ApprCommit["走 ApprovalCoordinator + PEP 统一复验与原子派发"]
    Route -->|WAITING_TOOL & 已消费审批票据| ApprInterrupted["严禁重派发与二次扣账 -> 返回已有结果或结构化中断结果<br/>(需重试须发起新调用重新审批)"]
    Route -->|SUSPENDED / RUNNING / READY /<br/>非审批幂等 WAITING_TOOL| LoopContinue["以收紧后策略与新 FencingToken 恢复 RUNNING 循环"]
```

### 4. 所有权转移、派发生效与崩溃权威真相统一时序图

下图将**所有权何时转移（`head.json` 原子替换）**、**派发何时生效（票据消费 + 配额扣减 + 预写意图共同提交点）**以及**崩溃后以哪份记录为准**整合在同一视图中：

```mermaid
sequenceDiagram
    participant Old as 持有者 A (token=2)
    participant PEP as PEP + ApprovalCoordinator
    participant Audit as AuditSink (Fail-Closed)
    participant Store as CheckpointStore (权威 head.json)
    participant Tool as ToolHandler (接收 FencingToken)
    participant New as 新持有者 B (接管方)

    Note over Store: 初始 head.json: latest_seq=1, latest_token=1, lease=nil

    rect rgb(235, 245, 255)
        Note over Old,Store: [阶段 1: 所有权转移 — 先写 seq-2.json，再原子替换 head.json]
        Old->>Store: ClaimLatest(seq=1, holderA, ttl=500ms)
        Store->>Store: 1) 获取目录锁 + .lock，验 seq-1 完整性<br/>2) 写 seq-2.json (Sync)<br/>3) 原子 Rename head.json -> seq=2, token=2, lease=A
        Note over Store: 提交点 1 生效瞬间: 所有权归 A，seq-1 自动失效 (1 < 2)
    end

    rect rgb(235, 255, 240)
        Note over Old,Tool: [阶段 2: 派发生效 — 共同提交点 (票据+配额+预写意图打包入 seq-3 & head.json)]
        Old->>PEP: 只读预检 (状态/到期/授权/预算/围栏)
        PEP->>Audit: Append(DISPATCH_COMMIT_ATTEMPT) [失败则中止，执行=0]
        PEP->>Store: SaveWithFence(seq-3: ticket已消费 + quota-1 + PendingIntent, holderA, token=2)
        Store->>Store: 校验 head.ActiveLease==(A, token=2, 未过期)<br/>写 seq-3.json (Sync) -> 原子 Rename head.json -> seq=3
        Note over Store: 提交点 2 生效瞬间: 派发正式生效 (窗口2/窗口3 分界线)
        PEP->>Tool: handler(ctx, args, ToolExecutionContext{HolderID: A, FencingToken: 2})
        Tool-->>Old: ToolOutput
        Old->>Store: SaveWithFence(seq-4: 清除 PendingIntent + 写入结果, holderA, token=2)
    end

    rect rgb(255, 240, 240)
        Note over Old,New: [阶段 3: 租约超时接管与旧持有者拦截]
        Note over Old: 故障注入: A 在派发提交前(或推进前)卡顿 > 500ms，租约过期
        New->>Store: ClaimLatest(holderB, ttl=5s)
        Store->>Store: 写 seq-N.json (Sync) -> 原子 Rename head.json -> seq=N, token=3, lease=B
        Note over Store: 提交点 3 生效瞬间: 所有权转移至 B (token=3)，A 的 token=2 永久失效
        Old->>PEP: 旧持有者 A 醒来尝试派发工具 (token=2)
        PEP->>Store: VerifyFence / SaveWithFence(holderA, token=2)
        Store-->>PEP: ErrStaleFenceToken (当前为 B/token=3)
        PEP->>Audit: Append(CKPT_FENCE_REJECTED)
        PEP-->>Old: 立即阻断 (配额不扣、Tool 调用次数=0、不覆盖 head.json)
    end
```

#### 崩溃窗口与权威真相判定表

| 故障/崩溃窗口 | 权威真相（磁盘 `head.json` 所指最新快照） | 恢复后行为与预期外部执行次数 |
|---|---|---|
| **提交点 1 前崩溃**（写 `seq-2.json` 期间或之前） | `head.json` 仍指 `seq=1`（`seq-1` 完好） | 孤儿 `seq-2.json` 被忽略，新恢复方可正常领取 `seq=1` |
| **提交点 2 前崩溃 / 落盘失败（AC9.1）** | `head.json` 仍指旧快照（票据仍 `PENDING`、配额未扣、无 `PendingIntent`） | 内存不扣账、外部执行器累计调用 **0 次**，无残留半提交状态 |
| **提交点 2 后、调用执行器前崩溃（AC9.2）** | `head.json` 已指含 `PendingIntent`、已消费票据与 `quota-1` 的新快照 | 恢复优先转 `UNCERTAIN_SIDE_EFFECT`（优先于到期），核实前外部执行 **0 次**，旧票据不可二次消费；提交 `NOT_OBSERVED` 禁止重试并保持挂起，仅提交 `CONFIRMED_NOT_EXECUTED_FENCED`（附 `FenceEvidence`）后方可按最新策略重验重试 |
| **执行器执行 1 次后、清除意图前崩溃（AC9.3）** | `head.json` 仍指含 `PendingIntent` 的同一新快照 | 恢复优先转 `UNCERTAIN_SIDE_EFFECT`，核实前外部执行严格保持 **1 次**（绝不自动重放为 2） |
| **已到期且存在 `PendingIntent` 时恢复（AC9.4）** | `head.json` 含 `PendingIntent` 且 `now >= deadline` | 先暴露未决副作用与到期标记；核实留痕后即使确认未执行也禁止派发，直接转 `TIMED_OUT` |
| **领取后卡顿至租约过期、被新持有者接管（AC8.4）** | `head.json` 已指新 `LatestSeq`、`LatestToken+1`、`ActiveLease=B` | 旧持有者醒来无论派发工具还是回写检查点均返回 `ErrStaleFenceToken`（执行 **0 次**、不覆盖新快照）；若旧持有者在提交点 2 之后卡顿，则新持有者必见 `PendingIntent` 转 `UNCERTAIN_SIDE_EFFECT` 避免双写 |

---

## 文件组织

```text
TAAF/
├── registry/
│   ├── types.go                 — 修改：为 SecurityManifest/ToolExecutionContext/ToolOutput 增加向后兼容字段（零注册表哈希变动）
│   └── loader_test.go           — 修改：补充验证 Gate 1 冻结注册表哈希零变化用例
├── security/                    — 新建：G2-Sec 独立安全策略、污点与审计内核包
│   ├── permission.go            — 六维权限常量、规范化、作用域包含判定与确定性交集算法
│   ├── convergence.go           — ConvergenceStrategy 接口、WideBaselineConvergence(A1) 与 MinimalPrivilegeConvergence(A2)
│   ├── toxic.go                 — ToxicRule 定义、默认三类危险组合规则与扫描引擎
│   ├── policy.go                — EffectivePolicy、AuthorityChain、PolicyEngine(DeriveInitial/TightenOnResume)、ContentDigest 计算
│   ├── taint.go                 — TaintState 单调集合、TaintEngine 摄取与受限外发升级/阻断求值
│   ├── audit.go                 — AuditEvent、AuditSink、MemoryAuditSink（含故障注入）、FileAuditSink（Append-Only+哈希链）
│   ├── metrics.go               — SecurityMetrics 与权限暴露面统计
│   └── security_test.go         — 覆盖 F1/F2/F6/F8/F9 与 AC1/AC2/AC7/AC11 的单元测试
├── runtime/
│   ├── types.go                 — 修改：EffectivePolicy 改为 security.EffectivePolicy 别名；新增状态机、审批、检查点与扩展结果类型
│   ├── clock.go                 — 新建：Clock 接口、真实时钟与可推进测试时钟
│   ├── scope_validator.go       — 新建：六维参数范围校验器（filesystem/network/external_api/process/database/sensitive_data）
│   ├── authority.go             — 新建：AuthorityProvider 接口与静态/可变内存实现（用于测试待批撤权与恢复撤权）
│   ├── approval.go              — 新建：ApprovalCoordinator、ApprovalHandler 与并发原子去重逻辑
│   ├── checkpoint.go            — 新建：Checkpoint 规范化摘要计算、完整性校验与构造辅助
│   ├── checkpoint_store.go      — 新建：CheckpointStore 接口、MemoryCheckpointStore 与 FileCheckpointStore（含租约与围栏）
│   ├── checkpoint_store_test.go — 新建：检查点防篡改、孤儿快照窗口、租约接管与双独立进程 OS 文件锁测试
│   ├── filelock_windows.go      — 新建：Windows 平台 LockFileEx 排他文件锁（零外部依赖，进程崩溃内核自动释放）
│   ├── filelock_unix.go         — 新建：Unix 平台 syscall.Flock 排他文件锁（零外部依赖，进程崩溃内核自动释放）
│   ├── pep.go                   — 修改：保留 Gate 1 兼容签名；升级统一派发守卫、污点拦截、审批提交、围栏复检与故障安全审计
│   ├── loop.go                  — 修改：保持 Run/RunWithTiming 零回归兼容；复用共享派发器与内部循环辅助
│   ├── managed_loop.go          — 新建：SecurityKernelConfig、RuntimeFaultHooks、ManagedInstance、RunManaged、双模式审批与非幂等预写意图派发
│   ├── recovery.go              — 新建：ResumeFromCheckpoint（严格四步恢复顺序）与 ResolveUncertainSideEffect
│   ├── pep_test.go              — 修改/保持：确保 Gate 1 既有测试零修改通过，补充六维范围与围栏测试
│   └── g2_sec_test.go           — 新建：覆盖 AC1–AC11 的并发竞态、待批撤权、三类崩溃窗口、租约接管阻断旧持有者与故障注入集成测试
├── assembly/
│   ├── assembler.go             — 修改：保持默认兼容，为 AssemblerOptions 预留可选 PolicyEngine 挂接位
│   └── assembler_test.go        — 修改：补充启用 PolicyEngine 的合法组装与权限缺口拒绝测试
└── docs/gate2/g2-sec/
    ├── spec.md                  — 已审阅通过
    └── plan.md                  — 本文档
```

---

## 技术决策

| 决策点 | 选择 | 理由 |
|---|---|---|
| 包边界与 `EffectivePolicy` 兼容性 | 新增独立 `security/` 包，并在 `runtime/` 使用类型别名 `type EffectivePolicy = security.EffectivePolicy` | 严格维持 `registry ← security ← runtime ← assembly` 无环依赖图，确保安全策略引擎不依赖 `ModelProvider`；类型别名让现有 `runtime` / `assembly` / `bench` / `cmd` 调用点 100% 免改编译通过。 |
| 冻结注册表哈希保护与权限约束精简 | `registry` 仅在 `SecurityManifest` 增加带 `omitempty` 的 `DataClassification`，在 `ToolExecutionContext` 增加 `HolderID`/`FencingToken`，在 `ToolOutput` 增加 `TaintLabels`；**不引入**泛型的 `PermissionGrant.Constraints map[string]any` | `registry.computeSnapshotHash` 对 `[]ComponentDescriptor` 做 JSON 序列化求 SHA-256，`omitempty` 保证 Gate 1 30 工具快照哈希 `reg-b8218308dfcd9b95` 零变化；按 YAGNI 原则不引入缺乏强类型求交语义的泛型 `map[string]any`，现有 `(Domain, Action, ScopePrefixes)` 已完整覆盖 spec 六维范围约束。 |
| 策略引擎零信任校验可替换收敛策略 | `PolicyEngine.DeriveInitial` 对 `ConvergenceStrategy.Converge` 返回结果执行独立的上限子集校验（`IsScopeSubset(direct, ceiling)`）与必需权限覆盖校验 | `ConvergenceStrategy` 是外部可替换扩展点，TCB 绝不假设扩展实现无缺陷；独立硬校验可 Fail-Closed 阻断任何越权或误裁的策略实现。 |
| 检查点单提交点与崩溃安全跨进程互斥 | 历史快照 `seq-<N>.json` 写入后永不原地修改，先 `Sync` 新快照再原子 `Rename` 替换 `head.json`，失效以 `seq < head.LatestSeq` 为准；文件存储采用「进程内按目录共享锁表 + 随进程退出由 OS 内核自动释放的平台文件锁（Windows `LockFileEx` / Unix `Flock`）」 | 彻底消除先标旧快照失效导致砖化的隐患与 `EnvelopeDigest` 冲突；且避免 `O_CREATE\|O_EXCL` 在进程强杀后残留死锁文件阻断租约接管，同时保持零外部依赖。 |
| 审批票据消费、扣账与派发共同提交点 | 持久化模式以 `SaveWithFence` 发布新 `head.json`（一次性写入 `ConsumedTicketIDs` + `RemainingToolQuota-1` + `PendingIntent`）为唯一共同提交点；纯内存模式以固定锁序单临界区为共同提交点 | 防止崩溃造成票据状态、配额计数与检查点记录分裂，杜绝恢复后旧票据二次消费或重复扣账。 |
| 租约接管后阻止旧持有者与未决意图可重试证据边界 | 组合四重保障：(1) `SaveWithFence` 阻断旧持有者回写；(2) 提交点前卡顿由 `PEP` + `VerifyFence`/`SaveWithFence` 阻断派发（执行 0 次）；(3) 提交点后卡顿由 `PendingIntent` 强制新持有者转 `UNCERTAIN_SIDE_EFFECT` 杜绝自动重放，且严格区分 `NOT_OBSERVED`（严禁重试）与 `CONFIRMED_NOT_EXECUTED_FENCED`（须附 `FenceEvidence` 证明原调用已永久失活方可重试）；(4) `ToolExecutionContext` 透传 `(HolderID, FencingToken)`，支持围栏的受控执行器须在受理时对照权威租约状态实时核验（而非仅靠本地最大令牌缓存） | 在单机、零外部依赖、存储锁不跨慢 I/O 的前提下，彻底消除“人工只查到当前无记录就放行重试、随后旧持有者唤醒导致双写”的经典隐患，并准确划分受控夹具与黑盒外部工具各自的验收边界。 |
| 不相交资源范围求交防提权不变量 | `IntersectScopes` 在同一 `(Domain, Action)` 下遇到两个非空且互不相交的 `ScopePrefixes` 时，**直接删除整条 grant**（严禁留空 `ScopePrefixes`） | 现有模型以空 `ScopePrefixes` 表示“不限范围”，空交集若保留为 `[]` 将把零权限误放大为全范围权限；此不变量纳入 `security_test.go` 强制单测。 |
| 首次签发与恢复期部分撤权语义分离 | `PolicyEngine` 拆分为 `DeriveInitial`（缺失权限硬拒绝，绝不入审批）与 `TightenOnResume`（对原策略与最新三方上限做原地交集裁剪，版本号递增） | 精准落实 F1 要求：防止首次组装通过审批绕过授权上限，同时允许恢复期仅收回部分权限时实例继续合法只读操作并由 PEP 拦截已撤权限。 |
| 策略内容摘要与签发版本号分离 | `ContentDigest` 仅哈希规范化排序的权限与规则载荷（不含 `PolicyVersion`/时间/ID）；`PolicyVersion` 随每次签发/收紧单调递增 | 同时满足确定性重放一致性（N2）与防止旧版本策略回滚覆盖新收紧策略的审计追溯要求（F1）。 |
| 非幂等外部写防重放与到期暴露顺序 | 严格执行“原子提交 → `SaveWithFence` 预写意图落盘 → 调用外部执行器 → 清除意图”；恢复时先检 `PendingIntent` 暴露 `UNCERTAIN_SIDE_EFFECT`，再做 `deadline` 收口 | 覆写三类崩溃窗口（AC9.1–AC9.3），并在任务已到期但存在未决意图时严禁静默丢弃或重放（AC9.4），确保核实记录完整且核实后不再派发。 |
| 锁顺序与并发安全 | 固定全局单向加锁顺序 `Instance → ApprovalCoordinator → PEP → CheckpointStore → AuditSink` | 在并发提交重复批准（AC5）、并发恢复同一检查点（AC8.3）及同时读取审计快照时消除死锁与数据竞争，确保 `go test -race` 稳定通过。 |
| 确定性时间与故障注入设计 | 引入 `Clock` 接口与可选 `RuntimeFaultHooks`（生产默认 `nil`，零开销） | 使票据超时、任务到期、租约过期接管、旧持有者唤醒拦截、三类崩溃窗口及审计写入故障均可 100% 确定性复现，无 `time.Sleep` 偶发抖动。 |
| `A1` 与 `A2` 单变量对照隔离 | `PEP` 不可关闭且 `ToxicRuleSet`、`TaintRuleSet`、`AuditSink` 固定共享，仅替换 `ConvergenceStrategy`（`wide_baseline` vs `minimal_privilege`） | 严格满足 F9 与 AC11，保证后续 `G2-Eval` 对比权限暴露面、误拒与审批频次时无混淆变量，同时允许两组在相同任务触发条件下审批次数相同或不同。 |
| 持久化零外部依赖实现 | `FileCheckpointStore` 与 `FileAuditSink` 基于 Go 标准库实现（临时文件 + `Sync` + 原子 `Rename`；JSONL 追加 + `Sync`） | 延续项目 Go 1.22 零外部依赖约束，跨 Windows/Linux 稳定运行，且未启用检查点时零额外磁盘 I/O（N4）。 |
