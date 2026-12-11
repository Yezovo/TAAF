# Gate 2 自适应记忆（G2-Mem）Plan

## 架构概览

Gate 2 第三阶段（`G2-Mem`）在严格遵守 Go 1.22 零第三方外部依赖、不修改 Gate 1 冻结 30 工具注册表快照（`reg-b8218308dfcd9b95`）与冻结静态专家映射哈希、且不破坏 `G2-Sec` 与 `G2-Orch` 既有行为的前提下，将**业务记忆**（无业务记忆 / 内存工作记忆 / 持久化事实记忆）、**上下文记忆预算与跨重启版本化记忆产物**，以及**模型档位能力矩阵硬过滤与出站绑定**纳入统一运行时与主代理编排体系。

整体新增独立无环核心包 `memory/`，并向 `security/`、`runtime/`、`assembly/` 与 `orchestrator/` 做最小增量扩展：

1. **安全域与规则扩展（`security/`）**：新增独立记忆权限域 `DomainMemory = "memory"` 及 6 个可独立撤销的动作常量（`working_read`、`working_write`、`persistent_read`、`persistent_write`、`persistent_delete`、`persistent_purge`）；新增键前缀规范化与撤权差集计算（`DiffRevokedMemoryGrants`），并在 `DefaultTaintRules` 中增补「带污点写入持久化事实默认触发人工审批」规则。
2. **自适应记忆核心包（`memory/`，新建）**：仅依赖 `registry/`、`security/` 与 Go 标准库（通过结构化匹配的 `Clock` 与 `AtomicCommitGuard` 回调解耦，与 `runtime/` 完全无环）：
   - **策略匹配层**：`AdaptiveMemoryMatcher`（Full 自适应组，默认关闭持久化、按抽象需求确定性选择 `NONE`/`WORKING`/`PERSISTENT`）、`SelectExplicit` 与 `FixedPersistentMatcher`（A3 对照组）；
   - **易失内存工作记忆**：`WorkingMemoryStore`（按 `RootRunID` 硬隔离、进程内挂起存活、`StopAccess()` 与 `Purge()` 两阶段分离、每进程随机 `ProcessSessionNonce` 支撑跨重启失效检测，并管理仅存内存的工作记忆卸载产物 `wmart-*`）；
   - **零依赖事务型持久化事实、共享权威授权与记忆产物存储**：`PersistentFactStore` 接口与 `LocalFileFactStore` 实现（按 `(PrincipalID, CanonicalWorkspace)` 分目录隔离，每次发布分配独立 `PublishID` 的不可变快照 `state-<StateSeq>-<PublishID>.json` + 预写同步暂存指针 `.head.tmp-<PublishID>` + 单次原子 `os.Rename` 切换 `head.json{StateSeq, StateFile, StateSHA256}` + OS 核文件锁 `scopeLock`）。支持：
     - **跨进程共享三方权威授权状态**：在 `<scope>/state-<StateSeq>-<PublishID>.json` 中分分量持久化 `ScopeAuthorityState`（独立保存 `ParentMemory`、`UserMemory`、`SystemMemory`、`AuthoritySeq` 与交集 `EffectiveMemory`）及追加式 `RevocationEvents`；任何进程通过真实授权入口更新任一分量时在 `L3 scopeLock → L4 auth.mu.Lock` 内基于磁盘最新三方状态**仅替换指定分量**（或按 `ExpectedAuthoritySeq` 拒绝过时 CAS 更新）并重算交集，确保旧进程更新无关授权分量绝不复活其他进程已撤销的权限；其他独立进程的所有事实读取、自动召回、产物复验与持久变更均在 `L3 scopeLock → L4 auth.RLock` 内校验 `localEffectiveAuth ∩ persistedScopeAuthorityState`；
     - **两步暂存指针 + 嵌套权威锁原子发布与发布点 TTL/权威截止复验**：候选快照 `state-<NextSeq>-<PublishID>.json` 与暂存指针 `.head.tmp-<PublishID>` 均先完成落盘与 `Sync()`，随后才进入 `AtomicCommitGuard` 同时持有 `L3 scopeLock`、`L4 auth.RLock`、`L5 runLock` 与 `L5 parentCancelLock`，从权威任务记录读取 `authTaskDeadline`，并在最终单次原子 `os.Rename(.head.tmp-<PublishID>, head.json)` 前用可控时钟复验授权、围栏、父取消、`authTaskDeadline` 及请求与依赖事实的固定绝对过期时间，消除临时文件写盘/同步期间的越界窗口；预写提交失败后在 `L3` 内确认 `head.json` 未引用该候选文件后立即清理孤儿快照与暂存指针，并以全新 `PublishID` 发布中止快照；
     - **五阶段持久未决变更、实际载荷重算绑定、执行段独占推进与证据核实协议**：登记期将 `InitiatedAtSeq` 与绝对 `ExpiresAt` 共同固化纳入 `MemoryMutationBinding` 并计算权威 `PayloadDigest`；持久化 `PendingMutations`（含 `OperationID`、`BindingDigest`、`PayloadDigest`、`Key`/`InitiatedAtSeq`/`CutoffSeq`、`ExpiresAt`、`RunID`、`TraceID`、`AuditEventID`）、仅返给成功登记调用方的不外泄 `ExecutionToken`、`CommittedOps` 与 `AbortedOps`；阶段 2 仅持有原 `ExecutionToken` 的执行段可推进，且**由存储入口按实际提交参数（含 `InitiatedAtSeq`）重算 `PayloadDigest` 与登记值比对**（改任一提交字段均零发布）；同 `OperationID` 重提/恢复必须走查态并在未确认时继续冻结；权威核实 `CONFIRM_COMMITTED` 仅接受绑定 `(OperationID, BindingDigest)` 的磁盘 `CommittedOps` 权威记录；
     - **防重放与迟到清库保护**：`CommittedOps[OperationID]` + `AbortedOps[OperationID]` 防重放，`PurgeScope(CutoffSeq)` 仅清理 `UpdatedMutationSeq <= CutoffSeq` 的旧事实、完整保留发起后新增事实；
     - **原子快照读与跨重启 `memart-*` 动作过滤复验**：`ReadFactWithProof` / `QueryFactsWithProof` 在 `L3 → L4 → L6` 下逐键鉴权、先审后返，并原子产出 `(Fact, ReadRevocationSeq)` 绑定至 `memart-*`；`ReadMemoryArtifact` 复验历史 `RevocationEvents` 时**严格按动作过滤（仅匹配 `persistent_read` 或整域撤权）**，仅撤写权时旧引用仍可读，撤读权后重授则永久失效；
   - **上下文记忆预算裁剪与模型档位过滤**：`MemoryContextPruner`（联合模型实际窗口、单次记忆注入上限与任务剩余预算三项约束执行确定性裁剪与大对象卸载，并返回工作记忆来源追踪元数据）与 `ModelTierSelector`（能力矩阵硬过滤与淘汰依据追踪）。
3. **通用运行时扩展（`runtime/`）**：
   - **`CheckpointStore` 围栏包裹接口**：`FencedCommitExecutor.WithVerifiedFence(ctx, runID, holderID, token, fn)` 在连续持有 `runLock(runID)` 与 `parentCancelLock(parentRunID)` 期间校验租约与父取消并执行 `fn()`；
   - **`AuthorityProvider` 锁包裹与跨进程撤权同步**：`MutableAuthorityProvider` 实现 `LockedAuthorityExecutor.WithLockedAuthority` 及 `RegisterRevocationSyncer`，使所有真实三方授权更新在 `L3 scopeLock → L4 auth.mu.Lock` 下原子持久化 `ScopeAuthorityState` 与 `RevocationEvents`；
   - **三入口统一工作记忆追踪与全出口/全审计脱敏**：显式 `sys.mem.working_read`、自动上下文注入（`MemoryContextInjector`）与 `wmart-*` 产物取回三条入口共用 `WorkingMemoryCheckpointGuard.RecordIngress`；`buildCheckpointLocked` 对全部 6 类检查点字段执行统一脱敏投影；新增 `WorkingMemoryRedactingAuditSink` 在每次 `AuditSink.Append` 前对全部审计入口执行同一去正文投影；
   - **启动与恢复共用的内核原语权威查找**：`SecurityKernelConfig.KernelPrimitives` 为 `sys.mem.*` 提供与冻结 30 工具池物理隔离、启动与检查点恢复共用的权威描述符与处理器查找路径；
   - **出站模型档位真绑定**：`ModelProviderCatalog` + `SecurityKernelConfig.ModelProviderSelector` 在每次 `provider.Invoke` 前解析并绑定实际出站 `ModelProvider` 与 `callParams.ModelID`。
4. **动态组装与主代理编排扩展（`assembly/`、`orchestrator/`）**：
   - `assembly.Assembler` 接入 `ModelProviderCatalog` 在组装期硬过滤并绑定组装/执行模型，记录 `AssemblyDecisionTrace.ModelSelection`；
   - `orchestrator` 管理会话记忆模式匹配（`ModeNone` 零实例化/零 I/O）、工作记忆两阶段停止/滞留退出后清理、子任务默认无记忆权限与显式 `MemoryGrant` 恢复期重收窄、独立 `sys.mem.*` 原语装配、`sys.orch.read_artifact` 对 `art-*`/`wmart-*`/`memart-*` 统一路由，以及权威未决记忆变更核实入口 `ResolvePendingMemoryMutation`。

```mermaid
flowchart LR
    REG["registry/ (现有只读契约, 冻结哈希不变)"]
    SEC["security/ (新增 DomainMemory + 6动作 + 撤权差集 + 污点写持久化规则)"]
    MEM["memory/ (新增: Matcher + WorkingStore + LocalFileFactStore[ScopeAuthorityState/PendingMutations] + Pruner + ModelTierSelector)"]
    RT["runtime/ (WithVerifiedFence + LockedAuthority/跨进程同步 + 三入口WorkingGuard + 审计脱敏包装 + KernelPrimitives + ModelProviderSelector)"]
    ASM["assembly/ (ModelProviderCatalog 组装/执行档位绑定 + 记忆窗口预检)"]
    ORCH["orchestrator/ (会话记忆生命周期 + sys.mem.* 装配 + 产物统一路由 + 权威未决核实入口)"]

    SEC --> REG
    MEM --> REG
    MEM --> SEC
    RT --> REG
    RT --> SEC
    RT --> MEM
    ASM --> REG
    ASM --> SEC
    ASM --> MEM
    ASM --> RT
    ORCH --> REG
    ORCH --> SEC
    ORCH --> MEM
    ORCH --> RT
    ORCH --> ASM
```

### Spec 需求覆盖映射

| Spec 需求 | 归属模块 | 关键实现机制 |
|---|---|---|
| `F1` 三种模式、模式启用与操作授权分离 | `memory/matcher.go`, `orchestrator/memory_session.go`, `runtime/pep.go` | `MemoryMode`（`NONE`/`WORKING`/`PERSISTENT`）+ `AllowPersistentMemory` 默认 `false`；`NONE` 不构造/不触碰任何存储（零存储 I/O、四项零计数）；`PERSISTENT` 同时提供独立 `WorkingMemoryStore` |
| `F2` 作用域硬隔离、工作记忆全出口不落盘与生命周期 | `memory/working_store.go`, `memory/scope.go`, `runtime/working_guard.go`, `orchestrator/cancel.go` | `WorkingMemoryStore` 按 `RootRunID` 隔离，父取消立即 `StopAccess()`，最后滞留执行器退出后 `Purge()`；显式读取、自动注入、`wmart-*` 三入口共用 `WorkingMemoryCheckpointGuard` 覆盖检查点 6 出口与 `WorkingMemoryRedactingAuditSink` 全审计入口 |
| `F3` 独立记忆权限域、最小委派、恢复重收窄与并发冲突 | `security/permission.go`, `runtime/pep.go`, `runtime/recovery.go`, `memory/fact_store.go` | `DomainMemory` + 6 动作；`KernelPrimitives` 统一承接启动与恢复期 `sys.mem.*` 查找；子任务默认无记忆权限，显式 `MemoryGrant` 在恢复期按最新授权重收窄；同键并发写 CAS 序列化 |
| `F4` 结构化准入、审批精确绑定、单锁原子发布与跨任务污点 | `memory/fact_store.go`, `runtime/checkpoint_store.go`, `runtime/authority.go`, `runtime/managed_loop.go` | 强制 `StructuredFact`；召回统一标 `TrustUntrustedData`；带污点写绑定 `MemoryMutationBinding`；含任一必要内存来源的混合载荷重启零写入；`AtomicCommitGuard` 在 `L3→L4→L5` 连续持锁下发布 `head.json` |
| `F5` 跨进程按动作真实撤权、删除、迟到清库护新事实与 TTL | `runtime/authority.go`, `memory/fact_store.go`, `security/permission.go` | 真实授权更新在 `L3→L4` 原子更新磁盘 `ScopeAuthorityState` 与 `RevocationEvents`；进程 B 在 `L3→L4` 校验 `localChain ∩ ScopeAuthorityState`（A 撤权后 B 读写均 0）；`PurgeScope(CutoffSeq)` 保护发起后新增事实；`Tombstone` + `CommittedOps`/`AbortedOps` 防复活与防重放 |
| `F6` 三项上下文预算、跨重启版本化产物与模型档位真绑定 | `memory/context_pruner.go`, `memory/artifact_store.go`, `memory/model_tier.go`, `runtime/model_catalog.go`, `assembly/assembler.go` | `ReadFactWithProof` / `QueryFactsWithProof` 在 `L3→L4→L6` 下逐键鉴权+先审后返，原子产出 `(Fact, ReadRevocationSeq)` 绑定至 `memart-*`；`ReadMemoryArtifact` 逐一复验多来源与持久 `RevocationEvents`（未撤权对照重启可读，撤读权实验组重授后仍永久失效）；`ModelProviderCatalog` 真正绑定出站 `ModelProvider` |
| `F7` 全链路审计、读审计阻断与五阶段跨任务未决变更协议 | `memory/fact_store.go`, `orchestrator/memory_primitives.go`, `orchestrator/memory_session.go`, `runtime/recovery.go` | 全链路记忆事件经脱敏包装写入不可变审计；读路径审计失败返回 0 字节；五阶段 `PendingMutations`（登记意图审计 → 持久未决记录 → 原子发布/提交前自动中止/未确认冻结 → 权威入口凭证据 `ResolvePendingMutation` 解冻）覆盖跨任务、重开存储与同 ID 重提 |

---

## 核心数据结构与接口

### 1. 安全域与撤权差集扩展（`security/permission.go`、`security/taint.go`）

```go
package security

const (
	DomainMemory = "memory"

	ActionMemoryWorkingRead     = "working_read"
	ActionMemoryWorkingWrite    = "working_write"
	ActionMemoryPersistentRead  = "persistent_read"
	ActionMemoryPersistentWrite = "persistent_write"
	ActionMemoryPersistentDel   = "persistent_delete"
	ActionMemoryPersistentPurge = "persistent_purge"
)

type MemoryRevocationDiff struct {
	Action               string   `json:"action"`
	WholeScope           bool     `json:"whole_scope,omitempty"`
	RevokedPrefixes      []string `json:"revoked_prefixes,omitempty"`
	UnrestrictedNarrowed bool     `json:"unrestricted_narrowed,omitempty"`
	RetainedPrefixes     []string `json:"retained_prefixes,omitempty"`
}

func DiffRevokedMemoryGrants(oldEff, newEff registry.AuthorizationScope) []MemoryRevocationDiff
func FilterMemoryScope(scope registry.AuthorizationScope) registry.AuthorizationScope
func ScopeAllowsMemoryAction(scope registry.AuthorizationScope, action, key string) bool
```

### 2. 记忆模式、作用域、事实、工作记忆入站来源与审批绑定（`memory/types.go`）

```go
package memory

type Clock interface {
	Now() time.Time
}

type MemoryMode string

const (
	ModeNone       MemoryMode = "NONE"
	ModeWorking    MemoryMode = "WORKING"
	ModePersistent MemoryMode = "PERSISTENT"
)

type ModeSelectionPolicy string

const (
	SelectAdaptive        ModeSelectionPolicy = "ADAPTIVE"
	SelectExplicit        ModeSelectionPolicy = "EXPLICIT"
	SelectFixedPersistent ModeSelectionPolicy = "FIXED_PERSISTENT" // G2-Eval A3 control
)

type MemoryRequirements struct {
	NeedsInTaskScratchpad bool          `json:"needs_in_task_scratchpad,omitempty"`
	NeedsSubtaskSharing   bool          `json:"needs_subtask_sharing,omitempty"`
	NeedsCrossTaskFacts   bool          `json:"needs_cross_task_facts,omitempty"`
	RequestedTTL          time.Duration `json:"requested_ttl,omitempty"`
	Justification         string        `json:"justification,omitempty"`
}

type MemoryMatchRequest struct {
	Policy                ModeSelectionPolicy `json:"policy"`
	ExplicitMode          MemoryMode          `json:"explicit_mode,omitempty"`
	AllowPersistentMemory bool                `json:"allow_persistent_memory"` // default false
	Requirements          MemoryRequirements  `json:"requirements"`
}

type MemoryMatchDecision struct {
	SelectedMode        MemoryMode `json:"selected_mode"`
	WorkingEnabled      bool       `json:"working_enabled"`
	PersistentEnabled   bool       `json:"persistent_enabled"`
	BackendClass        string     `json:"backend_class"` // "none" | "in_memory_working" | "local_file_transactional"
	Reason              string     `json:"reason"`
	DowngradedFromCross bool       `json:"downgraded_from_cross,omitempty"`
}

type PersistentScope struct {
	PrincipalID        string `json:"principal_id"`
	RawWorkspaceDir    string `json:"raw_workspace_dir,omitempty"`
	CanonicalWorkspace string `json:"canonical_workspace"`
	ScopeKey           string `json:"scope_key"` // sha256(principal + "\x00" + canonicalWorkspace)
}

type StructuredFact struct {
	Key                string              `json:"key"`
	Value              map[string]any      `json:"value"`
	Version            int64               `json:"version"`
	ScopeEpoch         int64               `json:"scope_epoch"`
	CreatedMutationSeq uint64              `json:"created_mutation_seq"`
	UpdatedMutationSeq uint64              `json:"updated_mutation_seq"`
	SourceTaskID       string              `json:"source_task_id"`
	SourceRunID        string              `json:"source_run_id"`
	SourceTraceID      string              `json:"source_trace_id"`
	CreatedAt          time.Time           `json:"created_at"`
	UpdatedAt          time.Time           `json:"updated_at"`
	ExpiresAt          *time.Time          `json:"expires_at,omitempty"`
	SourceTaint        security.TaintState `json:"source_taint"`
	ContentSHA256      string              `json:"content_sha256"`
}

type FactReadSnapshot struct {
	Fact              StructuredFact `json:"fact"`
	ReadRevocationSeq uint64         `json:"read_revocation_seq"`
}

// WorkingMemoryIngress is emitted by ALL three working-memory ingresses:
// (1) explicit sys.mem.working_read, (2) MemoryContextInjector auto-injection, (3) wmart-* artifact read.
// Consumed directly by runtime.WorkingMemoryCheckpointGuard (never persisted to disk, P1-2).
type WorkingMemoryIngress struct {
	Channel           string   `json:"channel"` // "working_read" | "auto_inject" | "working_artifact"
	WorkingKey        string   `json:"working_key"`
	WorkingVersion    int64    `json:"working_version"`
	ContentSHA256     string   `json:"content_sha256"`
	ProcessNonce      string   `json:"process_nonce"`
	PlaintextLiterals []string `json:"-"` // in-memory only, never serialized!
}

type WorkingMemorySourceRef struct {
	FieldName     string `json:"field_name"`
	WorkingKey    string `json:"working_key"`
	WorkingVer    int64  `json:"working_version"`
	ContentSHA256 string `json:"content_sha256"`
	ProcessNonce  string `json:"process_nonce"`
}

// MutationPayloadBinding captures the exact store-verifiable mutation parameters.
// Both InitiatedAtSeq (anti-resurrection barrier) and absolute ExpiresAt MUST be fixed at initiation/registration
// time and included in PayloadDigest(). Phase 2 ALWAYS recomputes PayloadDigest() from the actual request fields
// instead of trusting caller-supplied digests.
type MutationPayloadBinding struct {
	ScopeKey        string     `json:"scope_key"`
	Action          string     `json:"action"` // persistent_write | persistent_delete | persistent_purge
	OperationID     string     `json:"operation_id"`
	Key             string     `json:"key,omitempty"`
	ContentSHA256   string     `json:"content_sha256,omitempty"` // canonical JSON SHA-256 of Value (write only)
	ExpectedVersion *int64     `json:"expected_version,omitempty"`
	ExpectedEpoch   *int64     `json:"expected_epoch,omitempty"`
	InitiatedAtSeq  uint64     `json:"initiated_at_seq,omitempty"` // fixed at initiation/registration; blocks stale-write resurrection tampering
	PurgeCutoffSeq  *uint64    `json:"purge_cutoff_seq,omitempty"`
	ExpiresAt       *time.Time `json:"expires_at,omitempty"` // fixed UTC absolute expiry bound at registration
}

func (p MutationPayloadBinding) PayloadDigest() string

type MemoryMutationBinding struct {
	ScopeKey        string                   `json:"scope_key"`
	Action          string                   `json:"action"` // persistent_write | persistent_delete | persistent_purge
	Key             string                   `json:"key,omitempty"`
	ContentSHA256   string                   `json:"content_sha256,omitempty"`
	ExpectedVersion *int64                   `json:"expected_version,omitempty"`
	ExpectedEpoch   *int64                   `json:"expected_epoch,omitempty"`
	InitiatedAtSeq  uint64                   `json:"initiated_at_seq,omitempty"` // fixed at initiation/registration
	PurgeCutoffSeq  *uint64                  `json:"purge_cutoff_seq,omitempty"`
	ExpiresAt       *time.Time               `json:"expires_at,omitempty"` // fixed UTC absolute expiry bound at registration
	WorkingSources  []WorkingMemorySourceRef `json:"working_sources,omitempty"`
	OperationID     string                   `json:"operation_id"`
}

// PayloadBinding projects the store-verifiable core fields and recomputes PayloadDigest().
func (b MemoryMutationBinding) PayloadBinding() MutationPayloadBinding
// BindingDigest returns the canonical SHA-256 hex digest of the full MemoryMutationBinding (including WorkingSources, InitiatedAtSeq & ExpiresAt).
func (b MemoryMutationBinding) BindingDigest() string
```

### 3. 跨进程共享权威授权、五阶段未决变更与持久化存储接口（`memory/fact_store.go`）

```go
// AuthorityComponent identifies which single component of the 3-way authority chain is being updated.
type AuthorityComponent string

const (
	AuthorityComponentParent AuthorityComponent = "parent"
	AuthorityComponentUser   AuthorityComponent = "user"
	AuthorityComponentSystem AuthorityComponent = "system"
)

// ScopeAuthorityState is persisted inside <scope>/state-<N>.json under L3 scopeLock so ALL processes
// share ONE authoritative 3-way DomainMemory state. Updating one component merges against the latest
// persisted other two components so a stale process can NEVER resurrect a revoked permission (P1-1).
type ScopeAuthorityState struct {
	Initialized     bool                        `json:"initialized"`
	AuthoritySeq    uint64                      `json:"authority_seq"`
	ParentMemory    registry.AuthorizationScope `json:"parent_memory"`
	UserMemory      registry.AuthorizationScope `json:"user_memory"`
	SystemMemory    registry.AuthorizationScope `json:"system_memory"`
	EffectiveMemory registry.AuthorizationScope `json:"effective_memory"` // Intersect(ParentMemory, UserMemory, SystemMemory)
	UpdatedAt       time.Time                   `json:"updated_at"`
}

// AuthoritySyncRequest updates ONLY the targeted component on top of the latest persisted 3-way state.
type AuthoritySyncRequest struct {
	Scope                PersistentScope
	Component            AuthorityComponent
	NewComponentMemory   registry.AuthorizationScope
	InitialParentMemory  registry.AuthorizationScope // used only when !ScopeAuthorityState.Initialized
	InitialUserMemory    registry.AuthorizationScope // used only when !ScopeAuthorityState.Initialized
	InitialSystemMemory  registry.AuthorizationScope // used only when !ScopeAuthorityState.Initialized
	ExpectedAuthoritySeq *uint64                     // optional strict CAS guard against stale authority seq
	Reason               string
	ApplyLocalAuthFn     func(updated ScopeAuthorityState) error // executes under L4 auth.mu.Lock to refresh local memory view
}

// ScopeHeadPointer is the sole authoritative pointer stored in <scope>/head.json.
// Each publish attempt allocates a unique PublishID -> state-<StateSeq>-<PublishID>.json and .head.tmp-<PublishID>.
// LocalFileFactStore loads authoritative state ONLY via head.json -> StateFile (verified by StateSHA256),
// never by directory filename scanning, preventing orphan snapshot collisions on pre-publish abort (P1-3).
type ScopeHeadPointer struct {
	StateSeq    uint64 `json:"state_seq"`
	StateFile   string `json:"state_file"`   // e.g. "state-5-9f3a...e1.json"
	StateSHA256 string `json:"state_sha256"` // integrity digest verified on load
}

// AtomicCommitGuard wraps the final head.json atomic rename (publishFn) inside ALL upstream authoritative
// locks (L4 authority read lock -> L5 checkpoint runLock -> L5 parentCancelLock) while L3 scopeLock is held.
// Both the candidate snapshot AND the staged temporary pointer file (.head.tmp-<PublishID>) are written and
// Sync()'d BEFORE entering CommitGuard. CommitGuard supplies the authoritative task/run deadline (authTaskDeadline,
// read strictly from the authoritative session/run record & ctx.Deadline, NEVER from a mutable request field)
// into publishFn, where only final clock re-check + single os.Rename execute.
type AtomicCommitGuard func(ctx context.Context, persistedAuth ScopeAuthorityState, publishFn func(authTaskDeadline *time.Time) error) error

// KeyReadAuthorizer executes inside L3 scopeLock -> L4 auth.RLock for each candidate key,
// enforcing localChain ∩ persistedAuth before any fact content leaves the store (P1-1).
type KeyReadAuthorizer func(ctx context.Context, key string, persistedAuth ScopeAuthorityState) error

// ReadAuditFunc executes inside L3 scopeLock -> L6 AuditSink BEFORE returning content to caller;
// returning an error blocks content release fail-closed (0 bytes returned, Spec F7).
type ReadAuditFunc func(ctx context.Context, keys []string, taint security.TaintState, allowed bool, reason string) error

type FactReadRequest struct {
	Scope        PersistentScope
	Key          string
	AuthorizeKey KeyReadAuthorizer
	AuditRead    ReadAuditFunc
}

type FactQueryRequest struct {
	Scope        PersistentScope
	KeyPrefix    string
	Limit        int
	AuthorizeKey KeyReadAuthorizer
	AuditRead    ReadAuditFunc
}

// PendingMutationRecord is durably persisted inside scope state BEFORE phase-2 commit.
// Blocks conflicting mutations from ANY other root task/reopened store AND freezes same-OperationID retries.
type PendingMutationRecord struct {
	OperationID    string     `json:"operation_id"`
	BindingDigest  string     `json:"binding_digest"` // full MemoryMutationBinding digest
	PayloadDigest  string     `json:"payload_digest"` // authoritative store-verified MutationPayloadBinding.PayloadDigest()
	Action         string     `json:"action"`         // persistent_write | persistent_delete | persistent_purge
	Key            string     `json:"key,omitempty"`  // non-empty for write/delete; empty for scope_purge
	InitiatedAtSeq uint64     `json:"initiated_at_seq,omitempty"` // fixed at initiation/registration; verified in Phase 2
	CutoffSeq      uint64     `json:"cutoff_seq,omitempty"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"` // fixed UTC absolute expiry bound at registration
	RunID          string     `json:"run_id"`
	TraceID        string     `json:"trace_id"`
	AuditEventID   string     `json:"audit_event_id"` // retrievable MEM_MUTATION_INTENT audit event ID
	CreatedAt      time.Time  `json:"created_at"`
}

type PendingMutationResolutionKind string

const (
	ResolutionConfirmCommitted PendingMutationResolutionKind = "CONFIRM_COMMITTED"
	ResolutionAbortNotApplied  PendingMutationResolutionKind = "ABORT_NOT_APPLIED"
)

// PendingMutationToken is returned ONLY to the original caller whose BeginPendingMutation newly registered
// PendingMutations[OperationID]. Never returned by InspectOperation or ListPendingMutations, ensuring ONLY
// the original execution segment can advance Phase 2 publication (P1-2).
type PendingMutationToken struct {
	OperationID    string
	BindingDigest  string
	ExecutionToken string
}

// PendingMutationResolution carries mandatory verifiable evidence to unfreeze a PendingMutationRecord (P1-2).
// NOTE: ExpectedFactSHA is deliberately NOT accepted — CONFIRM_COMMITTED ONLY accepts an authoritative
// CommittedOps[OperationID] record matching (OperationID, BindingDigest).
type PendingMutationResolution struct {
	OperationID       string                        `json:"operation_id"`
	BindingDigest     string                        `json:"binding_digest"`
	Kind              PendingMutationResolutionKind `json:"kind"`
	VerifiedBy        string                        `json:"verified_by"`
	FenceEvidence     string                        `json:"fence_evidence,omitempty"`       // explicit evidence for ABORT_NOT_APPLIED
	VerifyFenceDeadFn func(ctx context.Context) error // authoritative L5 check proving original run is terminal/cancelled/fenced-out
	AuditResolveFn    func(ctx context.Context, outcome MutationOutcome) error // fail-closed audit before releasing lock
}

type FactWriteRequest struct {
	Scope              PersistentScope
	OperationID        string
	BindingDigest      string // MUST match PendingMutations[OperationID].BindingDigest
	ExecutionToken     string // MUST match the unexposed ExecutionToken minted by BeginPendingMutation
	Key                string
	Value              map[string]any
	ExpectedVersion    *int64
	ExpectedEpoch      *int64
	InitiatedAtSeq     uint64     // fixed at initiation/registration; MUST match PendingMutations[opID].InitiatedAtSeq & recomputed PayloadDigest
	EffectiveExpiresAt *time.Time // fixed UTC absolute expiry bound at registration; verified by recomputed PayloadDigest
	SourceTaskID       string
	SourceRunID        string
	SourceTraceID      string
	SourceTaint        security.TaintState
	CommitGuard        AtomicCommitGuard // supplies authoritative task deadline from session/run record (never from mutable request field)
}

type FactDeleteRequest struct {
	Scope           PersistentScope
	OperationID     string
	BindingDigest   string
	ExecutionToken  string // MUST match ExecutionToken minted by BeginPendingMutation
	Key             string
	ExpectedVersion *int64
	InitiatedAtSeq  uint64            // fixed at initiation/registration; MUST match PendingMutations[opID].InitiatedAtSeq & recomputed PayloadDigest
	CommitGuard     AtomicCommitGuard // supplies authoritative task deadline from session/run record
}

type ScopePurgeRequest struct {
	Scope          PersistentScope
	OperationID    string
	BindingDigest  string
	ExecutionToken string            // MUST match ExecutionToken minted by BeginPendingMutation
	CutoffSeq      uint64            // verified by recomputed PayloadDigest
	CommitGuard    AtomicCommitGuard // supplies authoritative task deadline from session/run record
}

type PersistentFactStore interface {
	IsDurable() bool
	CurrentStateMeta(ctx context.Context, scope PersistentScope) (mutationSeq uint64, scopeEpoch int64, readRevSeq uint64, authState ScopeAuthorityState, err error)

	// Proof-carrying reads enforcing L3 scopeLock -> L4 auth.RLock (localChain ∩ ScopeAuthorityState) -> L6 AuditRead.
	ReadFactWithProof(ctx context.Context, req FactReadRequest) (FactReadSnapshot, bool, error)
	QueryFactsWithProof(ctx context.Context, req FactQueryRequest) ([]FactReadSnapshot, uint64, error)

	// Phase 1: Register durable PendingMutationRecord under L3 -> L4 -> L5 after MEM_MUTATION_INTENT audit.
	// Returns PendingMutationToken ONLY to the original registering segment; same-ID retry receives MEM_MUTATION_UNCERTAIN (P1-2).
	BeginPendingMutation(ctx context.Context, scope PersistentScope, rec PendingMutationRecord, guard AtomicCommitGuard) (PendingMutationToken, error)

	// Phase 2: Atomic commit requiring valid ExecutionToken, wrapped by AtomicCommitGuard with boundary TTL/deadline re-check.
	WriteFact(ctx context.Context, req FactWriteRequest) (MutationOutcome, error)
	DeleteFact(ctx context.Context, req FactDeleteRequest) (MutationOutcome, error)
	PurgeScope(ctx context.Context, req ScopePurgeRequest) (MutationOutcome, error)

	// Phase 4/5: Inspection (never exposes ExecutionToken) & authoritative evidence-backed resolution.
	ListPendingMutations(ctx context.Context, scope PersistentScope) ([]PendingMutationRecord, error)
	InspectOperation(ctx context.Context, scope PersistentScope, operationID string) (MutationOutcome, *PendingMutationRecord, bool, error)
	ResolvePendingMutation(ctx context.Context, scope PersistentScope, res PendingMutationResolution) (MutationOutcome, error)

	// Cross-process component-level authority sync under L3 -> L4 (merges single component against latest persisted 3-way state, P1-1).
	SyncAuthorityUpdate(ctx context.Context, req AuthoritySyncRequest) ([]RevocationEvent, ScopeAuthorityState, error)

	// Durable persistent-fact-sourced artifact storage (Spec F6/AC6).
	PutMemoryArtifact(ctx context.Context, req MemoryArtifactPutRequest) (MemoryArtifactRecord, error)
	ReadMemoryArtifact(ctx context.Context, req MemoryArtifactReadRequest) ([]byte, MemoryArtifactRecord, error)
}
```

### 4. Runtime 围栏、跨进程撤权同步、三入口去正文与模型目录扩展（`runtime/`）

```go
package runtime

// FencedCommitExecutor (P1-1): continuously holds runLock(runID) and parentCancelLock(parentRunID) across fn().
type FencedCommitExecutor interface {
	WithVerifiedFence(ctx context.Context, runID, holderID string, fencingToken int64, fn func() error) error
}

// LockedAuthorityExecutor (P1-1): continuously holds authority read lock across fn(chain).
type LockedAuthorityExecutor interface {
	WithLockedAuthority(ctx context.Context, runID string, fn func(chain security.AuthorityChain) error) error
}

// WorkingMemoryRedactingAuditSink wraps any security.AuditSink and projects every AuditEvent
// through WorkingMemoryCheckpointGuard.ScrubAuditEvent BEFORE calling inner.Append (P1-2).
func NewWorkingMemoryRedactingAuditSink(inner security.AuditSink, guard *WorkingMemoryCheckpointGuard) security.AuditSink

// ModelProviderCatalog maps ModelID -> concrete ModelProvider and resolves tier requirements
// directly to the concrete outbound ModelProvider (P1-6).
type ModelProviderCatalog struct {
	selector  *memory.ModelTierSelector
	providers map[string]ModelProvider
}
```

`SecurityKernelConfig` 新增字段：
- `KernelPrimitives *registry.Registry`（`sys.mem.*` 启动与检查点恢复共用权威查找）
- `WorkingMemoryGuard *WorkingMemoryCheckpointGuard`（三入口统一追踪 + 全 6 检查点出口 + 全审计入口脱敏）
- `ModelProviderSelector func(ctx context.Context, tools []registry.ComponentDescriptor, jsonMode bool, requiredContext int) (ModelProvider, memory.ModelSelectionDecision, error)`
- `MemoryContextInjector func(ctx context.Context, modelMaxContext int, remainingTokens int, fixedOverheadTokens int) (injectedText string, taint security.TaintState, workingIngresses []memory.WorkingMemoryIngress, report memory.MemoryInjectionReport, reliable bool, err error)`（注意显式返回 `workingIngresses` 供内核登记，P1-2！）

---

## 模块设计

### 1. 跨进程共享三方权威授权与逐键鉴权/动作过滤复验（`memory/fact_store.go` + `runtime/authority.go`）
- **真实三方授权按分量合并同步（`MutableAuthorityProvider.RegisterScopeSync`，P1-1）**：
  - `ScopeAuthorityState` 在 `<scope>/state-<N>.json` 内**分别持久化**作用域级三方记忆授权分量（`ParentMemory`、`UserMemory`、`SystemMemory`）、单调递增 `AuthoritySeq` 及严格等于三者交集的 `EffectiveMemory`；子任务专用的 `scopedAuthProvider` 仅在进程内进一步收窄 `localChain`（执行 `localChain ∩ ScopeAuthorityState.EffectiveMemory`），绝不以子任务窄授权反向覆盖作用域级 `ScopeAuthorityState`；
  - 当任一进程通过作用域级权威入口调用 `SetUserGrant`（仅更新 `AuthorityComponentUser`）/ `SetParentDelegatable`（仅更新 `AuthorityComponentParent`）/ `SetSystemCeiling`（仅更新 `AuthorityComponentSystem`）时，若已绑定一个或多个 `(PersistentScope, PersistentFactStore)`：
    1. 按 `ScopeKey` 字典序获取每个作用域的 **L3 `scopeLock`**；
    2. 在 `SyncAuthorityUpdate` 回调内获取 **L4 `auth.mu.Lock`**；
    3. 从磁盘加载最新的 `state.AuthorityState`（若 `!Initialized`，以本次调用方初始三方记忆分量初始化）；若携带 `ExpectedAuthoritySeq` 且与磁盘 `AuthoritySeq` 不符，直接返回 `MEM_AUTHORITY_VERSION_CONFLICT` 拒绝过时更新；
    4. **仅替换 `req.Component` 对应的单一分量**，其余两个分量严格保留磁盘持久化最新值；例如进程 A 通过 `SetUserGrant` 撤销 `persistent_write` 后，持旧 `UserGrant` 的进程 B 仅调用 `SetSystemCeiling` 更新系统天花板时，只替换 `SystemMemory` 而保留磁盘上已撤写的 `UserMemory`，绝不复活已撤销的写权限；
    5. 重算 `newEffMem = security.FilterMemoryScope(Intersect(parent, user, system))`，以旧持久化 `oldEffMem` 为基线计算 `diffs = security.DiffRevokedMemoryGrants(oldEffMem, newEffMem)`，追加至不可变 `state.RevocationEvents`，递增 `AuthoritySeq` 并原子发布 `<scope>/head.json`；
    6. 通过 `ApplyLocalAuthFn(updated)` 将最新三方 `DomainMemory` 分量同步刷新回本进程 `MutableAuthorityProvider.chain`（非记忆域按本地调用参数照常更新），按逆序释放 L4 → L3！
- **跨进程读取、自动召回、持久变更与 `memart-*` 动作过滤复验**：
  - **单键读取（`ReadFactWithProof`）与批量/自动召回（`QueryFactsWithProof`）**：进入 **L3 `scopeLock`** 加载最新 `state` → 进入 **L4 `auth.RLock`** 逐键调用 `AuthorizeKey(key, state.AuthorityState)` 校验 `localEffMem ∩ state.AuthorityState.EffectiveMemory` → 释放 L4 后在仍持有 L3 时调用 **L6 `AuditRead`**（关键审计失败直接返回 0 字节！）→ 返回授权通过的 `(FactReadSnapshot, ReadRevocationSeq)`！
  - **持久化变更（`WriteFact`/`DeleteFact`/`PurgeScope`）**：在 `L3 scopeLock` 中把磁盘最新 `state.AuthorityState` 传入 `CommitGuard(ctx, state.AuthorityState, publishHeadFn)`，在 **L4 `auth.RLock`** 内校验 `localEffMem ∩ state.AuthorityState.EffectiveMemory` 覆盖本次变更动作与键 → 进入 **L5 `WithVerifiedFence`** → 最终发布边界复验 TTL/截止 → 原子替换 `head.json`！
  - **跨重启 `memart-*` 复验（AC6 动作过滤）**：`ReadMemoryArtifact` 在 `L3 → L4` 校验 `localEffMem ∩ state.AuthorityState.EffectiveMemory` 允许 `ActionMemoryPersistentRead`；随后逐一扫描 `state.RevocationEvents` 时**严格按动作过滤**：**仅匹配 `ev.Action == security.ActionMemoryPersistentRead || ev.Action == "*" || ev.WholeDomain`** 且 `ev.Seq > src.BoundReadRevocationSeq` 且覆盖 `src.Key` 的事件才触发永久失效 `MEM_ARTIFACT_REVOKED`；**仅撤销 `persistent_write`（或 `persistent_delete`/`persistent_purge`）不匹配读撤权条件，旧 `memart-*` 引用仍须保持可读**！通过全部来源的撤权、版本与 SHA-256 校验后再经 **L6 `AuditRead`**（审计失败 0 字节）返回正文。

### 2. 工作记忆三入口统一来源追踪与全出口/全审计脱敏（`runtime/working_guard.go`）
- **三条入站入口全部调用 `guard.RecordIngress(ing)`**：
  1. `sys.mem.working_read`：handler 通过 `ToolOutput` 附带 `WorkingMemoryIngresses` → `ManagedInstance` 在工具返回处理处立即登记；
  2. **自动上下文注入（`MemoryContextInjector`）**：`MemoryContextPruner` 对每个入选的 `Origin == ModeWorking` 条目产出 `WorkingMemoryIngress` → `ManagedInstance.runLoop` 在 `activeProvider.Invoke` 前立即调用 `guard.RecordIngress` 并将注入消息标记 `EphemeralWorkingMemory = true`；
  3. **`wmart-*` 产物读取（`sys.orch.read_artifact`）**：`WorkingMemoryStore.ReadWorkingArtifact` 返回源工作记忆键/版本/SHA-256/`ProcessNonce` 与明文片段作为 `WorkingMemoryIngress` → `ManagedInstance` 在工具返回处理处立即登记。
- **全出口检查点投影（`buildCheckpointLocked`）与全审计入口投影（`WorkingMemoryRedactingAuditSink`）**：
  - `buildCheckpointLocked` 在落盘前统一投影 `Messages`、`PendingToolCalls`、`PendingApproval`（`ArgsSummary` + `MemoryBinding`）、`PendingIntent.Args`、`ExecutedTools` 及 `FinalText`/`ErrorMessage`；
  - 若模型从上述任意入口复制工作记忆文本到待批 `sys.mem.fact_write` 参数（无论显式 `working_sources` 还是纯字面量复制），内核均自动抽离绑定 `WorkingMemorySourceRef{FieldName, WorkingKey, WorkingVer, ContentSHA256, ProcessNonce}` 并在磁盘参数中替换为无明文占位；
  - `WorkingMemoryRedactingAuditSink` 包装会话级 `AuditSink`，在每次 `Append` 前调用 `guard.ScrubAuditEvent(ev)` 清除 `Reason` 与递归清除 `Details` 中的全部工作记忆明文。
  - 同进程批准恢复时，`ResolveWorkingSources` 核对 `ProcessNonce` + 键存活 + 版本 + 摘要后还原完整参数并二次核对 `MemoryBinding.ContentSHA256`；跨进程重启因新进程 `ProcessNonce` 失配（且工作记忆为空），缺失任一必要来源（含混合载荷单字段）即返回 `MEM_WORKING_SOURCE_EXPIRED_ON_RESTART` 且持久层 0 写入。

### 3. 五阶段 `PendingMutations` 执行、实际参数重算绑定、两步暂存原子替换与孤儿快照清理协议（`memory/fact_store.go` + `orchestrator/memory_primitives.go`）
1. **阶段 1（固化发起序号与绝对过期时间 + 意图审计 + 持久未决登记 + 签发独占 `ExecutionToken`）**：
   - 在发起/登记期同时固化 `InitiatedAtSeq`（读取当前 `MutationSeq` 作为防旧写复活基线）与绝对 UTC 过期时间 `effectiveExpiresAt`（显式 `ExplicitExpiresAt` 或 `initiatedAt.Add(TTL)`），与 `ScopeKey`、`Action`、`OperationID`、`Key`、`ContentSHA256`、`ExpectedVersion`、`ExpectedEpoch`、`PurgeCutoffSeq` 一并写入 `MemoryMutationBinding`，计算完整 `BindingDigest = binding.BindingDigest()` 与存储核验核心摘要 `PayloadDigest = binding.PayloadBinding().PayloadDigest()`；
   - 先向 `AuditSink` 写入可检索的持久意图事件 `MEM_MUTATION_INTENT`（取得 `AuditEventID`）；审计失败即中止（确认提交前失败，0 变更）；
   - 调用 `token, err := store.BeginPendingMutation(ctx, scope, PendingMutationRecord{OperationID, BindingDigest, PayloadDigest, Action, Key, InitiatedAtSeq, CutoffSeq, ExpiresAt: effectiveExpiresAt, RunID, TraceID, AuditEventID}, commitGuard)`：
     - 在 `L3 scopeLock` 内先查 `CommittedOps[opID]`（核对 `BindingDigest` 与 `PayloadDigest` 一致后返回 `Committed: true, Deduplicated: true` 而不重复登记；不符返 `MEM_OPERATION_BINDING_MISMATCH`）与 `AbortedOps[opID]`（已中止直接拒绝 `MEM_OPERATION_ABORTED`）；
     - 再查 `PendingMutations`：
       - 若存在**不同 `OperationID`** 且冲突（任一方为 `persistent_purge` 或同 `Key`）→ 返回 `MEM_PENDING_MUTATION_CONFLICT`（附原 `OperationID`/`RunID`/`TraceID`/`AuditEventID`）；
       - 若存在**相同 `OperationID`** → 核对 `BindingDigest` 与 `PayloadDigest`（不符返 `MEM_OPERATION_BINDING_MISMATCH`），且因结果尚未确认 **绝不签发 `ExecutionToken`、必须继续冻结**，返回 `MEM_MUTATION_UNCERTAIN`（任何同 ID 恢复/重提只能走 `InspectOperation` 查态，无法越权进入阶段 2！）；
     - 分配独立 `PublishID` 预写并 `Sync()` 候选快照 `state-<NextSeq>-<PublishID>.json` 与暂存指针 `.head.tmp-<PublishID>`，经 `commitGuard`（`L4 → L5`）校验后单次原子 `os.Rename(.head.tmp-<PublishID>, head.json)` 发布 `PendingMutations[opID]` 与内部不外泄 `PendingExecTokens[opID]`，仅向本次成功登记的原执行段返回 `PendingMutationToken{OperationID, BindingDigest, ExecutionToken}`。
2. **阶段 2（实际参数重算绑定 + 两步暂存指针 + 最终原子替换边界全要素复验）**：
   - 仅成功登记并持有 `PendingMutationToken` 的原执行段调用 `WriteFact`/`DeleteFact`/`PurgeScope`（支持四处定向故障/竞态测试钩子：`BeforeScopeLock` 测并发 `L3→L4` 撤权、`BeforeCommitGuard` 在候选快照与 `.head.tmp-<PublishID>` 写盘同步完成后触发测并发取消/租约接管、`BeforeFinalRename` 在持锁复验时间前、临时指针已同步就绪后触发测可控时钟越界、`AfterHeadBeforeResponse` 测已提交但丢响应）：
     - **校验独占令牌并重算实际载荷摘要（含 `InitiatedAtSeq` 与 `EffectiveExpiresAt`）**：在 `L3 scopeLock` 内校验 `req.ExecutionToken != ""`、`state.PendingExecTokens[opID] == req.ExecutionToken`、`req.BindingDigest == pending.BindingDigest`、`req.InitiatedAtSeq == pending.InitiatedAtSeq`，**并由存储入口基于本次实际提交参数**（`req.Scope.ScopeKey`、实际动作、`req.OperationID`、`req.Key`、`CanonicalJSONSHA256(req.Value)`、`req.ExpectedVersion`、`req.ExpectedEpoch`、`req.InitiatedAtSeq`、`req.CutoffSeq`、`req.EffectiveExpiresAt`）**现场重算 `actualPayloadDigest`**，强制断言 `actualPayloadDigest == pending.PayloadDigest`！即便原执行段持有有效 `ExecutionToken` 与旧 `BindingDigest`，只要篡改任一提交字段（键、值、版本条件、**调大 `InitiatedAtSeq`**、清库截止序号或过期时间），直接拒绝 `MEM_OPERATION_BINDING_MISMATCH` 且零发布；防旧写复活校验一律以已核验绑定的 `pending.InitiatedAtSeq` 为准；
     - **步骤 2a：先完成候选快照与暂存头指针的落盘与同步**：
       1. 校验墓碑/清库屏障（按 `pending.InitiatedAtSeq`）/CAS；
       2. 为本次发布分配**独立随机 `PublishID_1`**，写出不可变候选快照 `state-<NextSeq>-<PublishID_1>.json`（含绑定 `(OperationID, BindingDigest, PayloadDigest)` 的 `CommittedOps[opID]` 并移除 `PendingMutations[opID]` 与 `PendingExecTokens[opID]`），执行 `Sync()` + `Close()`，并计算 `stateSHA256`；
       3. 写出暂存指针文件 `.head.tmp-<PublishID_1>`（内容为 `ScopeHeadPointer{StateSeq: NextSeq, StateFile: "state-<NextSeq>-<PublishID_1>.json", StateSHA256: stateSHA256}`），执行 `Sync()` + `Close()`！至此除最后一步 `os.Rename` 外再无任何写盘与 `Sync()`；
     - **触发 `BeforeCommitGuard` 钩子**（此时候选快照与 `.head.tmp-<PublishID_1>` 均已写盘同步完毕，但 `head.json` 仍指向旧快照；测试可在此并发触发父取消、租约接管或推进可控时钟）；
     - **步骤 2b：进入 `CommitGuard(ctx, state.AuthorityState, publishRenameFn)`**（同时持有 **L3 `scopeLock` → L4 `auth.RLock` → L5 `runLock` → L5 `parentCancelLock`**）：
       - 依次校验 `localEffMem ∩ state.AuthorityState.EffectiveMemory`、租约与 `!ParentCancelled`，并**直接从权威任务/运行记录及 `ctx.Deadline()` 读取权威截止时间 `authTaskDeadline`**（不接受调用方在写/删/清库请求体中传入或延长任务截止时间）传入 `publishRenameFn(authTaskDeadline)`；
       - 触发无锁时钟同步点 `BeforeFinalRename`（仅用于推进测试 `FakeClock` 验证临时指针同步后、替换前越界）；
       - 在执行唯一 `os.Rename(.head.tmp-<PublishID_1>, head.json)` **之前紧邻处**再次调用 `now := s.clock.Now()` 复验：
         1. `ctx.Err() == nil` 且 `authTaskDeadline == nil || now.Before(*authTaskDeadline)`（权威任务截止超期返 `MEM_TASK_DEADLINE_EXCEEDED`）；
         2. 若本次写入绑定了固定绝对过期时间 `req.EffectiveExpiresAt != nil`，须满足 `now.Before(*req.EffectiveExpiresAt)`（超期返 `MEM_TTL_EXPIRED`）；
         3. 若本次写/删依赖已有目标事实（例如携带 `ExpectedVersion` 或更新/删除已有存活键）且该已有事实带有 `ExpiresAt != nil`，须满足 `now.Before(*existing.ExpiresAt)`（超期返 `MEM_FACT_EXPIRED`）；
       - 全部通过后执行**单次原子指针切换 `os.Rename(.head.tmp-<PublishID_1>, head.json)`**（零额外临时文件写盘/同步窗口）！
3. **阶段 3（确认提交前失败：孤儿文件清理 + 独立 `PublishID` 发布中止快照，P1-3）**：
   - 若阶段 2 在 `os.Rename(.head.tmp-<PublishID_1>, head.json)` **之前**失败（参数绑定失配、授权撤权、父取消、围栏过期、CAS 冲突、发布前时间/TTL/截止越界）：
     1. 仍在当前 **L3 `scopeLock`** 内读取权威 `head.json` 确认 `head.StateFile != "state-<NextSeq>-<PublishID_1>.json"`（确证候选快照从未生效）；
     2. 立即删除未被引用的暂存指针 `.head.tmp-<PublishID_1>` 与孤儿候选快照 `state-<NextSeq>-<PublishID_1>.json`；
     3. 若本次失败属于可收口的提交前终结失败（非 `MEM_MUTATION_TOKEN_INVALID` 越权调用），基于未变更的权威 `currentState` 分配**全新 `PublishID_2`**，构造中止快照 `state-<NextSeq>-<PublishID_2>.json`（仅将 `PendingMutations[opID]` 迁入 `AbortedOps[opID]` 并删去 `PendingExecTokens[opID]`，`Facts` 与 `MutationSeq` 原样不变），写盘并 `Sync()` 候选快照与 `.head.tmp-<PublishID_2>`，直接 `os.Rename(.head.tmp-<PublishID_2>, head.json)`（无需再过 `CommitGuard`，零事实变更）；
     4. 写入 `MEM_MUTATION_PRECOMMIT_ABORTED` 审计并返回确认提交前失败。因每次发布分配独立 `PublishID` 且重开存储仅按 `head.json` 定位 `StateFile`，即使清理前意外崩溃也绝不会与后续合法变更冲突或误读孤儿快照！
4. **阶段 4（丢响应 / 崩溃未确认冻结）**：
   - 若 `os.Rename` 已成功切换 `head.json` 但响应丢失（`AfterHeadBeforeResponse` 故障）：`CommittedOps[opID]`（含 `BindingDigest` 与 `PayloadDigest`）已落盘且 `PendingMutations[opID]` 与 `PendingExecTokens[opID]` 已清除；调用方/恢复路径调用 `InspectOperation(scope, opID)` 立即看到 `Committed: true`，按已提交状态真实反映且不重放；
   - 若在阶段 1 发布后、阶段 2 `os.Rename` 前崩溃/失联：`PendingMutations[opID]` 留在磁盘，同 `OperationID` 重提/恢复因拿不到 `ExecutionToken` 只能走查态并继续冻结（`MEM_MUTATION_UNCERTAIN`），另一根任务或重开存储发起冲突写/删/清库被 `MEM_PENDING_MUTATION_CONFLICT` 拦截并暴露原 `OperationID`/`RunID`/`TraceID`/`AuditEventID`。
5. **阶段 5（权威核实解除）**：
   - 仅限宿主/编排器权威入口 `Orchestrator.ResolvePendingMemoryMutation` 调用 `store.ResolvePendingMutation(ctx, scope, res)`（模型与子代理无此原语）：
     - 校验 `res.VerifiedBy != ""` 且 `res.BindingDigest != ""`；
     - **`ResolutionConfirmCommitted`**：**仅接受磁盘 `state.CommittedOps[res.OperationID]` 存在且 `CommittedOps[res.OperationID].BindingDigest == res.BindingDigest` 的权威提交记录**（绝不接受事实内容 SHA-256 匹配作为已提交证据！若 `PendingMutations[opID]` 仍滞留而无对应 `CommittedOps[opID]`，证明 `head.json` 从未发布该操作，直接拒绝 `MEM_CONFIRM_COMMITTED_UNVERIFIED`）；验证通过并完成审计后返回该权威已提交结果；
     - **`ResolutionAbortNotApplied`**：必须同时满足 (a) `PendingMutations[opID]` 存在且 `BindingDigest` 匹配；(b) `CommittedOps[opID]` 不存在；(c) `VerifyFenceDeadFn`（在 `L5` 确认原 `RunID` 已终态/取消/租约失活，或附有效 `FenceEvidence`）通过；随后在 `L3 scopeLock` 内先写入 `MEM_PENDING_MUTATION_RESOLVED` 审计（审计失败故障安全中止），再以新 `PublishID` 将 `opID` 写入 `AbortedOps[opID]` 并删除 `PendingMutations[opID]` 与 `PendingExecTokens[opID]`（永久阻断僵尸执行器后续提交）。

### 4. 子代理原语共享权威路径与出站模型真绑定（P1-5 & P1-6，沿用修订）
- `SecurityKernelConfig.KernelPrimitives` 独立承载 `sys.mem.*` 描述符与处理器，首次启动（`NewManagedInstance`）与恢复（`hydrateInstanceFromCheckpoint`）统一查找并经 `scopedAuthProvider ∩ MemoryGrant` 按最新委派授权重收窄，不修改冻结 30 工具池。
- `ModelProviderCatalog` + `ModelProviderSelector` 在组装期与每次 `runLoop` 出站前解析并绑定实际 `activeProvider` 与 `callParams.ModelID`，随后的 `MemoryContextInjector`、`ModelBudgetGuard.AdmitModelCall` 与 `activeProvider.Invoke` 全部共用该 `activeProvider`。

---

## 模块交互与权威锁覆盖时序

### 1. 各操作权威入口与锁覆盖总表

| 操作 | 权威入口 | 加锁顺序与覆盖范围 | 跨进程 / 并发防护 |
|---|---|---|---|
| **真实三方授权撤销/重授** | `MutableAuthorityProvider.SetUserGrant` / `SetParentDelegatable` / `SetSystemCeiling` → `SyncAuthorityUpdate` | **L3 `scopeLock` → L4 `auth.Lock`** 仅替换指定分量并与磁盘最新其余两分量重算交集后发布 `ScopeAuthorityState` + `RevocationEvents` | 进程 A 撤写后，旧进程 B 更新无关授权分量（如 `SystemCeiling`）绝不复活写权（0 写入） |
| **事实读取 / 自动召回** | `sys.mem.fact_read` / `MemoryContextInjector` → `ReadFactWithProof` / `QueryFactsWithProof` | **L3 `scopeLock` → L4 `auth.RLock` → L6 `AuditRead`** 逐键校验 `localChain ∩ ScopeAuthorityState` 并先审后返 | 同一 `scopeLock` 原子产出 `(Fact, ReadRevocationSeq)`；审计失败返回 0 字节 |
| **持久产物读取 (`memart-*`)** | `sys.orch.read_artifact(memart-*)` → `ReadMemoryArtifact` | **L3 `scopeLock` → L4 `auth.RLock` → L6 `AuditRead`** 逐来源校验读权、仅按读/整域动作过滤的历史 `RevocationEvents`、版本与 SHA-256 | 仅撤写权时旧引用仍可读；撤读权后重授仍永久失效；未撤权对照重启可读；审计失败 0 字节 |
| **五阶段持久变更（写/删/清库）** | `sys.mem.fact_write`/`fact_delete`/`scope_purge` → `Audit(INTENT)` → `BeginPendingMutation` → `WriteFact/DeleteFact/PurgeScope` | **L3 `scopeLock` → L4 `auth.RLock` → L5 `runLock` → L5 `parentCancelLock`** 覆盖未决登记与 `scope/head.json` 发布，发布边界内复验 `ExecutionToken`、授权、围栏、父取消与可控时钟 TTL/任务截止 | 仅原登记执行段可推进阶段 2；同 ID 恢复只走查态；发布前取消/撤权/接管/过期均 0 变更 |
| **权威未决变更核实解除** | `Orchestrator.ResolvePendingMemoryMutation` → `ResolvePendingMutation` | **L3 `scopeLock` → L5 `VerifyFenceDeadFn` → L6 `AuditResolveFn`** 覆盖权威 `CommittedOps` 核验或 `AbortedOps` 发布 | `CONFIRM_COMMITTED` 仅认 `(OperationID, BindingDigest)` 权威提交记录，不认内容哈希；防僵尸补交 |
| **父任务取消** | `Orchestrator.CancelSession` → `MarkParentCancelled` + `WorkingMemoryStore.StopAccess`/`Purge` | **L5 `parentCancelLock`** 发布父取消标记；**L6 `WorkingMemoryStore.mu`** 立即 `StopAccess`，最后滞留退出后 `Purge` | 阻断正在进入发布点的持久变更与新工作记忆访问 |
| **检查点恢复 / 租约接管** | `SubmitSubtaskApproval` / `ResumeSubtaskAfterSideEffectVerification` → `ClaimLatest` → `hydrateInstanceFromCheckpoint` | **L5 `runLock` → L5 `parentCancelLock`** 发布新租约；恢复实例经 `KernelPrimitives` 重载 `sys.mem.*` 并重收窄策略 | 过期持有者零发布；重开恢复无法重现工作记忆正文 |

### 2. 五阶段持久变更、跨进程撤权与核实解除时序

```mermaid
sequenceDiagram
    participant Caller as Agent / PEP (Proc B)
    participant Audit as RedactingAuditSink (L6)
    participant FS as LocalFileFactStore (L3 scopeLock)
    participant Auth as AuthorityProvider (L4 auth.mu)
    participant CKPT as FileCheckpointStore (L5 runLock->cancelLock)

    Caller->>Audit: 1. Append MEM_MUTATION_INTENT (opID, bindingDigest) -> auditEventID
    Caller->>FS: 2. BeginPendingMutation(opID, bindingDigest, auditEventID, CommitGuard)
    FS->>FS: L3 scopeLock: check CommittedOps/AbortedOps/PendingMutations conflict
    FS->>Auth: CommitGuard -> L4 auth.RLock: verify localChain ∩ ScopeAuthorityState
    Auth->>CKPT: L5 WithVerifiedFence: verify lease & !ParentCancelled
    CKPT->>FS: Publish PendingMutations[opID] + internal PendingExecTokens[opID] -> head.json
    FS-->>Caller: Return PendingMutationToken(execToken) [ONLY to original caller]

    Caller->>FS: 3. WriteFact(opID, bindingDigest, execToken, key, value, initiatedAtSeq, effectiveExpiresAt, CommitGuard)
    FS->>FS: L3 scopeLock: verify execToken + initiatedAtSeq + recompute actual PayloadDigest == pending.PayloadDigest
    FS->>FS: Allocate PublishID_1 -> write & Sync state-(N+1)-<ID1>.json + .head.tmp-<ID1>
    Note over FS: Hook BeforeCommitGuard (staged snapshot & temp pointer already Sync'd; test triggers cancel/takeover)
    FS->>Auth: CommitGuard -> L4 auth.RLock: verify localChain ∩ ScopeAuthorityState
    Auth->>CKPT: L5 WithVerifiedFence: verify lease & !ParentCancelled & read authoritative authTaskDeadline
    Note over FS: Hook BeforeFinalRename (temp pointer Sync'd; test advances FakeClock past ExpiresAt/authTaskDeadline)
    CKPT->>FS: Boundary re-check: clock.Now() < fixed ExpiresAt / fact ExpiresAt & authTaskDeadline & ctx.Err()==nil
    alt All boundary checks pass
        FS->>FS: Single os.Rename(.head.tmp-<ID1>, head.json) [CommittedOps[opID] added, PendingMutations cleared]
    else Confirmed pre-publish failure (binding mismatch / revoked / cancelled / stale fence / expired / CAS)
        FS->>FS: Verify head.json != ID1 -> remove orphan state-<ID1> & .head.tmp-<ID1>
        FS->>FS: Allocate PublishID_2 -> write & Sync abort snapshot (AbortedOps[opID]) -> os.Rename to head.json
    else Crash between step 2 and step 3 rename
        Note over FS: PendingMutations[opID] remains durable on disk; head.json never points to orphan state!<br/>Other root tasks -> MEM_PENDING_MUTATION_CONFLICT;<br/>Same opID retry/resume gets NO execToken -> inspect only -> MEM_MUTATION_UNCERTAIN
        Caller->>FS: 5. Orchestrator.ResolvePendingMemoryMutation(opID, bindingDigest, evidence)
        Note over FS: CONFIRM_COMMITTED requires CommittedOps[opID].BindingDigest match (NEVER fact SHA)<br/>ABORT_NOT_APPLIED requires !CommittedOps & L5 VerifyFenceDeadFn
        FS->>CKPT: L3 -> L5 VerifyFenceDeadFn (for ABORT_NOT_APPLIED)
        FS->>Audit: L6 AuditResolveFn (fail-closed)
        FS->>FS: Allocate new PublishID -> clear PendingMutations & token + record AbortedOps[opID] -> head.json
    end
```

### 3. 工作记忆三入口统一追踪与审计/检查点脱敏时序

```mermaid
sequenceDiagram
    participant WM as WorkingMemoryStore
    participant Loop as ManagedInstance
    participant Guard as WorkingMemoryCheckpointGuard
    participant Audit as WorkingMemoryRedactingAuditSink
    participant CKPT as FileCheckpointStore

    par Three Working-Memory Ingresses
        WM-->>Loop: (1) sys.mem.working_read -> WorkingMemoryIngress
        WM-->>Loop: (2) MemoryContextInjector auto-inject -> WorkingMemoryIngress
        WM-->>Loop: (3) sys.orch.read_artifact(wmart-*) -> WorkingMemoryIngress
    end
    Loop->>Guard: RecordIngress(key, ver, sha256, processNonce, plaintextLiterals)
    Loop->>Audit: Any AuditEvent -> ScrubAuditEvent(ev) -> inner.Append (0 plaintext!)
    Loop->>Guard: buildCheckpointLocked -> Scrub Messages / PendingToolCalls / PendingApproval / PendingIntent.Args
    Guard-->>CKPT: Persist scrubbed Checkpoint (keeps TaintState + WorkingMemorySourceRef, 0 plaintext!)
```

---

## 锁序与并发不变式

严格维持单一无环全局 6 级锁序（任何路径严禁逆序加锁）：

1. **Level 1**：`OrchestrationSession.mu`（仅保护内存会话状态，绝不跨 I/O、存储锁或模型/工具调用持有）
2. **Level 2**：`ManagedInstance.mu` → `PEP.mu`（调用工具处理器、记忆存储与模型调用前已释放）
3. **Level 3**：`LocalFileFactStore.scopeLock(scopeKey)`（进程内每作用域互斥锁 + OS 核文件锁 `LockFileEx`/`Flock`；多作用域按 `ScopeKey` 字典序加锁）
4. **Level 4**：`MutableAuthorityProvider.mu`（读锁供事实/产物读取与 `CommitGuard` 持有；写锁供授权更新在持有 L3 `scopeLock` 之后获取，严格遵循 **L3 → L4**）
5. **Level 5**：`FileCheckpointStore.runLock(runID)` → `parentCancelLock(parentRunID)`（`WithVerifiedFence`、`SaveWithFence`、`ClaimLatest`、`VerifyFenceDeadFn` 均严格按 `runLock → parentCancelLock` 加锁，且永不回调 `memory/` 或 `AuthorityProvider`）
6. **Level 6（纯叶锁）**：`WorkingMemoryStore.mu`、`WorkingMemoryCheckpointGuard.mu`、`BudgetLedger.mu`、`ArtifactStore.mu`、`AuditSink` 锁（持锁期间绝不调用外部回调）

**无死锁证明**：全部 7 类并发路径（事实变更 `L3→L4→L5`、真实授权更新 `L3→L4`、事实/自动召回/产物读取 `L3→L4→L6`、未决核实 `L3→L5→L6`、父取消 `L5` + `L6`、租约接管 `L5`、工作记忆读写 `L6`）严格沿 `L1 → L2 → L3 → L4 → L5 → L6` 单调递增，零死锁环路。

---

## 文件组织

```
TAAF/
├── security/
│   ├── permission.go           # 修改：DomainMemory、6 动作常量、键前缀规范化、FilterMemoryScope、ScopeAllowsMemoryAction、DiffRevokedMemoryGrants
│   ├── taint.go                # 修改：DefaultTaintRules 增补带污点写持久化默认审批规则
│   └── security_test.go        # 扩展：DomainMemory 单动作/前缀撤权差集与污点规则单测
├── memory/                     # 新建：G2-Mem 核心包（零第三方外部依赖）
│   ├── types.go                # 模式/需求/决策/事实/WorkingMemoryIngress/Binding/ScopeAuthorityState/PendingMutation/Resolution
│   ├── scope.go                # 规范化 (Principal, Workspace) 解析与键前缀校验
│   ├── matcher.go              # AdaptiveMemoryMatcher / Explicit / FixedPersistentMatcher (A3)
│   ├── working_store.go        # WorkingMemoryStore（StopAccess/Purge 分离 + ProcessSessionNonce + wmart-* 产出 Ingress）
│   ├── filelock_windows.go     # Windows LockFileEx 跨进程作用域锁
│   ├── filelock_unix.go        # Unix/Linux/Darwin Flock 跨进程作用域锁
│   ├── fact_store.go           # LocalFileFactStore（跨进程 ScopeAuthorityState + 五阶段 PendingMutations + AtomicCommitGuard + CutoffSeq + CommittedOps/AbortedOps + 故障钩子）
│   ├── artifact_store.go       # 跨重启 memart-* 落盘与多来源/撤权事件复验
│   ├── context_pruner.go       # 三项上下文预算约束、确定性排序裁剪、大对象卸载与 WorkingMemoryIngress 产出
│   ├── model_tier.go           # ModelTierSelector 能力矩阵硬过滤与淘汰追踪
│   ├── matcher_working_test.go # 匹配器、作用域、工作记忆停访/清理与重启失效单测
│   ├── fact_store_test.go      # 跨进程双 Provider 撤权（含 A 撤写→B 改无关分量仍 0 写）、阶段 2 持有效令牌与旧摘要仅改单字段（含仅调大 InitiatedAtSeq）重算绑定拒发布、两步暂存指针同步后 BeforeCommitGuard/BeforeFinalRename 触发取消/接管/权威任务截止与 TTL 时钟越界零发布、预写中止清理孤儿快照后重开存储为 Aborted 且下一次合法变更可提交、五阶段 PendingMutations（ExecutionToken/同 ID 查态冻结/拒绝仅凭哈希 CONFIRM_COMMITTED/跨任务拦截）、迟到清库护新事实、跨重启 memart 仅撤写仍可读与撤读永久失效单测
│   └── pruner_tier_test.go     # 三项预算裁剪、不可靠估算 0 增量与模型档位过滤单测
├── runtime/
│   ├── types.go                # 修改：WorkingMemoryRedaction、ApprovalTicket.MemoryBinding、KernelPrimitives、WorkingMemoryGuard、ModelProviderSelector、MemoryContextInjector、MemoryMetrics
│   ├── authority.go            # 修改：LockedAuthorityExecutor、MutableAuthorityProvider.WithLockedAuthority 与 RegisterScopeSync（L3->L4 同步）
│   ├── checkpoint.go           # 修改：FencedCommitExecutor 接口
│   ├── checkpoint_store.go     # 修改：MemoryCheckpointStore & FileCheckpointStore 实现 WithVerifiedFence
│   ├── model_catalog.go        # 新建：ModelProviderCatalog（绑定具体 ModelProvider 与 ModelTierSelector）
│   ├── working_guard.go        # 新建：WorkingMemoryCheckpointGuard（三入口 RecordIngress + 全 6 检查点出口脱敏）与 WorkingMemoryRedactingAuditSink
│   ├── pep.go                  # 修改：DomainMemory 范围校验、MemoryBinding 绑定防篡改、读路径关键审计失败阻断
│   ├── managed_loop.go         # 修改：KernelPrimitives 查找、三入口工作记忆登记与脱敏、ModelProviderSelector 真绑定与记忆注入守卫
│   ├── recovery.go             # 修改：KernelPrimitives 恢复查找、混合载荷重启失效与未决记忆变更核实对接
│   └── g2_mem_runtime_test.go  # 新建：三入口（working_read/自动注入/wmart-*）去正文与审计脱敏、混合载荷重启 0 写、WithVerifiedFence 与 ModelProviderCatalog 真绑定测试
├── assembly/
│   ├── types.go                # 修改：AssemblerOptions 接入 ModelProviderCatalog / ModelTierReq / MemoryTokenReserve 与 Trace.ModelSelection
│   ├── assembler.go            # 修改：组装/执行模型档位硬过滤并绑定实际 Provider 与 Spec.ModelParams.ModelID
│   └── assembler_test.go       # 扩展：原默认模型不合规时仅合规模型收到调用、无合规模型 0 调用测试
└── orchestrator/
    ├── types.go                # 修改：OrchestratorConfig / OrchestrationRequest / SubtaskDispatchSpec 记忆、档位与 ModelCatalog 配置
    ├── memory_session.go       # 新建：会话记忆初始化、ModeNone 零 I/O 守卫、跨进程授权同步绑定、滞留后清理与 ResolvePendingMemoryMutation 权威入口
    ├── memory_primitives.go    # 新建：独立 sys.mem.* 原语注册表（五阶段执行协议 + AtomicCommitGuard 装配）与 art/wmart/memart 统一读取路由
    ├── main_agent.go           # 修改：主代理记忆原语装配、子任务默认无记忆权限与显式 MemoryGrant 委派及恢复重收窄
    ├── orchestrator.go         # 修改：接入记忆会话、WorkingMemoryRedactingAuditSink、KernelPrimitives 与 ModelProviderCatalog
    ├── suspend.go              # 修改：恢复入口统一传入 KernelPrimitives 与重收窄后的 scopedAuthProvider
    ├── cancel.go               # 修改：父取消立即 StopAccess，无滞留即 Purge，有滞留等最后退出再 Purge
    └── g2_mem_test.go          # 新建：端到端 AC1–AC8（含双独立 Provider 跨进程撤权 0 读写、发布前取消/撤权/接管零发布、自动注入与 wmart-* 挂起去正文重启 0 写、跨任务重开存储 PendingMutations 拦截与证据解除、跨重启 memart 未撤权对照、模型档位出站真绑定与并发竞态）
```

---

## 技术决策

| 决策点 | 选择 | 理由 |
|---|---|---|
| **跨进程共享三方权威授权状态与按分量合并** | 在 `<scope>/state-<N>.json` 内分别持久化 `ParentMemory`、`UserMemory`、`SystemMemory`、`AuthoritySeq` 与交集 `EffectiveMemory`；`SyncAuthorityUpdate` 在 `L3 → L4` 仅替换指定分量并与最新持久化其余两分量重算交集（可选 `ExpectedAuthoritySeq` CAS） | 彻底避免持旧授权的进程 B 更新无关分量（如 `SystemCeiling`）时将进程 A 已撤销的 `UserGrant` 权限写回复活；所有进程读写均按 `localChain ∩ ScopeAuthorityState.EffectiveMemory` 执行 |
| **工作记忆三入口统一追踪与审计统一脱敏** | 让 `sys.mem.working_read`、`MemoryContextInjector` 自动注入与 `wmart-*` 产物读取全部产出 `WorkingMemoryIngress` 汇入同一 `WorkingMemoryCheckpointGuard`；用 `WorkingMemoryRedactingAuditSink` 包装全部审计写入 | 堵死模型从自动注入或 `wmart-*` 复制明文进入待批参数/检查点或审计正文的旁路；两条入口均能在跨进程重启后精准识别混合载荷并保证 0 写入 |
| **五阶段 `PendingMutations`、原执行段 `ExecutionToken` 与严格核实证据** | `BeginPendingMutation` 签发不外泄的 `ExecutionToken` 仅授予原登记执行段推进阶段 2，同 ID 恢复只能查态并继续冻结；`CONFIRM_COMMITTED` 仅接受绑定 `(OperationID, BindingDigest)` 的磁盘 `CommittedOps` 权威记录（拒绝内容哈希匹配） | 防止同值旧事实导致发布前崩溃被误判已提交，防止恢复重提绕过冻结直接推进阶段 2，并通过 `AbortedOps[opID]` 永久阻断僵尸执行器补交 |
| **阶段 2 实际参数重算绑定（含 `InitiatedAtSeq`）与权威任务截止** | 登记期将 `InitiatedAtSeq` 与绝对 UTC `ExpiresAt` 共同固化纳入 `MemoryMutationBinding` 与 `PayloadDigest`；阶段 2 存储入口现场重算 `PayloadDigest` 并核对 `pending.InitiatedAtSeq`；从请求结构移除可替换的 `TaskDeadline`，改由 `AtomicCommitGuard` 直接从权威任务/运行记录传入 `authTaskDeadline` | 防止原执行段持有效令牌与旧摘要仅调大 `InitiatedAtSeq` 绕过墓碑/清库屏障，并杜绝通过替换请求字段延长任务截止时间 |
| **两步暂存指针 + 最终原子替换边界复验** | 先完成候选快照 `state-<Seq>-<PublishID>.json` 与暂存指针 `.head.tmp-<PublishID>` 的落盘与 `Sync()`，再进入 `AtomicCommitGuard` 持锁（`L3 → L4 → L5`）复验授权、围栏、父取消与可控时钟 TTL/截止，并执行单次 `os.Rename` | 消除临时文件写入和 `Sync()` 期间的时间越界窗口；同步点 `BeforeCommitGuard`/`BeforeFinalRename` 覆盖临时指针准备完成后越界零变更 |
| **独立 `PublishID` 快照命名与中止孤儿文件清理** | 每次发布分配独立 `PublishID`（`state-<Seq>-<PublishID>.json` + `.head.tmp-<PublishID>`），`head.json` 记录 `StateFile` 与 `StateSHA256`；提交前失败在 `L3` 内确认 `head.json` 未引用后清理孤儿文件，并以全新 `PublishID` 发布 `AbortedOps` 清理快照 | 避免预写失败的 `CommittedOps` 孤儿快照与中止收口或后续合法变更发生命名冲突，确保重开存储后操作仍为 `Aborted`、事实未变且下一次合法提交成功 |
| **`memart-*` 撤权事件动作过滤与跨重启对照** | `ReadMemoryArtifact` 扫描 `RevocationEvents` 仅匹配 `persistent_read` 或整域撤权事件，忽略 `persistent_write`/`delete`/`purge` 撤权 | 与 Spec F5/F6 按动作撤权完全一致：仅撤写权时旧引用保持可读，撤读权后重授仍永久失效，未撤权对照跨重启可读 |
| **子代理 `sys.mem.*` 原语权威查找与模型档位真绑定** | `SecurityKernelConfig.KernelPrimitives` 物理隔离于冻结 30 工具池并供启动与恢复共用；`ModelProviderCatalog` + `ModelProviderSelector` 绑定实际出站 `ModelProvider` 与 `callParams.ModelID` | 保持 Gate 1 冻结注册表哈希 `reg-b8218308dfcd9b95` 零漂移，且原默认模型不合规时仅合规 Provider 收到预算预占与出站调用 |
| **零外部依赖下的持久化后端与 `G2-Eval` 对照兼容** | 核心包内置零依赖 `LocalFileFactStore`，并以 `PersistentFactStore` 接口与 `FixedPersistentMatcher`（A3 模式）解耦后端 | 严守 Go 1.22 零第三方依赖红线，同时为 `G2-Eval` `Full vs A3` 预留清晰对照与后端扩展点 |
