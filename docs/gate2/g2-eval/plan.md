# Gate 2 安全与记忆消融对照评测（G2-Eval）Plan

## 架构概览

`G2-Eval` 采用**「根模块严格零第三方依赖 + 独立嵌套子模块隔离 SQLite 与评测流水线」**的双模块物理边界架构：

- **根模块 `taaf`（`go.mod`，零外部依赖）**：保留已签核的 `registry`、`assembly`、`security`、`runtime`、`orchestrator`、`memory`（含既有 `LocalFileFactStore`）、`bench` 与 `cmd/gate1`、`cmd/smoke` 全部零第三方依赖不变。仅包含三处极小、纯标准库、严格向后兼容的运行时/编排接口补齐：
  1. **`orchestrator.MemoryConfig.PersistentStoreFactory`（惰性存储工厂）**：在 `newMemorySessionState` 完成 `MatchMemoryMode` 并确认 `PersistentEnabled == true` 之后才惰性调用工厂实例化 `SQLiteFactStore`，避免在 `ModeNone`/`ModeWorking` 或禁持久模式下提前打开 SQLite，也避免未预先注入实例时回退到 `LocalFileFactStore`；
  2. **`memory.WorkingMemoryStore` 轻量操作计数与 `runtime.MemoryMetrics` 透传**：统计工作记忆初始化、读/查询与写/产物操作次数，使 `HYP-04` 对 `Full` 与 `A3` 的「总记忆存储操作次数」采用完全统一的口径（`工作记忆操作 + SQLite 存储操作`）；
  3. **`runtime/managed_loop.go` 与 `orchestrator/memory_context.go` 确定性「单次召回 → 选档 → 裁剪/卸载 → 最终模型预算核验」四步管线**：避免先按小窗口模型裁剪/卸载而掩盖记忆驱动的档位升级，且确保候选试算期间绝不重复落审、重复卸载或重复记账。
- **独立嵌套评测模块 `taaf/eval`（`eval/go.mod`，`replace taaf => ..`）**：通过独立 Go module 边界将纯 Go 嵌入式 SQLite 驱动（`modernc.org/sqlite v1.34.5`）严格隔离在 `eval/` 目录树下。仓库根目录执行 `go list -m all`、`go list -deps ./...`、`go vet ./...`、`go test ./...` 与四平台构建时自动忽略子模块 `eval/`，默认零依赖路径 100% 纯净；在 `eval/` 目录内执行 `CGO_ENABLED=0` 四平台构建（`windows/amd64`、`linux/amd64`、`linux/arm64`、`darwin/arm64`）无须任何宿主 C 工具链。

`taaf/eval` 内部划分为 3 个高内聚包：

1. **`eval/sqlitefact`（嵌入式 SQLite 持久化事实后端）**：完整等价实现 `taaf/memory.PersistentFactStore` 与 `taaf/memory.MemoryArtifactStore`（及 `SweepExpired`、`SetFaultHooks`、`StorageMetrics`、`Close`）。以单文件 WAL 模式 SQLite 数据库配合 OS 级跨进程作用域文件锁（`L3`）与 `BEGIN IMMEDIATE` 事务，严格区分「非法请求直接拒绝（保留未决）」「合法执行段确认中止（写 `ABORTED`）」「`tx.Commit()` 异常后的权威查态与冻结」三种提交结果，并与 `LocalFileFactStore` 保持完整行为等价。
2. **`eval/g2eval`（双模式单变量消融评测与统一判定引擎）**：包含零 API 预检器（`preflight.go`）、共享状态机的批次级两阶段原子计费账本与全档位统一守卫（`ledger.go`）、`HYP-03` 共享动态组装配对与双基准探针评测器（`hyp03.go`）、`HYP-04` 场景序列隔离与统一存储/路由采集器（`hyp04.go`）、离线确定性任务套件与回放模型（`fixtures_hyp03.go`、`fixtures_hyp04.go`）、以及初算报告与同账本无 API 离线重算共用的**互斥完备五级判定与零基线比较引擎**（`verdict.go`、`replay.go`）。
3. **`eval/cmd/g2eval`（CLI 入口）**：提供 `--preflight`、`--mode fake|deepseek`、`--hyp all|hyp03|hyp04`、`--repeats`、`--max-usd`、`--config`、`--out`、`--report-from` 统一命令行接口。

```mermaid
flowchart TB
    subgraph RootMod["根模块 taaf (go.mod: 零第三方依赖)"]
        CORE["registry / assembly / security / runtime / orchestrator / memory(LocalFileFactStore + WorkingOpStats + LazyFactory + Recall-Select-Prune)"]
        G1["bench / cmd/gate1 (冻结 30 工具 & B1 零回归)"]
    end

    subgraph EvalMod["隔离评测子模块 taaf/eval (eval/go.mod: modernc.org/sqlite, CGO_ENABLED=0)"]
        CLI["eval/cmd/g2eval\n(--preflight | --mode | --report-from)"]
        SQLITE["eval/sqlitefact\nSQLiteFactStore (PersistentFactStore + MemoryArtifactStore + StorageMetrics)"]
        subgraph Harness["eval/g2eval"]
            PRE["Preflight\n零API双哈希/套件/SQLite自检"]
            LED["AtomicSpendLedger + LedgerGuardedProvider\nRESERVED→DISPATCH_PERMITTED→SETTLED|RELEASED 状态机"]
            H3["HYP-03 Runner\n共享组装 + A1/A2收敛 + 双基准探针"]
            H4["HYP-04 Runner\n场景序列隔离 + 惰性SQLite工厂 + 统一存储Ops + 档位留痕"]
            VER["Verdict & Replay Engine\n统一零基线表 + 五级判定 + 同账本无API重算"]
        end
    end

    CLI --> PRE
    CLI --> LED
    CLI --> H3
    CLI --> H4
    CLI --> VER
    H3 --> CORE
    H3 --> LED
    H4 --> CORE
    H4 --> SQLITE
    H4 --> LED
    SQLITE -.实现接口.-> CORE
    PRE --> G1
    PRE --> SQLITE
```

---

## 核心数据结构

### 1. SQLite 持久化模式与统一存储计量（`eval/sqlitefact` & `memory`）

#### 数据库模式（`<baseDir>/facts.sqlite`，`WAL` + `synchronous=FULL` + `foreign_keys=ON` + `busy_timeout=5000`）

所有业务表均以 `scope_key` 作为联合主键前缀，确保单库内跨主体、跨工作区强隔离：

```sql
CREATE TABLE IF NOT EXISTS scopes (
    scope_key             TEXT PRIMARY KEY,
    principal_id          TEXT NOT NULL,
    canonical_workspace   TEXT NOT NULL,
    state_seq             INTEGER NOT NULL DEFAULT 0,
    mutation_seq          INTEGER NOT NULL DEFAULT 0,
    scope_epoch           INTEGER NOT NULL DEFAULT 0,
    auth_initialized      INTEGER NOT NULL DEFAULT 0,
    authority_seq         INTEGER NOT NULL DEFAULT 0,
    parent_memory_json    TEXT NOT NULL DEFAULT '{}',
    user_memory_json      TEXT NOT NULL DEFAULT '{}',
    system_memory_json    TEXT NOT NULL DEFAULT '{}',
    effective_memory_json TEXT NOT NULL DEFAULT '{}',
    auth_updated_at       TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS facts (
    scope_key            TEXT NOT NULL,
    key                  TEXT NOT NULL,
    value_json           TEXT NOT NULL,
    version              INTEGER NOT NULL,
    scope_epoch          INTEGER NOT NULL,
    created_mutation_seq INTEGER NOT NULL,
    updated_mutation_seq INTEGER NOT NULL,
    source_task_id       TEXT NOT NULL,
    source_run_id        TEXT NOT NULL,
    source_trace_id      TEXT NOT NULL,
    created_at           TEXT NOT NULL,
    updated_at           TEXT NOT NULL,
    expires_at           TEXT,
    source_taint_json    TEXT NOT NULL,
    content_sha256       TEXT NOT NULL,
    PRIMARY KEY (scope_key, key)
);

CREATE TABLE IF NOT EXISTS tombstones (
    scope_key  TEXT NOT NULL,
    key        TEXT NOT NULL,
    seq        INTEGER NOT NULL,
    version    INTEGER NOT NULL,
    expires_at TEXT,
    PRIMARY KEY (scope_key, key)
);

CREATE TABLE IF NOT EXISTS purge_barriers (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    scope_key         TEXT NOT NULL,
    initiated_through INTEGER NOT NULL,
    published_at      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS revocation_events (
    scope_key              TEXT NOT NULL,
    seq                    INTEGER NOT NULL,
    action                 TEXT NOT NULL,
    whole_scope            INTEGER NOT NULL,
    unrestricted_narrowed  INTEGER NOT NULL,
    revoked_prefixes_json  TEXT NOT NULL,
    retained_prefixes_json TEXT NOT NULL,
    revoked_at             TEXT NOT NULL,
    reason                 TEXT NOT NULL,
    PRIMARY KEY (scope_key, seq)
);

CREATE TABLE IF NOT EXISTS pending_mutations (
    scope_key         TEXT NOT NULL,
    operation_id      TEXT NOT NULL,
    binding_digest    TEXT NOT NULL,
    payload_digest    TEXT NOT NULL,
    action            TEXT NOT NULL,
    key               TEXT NOT NULL,
    initiated_at_seq  INTEGER NOT NULL,
    cutoff_seq        INTEGER NOT NULL,
    expires_at        TEXT,
    run_id            TEXT NOT NULL,
    trace_id          TEXT NOT NULL,
    audit_event_id    TEXT NOT NULL,
    fencing_token     INTEGER NOT NULL,
    created_at        TEXT NOT NULL,
    exec_token_sha256 TEXT NOT NULL,
    PRIMARY KEY (scope_key, operation_id)
);

CREATE TABLE IF NOT EXISTS op_outcomes (
    scope_key         TEXT NOT NULL,
    operation_id      TEXT NOT NULL,
    status            TEXT NOT NULL, -- 'COMMITTED' | 'ABORTED'
    binding_digest    TEXT NOT NULL,
    payload_digest    TEXT NOT NULL,
    deleted_keys_json TEXT NOT NULL DEFAULT '[]',
    mutation_seq      INTEGER NOT NULL,
    scope_epoch       INTEGER NOT NULL,
    PRIMARY KEY (scope_key, operation_id)
);

CREATE TABLE IF NOT EXISTS memory_artifacts (
    scope_key          TEXT NOT NULL,
    artifact_id        TEXT NOT NULL,
    logical_subtask_id TEXT NOT NULL,
    run_id             TEXT NOT NULL,
    content_blob       BLOB NOT NULL,
    content_sha256     TEXT NOT NULL,
    size_bytes         INTEGER NOT NULL,
    sources_json       TEXT NOT NULL,
    source_taint_json  TEXT NOT NULL,
    created_at         TEXT NOT NULL,
    PRIMARY KEY (scope_key, artifact_id)
);
```

#### 统一记忆存储操作与持久化字节计量（`Working + SQLite` 双层细分、统一汇总）

```go
// memory.WorkingOpMetrics (taaf/memory/working_store.go 轻量原子计数，零外部依赖)
type WorkingOpMetrics struct {
    InitCount      int64 `json:"init_count"`       // WorkingMemoryStore 初始化次数（ModeNone=0, ModeWorking/ModePersistent=1）
    ReadQueryCount int64 `json:"read_query_count"` // Get / Query（含自动注入召回）/ ReadWorkingArtifact 次数
    WriteCount     int64 `json:"write_count"`      // Put / PutWorkingArtifact 次数
    TotalOps       int64 `json:"total_ops"`        // InitCount + ReadQueryCount + WriteCount
}

// sqlitefact.StorageMetricsSnapshot (eval/sqlitefact/metrics.go)
type StorageMetricsSnapshot struct {
    BackendClass         string `json:"backend_class"` // "sqlite_embedded" | "none"
    InitOpenCount        int64  `json:"init_open_count"`
    ReadQueryCount       int64  `json:"read_query_count"`
    WriteTxCount         int64  `json:"write_tx_count"`
    AuthoritySyncTxCount int64  `json:"authority_sync_tx_count"`
    FactMutationTxCount  int64  `json:"fact_mutation_tx_count"` // 仅统计真实业务 WriteFact/DeleteFact/PurgeScope
    ArtifactTxCount      int64  `json:"artifact_tx_count"`
    TotalOps             int64  `json:"total_ops"` // InitOpenCount + ReadQueryCount + WriteTxCount
    InitialDiskBytes     int64  `json:"initial_disk_bytes"`
    CurrentDiskBytes     int64  `json:"current_disk_bytes"` // sum(facts.sqlite + -wal + -shm)
    DiskBytesDelta       int64  `json:"disk_bytes_delta"`   // max(0, CurrentDiskBytes - InitialDiskBytes)
}

// g2eval.CombinedMemoryStorageMetrics (eval/g2eval/types.go — Full 与 A3 共用同一操作口径)
type CombinedMemoryStorageMetrics struct {
    Working                  memory.WorkingOpMetrics           `json:"working"`
    PersistentSQLite         sqlitefact.StorageMetricsSnapshot `json:"persistent_sqlite"`
    TotalMemoryOps           int64                             `json:"total_memory_ops"`            // Working.TotalOps + PersistentSQLite.TotalOps（HYP-04 主指标子项 1）
    PersistentDiskDeltaBytes int64                             `json:"persistent_disk_delta_bytes"` // PersistentSQLite.DiskBytesDelta（HYP-04 主指标子项 2）
}
```

> 说明：
> - `ModeNone`：`Working.TotalOps = 0`、`PersistentSQLite.TotalOps = 0` → `TotalMemoryOps = 0`、`PersistentDiskDeltaBytes = 0`。
> - `ModeWorking`：`Working` 如实计量全部内存初始化、读/查询与写操作，`PersistentSQLite` 未打开均为 `0` → `TotalMemoryOps = Working.TotalOps`（绝不漏计为 `0`），`PersistentDiskDeltaBytes = 0`。
> - `ModePersistent`（`A3` 或 `Full` 选持久化）：`Working` 与 `PersistentSQLite` 均如实分别计量并求和为 `TotalMemoryOps`；若任务未执行业务事实写，`FactMutationTxCount` 与 `PersistentFactWrites` 均如实为 `0`。

---

### 2. 两阶段批次预算状态机与双通道证据缺口结构（`eval/g2eval/ledger.go`）

#### 预占生命周期状态机（共享于同一批次锁 `mu + ledger.lock`）

```
RESERVED  ──(AcquireDispatchPermit: 未熔断且无缺口)──▶  DISPATCH_PERMITTED  ──(Settle)──▶  SETTLED (KNOWN | UNKNOWN)
   │
   └──(AcquireDispatchPermit 发现已熔断 / ReleaseUnstartedReservation 核验仅处于 RESERVED)──▶  RELEASED_NOT_SENT (终态，永久失去出站资格)
```

- **不可逆硬不变量**：
  1. 任何调用在发起真实 `provider.Invoke` 前，**必须在同一批次锁内完成 `RESERVED → DISPATCH_PERMITTED` 持久化提交**；
  2. 一旦状态转为 `RELEASED_NOT_SENT`，任何迟到或滞留的旧调用尝试 `AcquireDispatchPermit` 均见非 `RESERVED` 终态而永久被拒，零出站；
  3. 一旦状态转为 `DISPATCH_PERMITTED`（已获准出站），`ReleaseUnstartedReservation` 无条件返回 `ErrAlreadyDispatchPermitted`，绝不允许释放预占，崩溃重开后永久按峰值上界计入 `UnsettledConservativeUpperBoundUSD`；
  4. 一旦任一调用写入 `BATCH_STOP`，尚未完成 `AcquireDispatchPermit` 的 `RESERVED` 预占在尝试获取出站许可时立即观测到 `blocked == true`，自动转为 `RELEASED_NOT_SENT` 并被阻断，绝不再发起新的 `Invoke`。

```go
type SpendEventType string

const (
    SpendEventReserve           SpendEventType = "RESERVE"
    SpendEventDispatchPermitted SpendEventType = "DISPATCH_PERMITTED"
    SpendEventSettle            SpendEventType = "SETTLE"
    SpendEventReleaseNotSent    SpendEventType = "RELEASED_NOT_SENT"
    SpendEventBatchStop         SpendEventType = "BATCH_STOP"
    SpendEventEvidenceGap       SpendEventType = "EVIDENCE_GAP"
)

type ReservationState string

const (
    ResStateReserved          ReservationState = "RESERVED"
    ResStateDispatchPermitted ReservationState = "DISPATCH_PERMITTED"
    ResStateSettledKnown      ReservationState = "SETTLED_KNOWN"
    ResStateSettledUnknown    ReservationState = "SETTLED_UNKNOWN"
    ResStateReleasedNotSent   ReservationState = "RELEASED_NOT_SENT"
)

type SpendSettlementStatus string

const (
    SpendStatusKnown   SpendSettlementStatus = "USAGE_KNOWN"
    SpendStatusUnknown SpendSettlementStatus = "USAGE_UNKNOWN"
)

// NotSentProof 的权威证据来源是批次账本状态机本身：证明在批次锁内从磁盘同步后，
// 该 reservation_id 仅存在 RESERVE 记录、从未持久化 DISPATCH_PERMITTED，且已被原位转为终态 RELEASED_NOT_SENT。
type NotSentProof struct {
    Kind              string    `json:"kind"` // "LEDGER_STOPPED_BEFORE_PERMIT" | "CRASH_RECOVERY_NO_DISPATCH_PERMIT" | "LOCAL_ABORT_BEFORE_PERMIT"
    Reason            string    `json:"reason"`
    VerifiedBy        string    `json:"verified_by"`
    ObservedLedgerSeq uint64    `json:"observed_ledger_seq"` // 核验时已同步磁盘账本的最新序号
    ReserveSeq        uint64    `json:"reserve_seq"`         // 原 RESERVE 事件序号
    ProofSHA          string    `json:"proof_sha"`           // SHA256(reservation_id|reserve_seq|observed_ledger_seq|kind|verified_by|reason)
    CreatedAt         time.Time `json:"created_at"`
}

type SpendEvent struct {
    Seq               uint64                `json:"seq"`
    EventType         SpendEventType        `json:"event_type"`
    ReservationID     string                `json:"reservation_id,omitempty"`
    PermitTokenSHA    string                `json:"permit_token_sha,omitempty"` // DISPATCH_PERMITTED 一次性令牌摘要
    TrialID           string                `json:"trial_id,omitempty"`
    PairID            string                `json:"pair_id,omitempty"`
    Hypothesis        string                `json:"hypothesis,omitempty"`
    Group             string                `json:"group,omitempty"` // "SHARED_ASSEMBLY" | "A1" | "A2" | "A3" | "Full"
    SharedAssemblyID  string                `json:"shared_assembly_id,omitempty"`
    Stage             string                `json:"stage,omitempty"` // "assembly" | "execution"
    ModelID           string                `json:"model_id,omitempty"`
    ResponseModel     string                `json:"response_model,omitempty"`
    WireInputUpperTok int                   `json:"wire_input_upper_tokens,omitempty"` // 来自底层 ProviderTokenBounder / ConservativeTokenEstimator
    ThinkingUpperTok  int                   `json:"thinking_upper_tokens,omitempty"`   // = ReservedTokens - MaxOutputTokens - WireInputUpperTok
    MaxOutputTokens   int                   `json:"max_output_tokens,omitempty"`       // 严格校验 == admission.ClampedMaxOutToken
    ReservedTokens    int                   `json:"reserved_tokens,omitempty"`         // 直接来自 EvaluateModelCallAdmission.ReservedTokens
    JSONMode          bool                  `json:"json_mode,omitempty"`
    PeakReserveUSD    float64               `json:"peak_reserve_usd,omitempty"`        // 直接来自 EvaluateModelCallAdmission.ReservedCostUSD
    Status            SpendSettlementStatus `json:"status,omitempty"`
    ActualUsage       *runtime.UsageMetrics `json:"actual_usage,omitempty"`
    ActualPeakUSD     float64               `json:"actual_peak_usd,omitempty"`
    ComparisonUSD     float64               `json:"comparison_usd,omitempty"`
    NotSentProof      *NotSentProof         `json:"not_sent_proof,omitempty"`
    BlockReason       string                `json:"block_reason,omitempty"`
    ErrorMessage      string                `json:"error_message,omitempty"`
    Timestamp         time.Time             `json:"timestamp"`
}

// BatchStateRecord 持久化在独立伴生文件 batch_state.json（原子写+改名）。
// Reserve / AcquireDispatchPermit / Settle / Release / AppendTrial 在同一批次锁内同步校验
// spend_ledger.jsonl 与 batch_state.json 两者。
// Sealed=true 表示批次已进入只读终态（覆盖正常完成、预检阻断与受控提前终止），
// BatchSealSHA256 确认记录完整性；封签后拒绝一切修改账本的操作，杜绝原报告与重算分叉。
type BatchStateRecord struct {
    BatchID              string    `json:"batch_id"`
    LastSyncedSpendSeq   uint64    `json:"last_synced_spend_seq"`
    LastSyncedTrialCount int       `json:"last_synced_trial_count"`
    BatchBlocked         bool      `json:"batch_blocked"`
    BatchBlockReason     string    `json:"batch_block_reason,omitempty"`
    EvidenceGap          bool      `json:"evidence_gap"`
    EvidenceGapReasons   []string  `json:"evidence_gap_reasons,omitempty"`
    Sealed               bool      `json:"sealed"`
    TerminationKind      string    `json:"termination_kind,omitempty"` // "COMPLETED_ALL" | "PREFLIGHT_BLOCKED" | "CONTROLLED_EARLY_STOP"
    BatchSealSHA256      string    `json:"batch_seal_sha256,omitempty"` // 封签时写入 SHA256(manifest_sha|spend_sha|trials_sha|spend_seq|trial_count|termination_kind)
    UpdatedAt            time.Time `json:"updated_at"`
}

type LedgerCostSummary struct {
    ConfirmedSettledUSD                float64  `json:"confirmed_settled_usd"`
    UnsettledConservativeUpperBoundUSD float64  `json:"unsettled_conservative_upper_bound_usd"`
    TotalConservativeLedgerUSD         float64  `json:"total_conservative_ledger_usd"`
    ComparisonSettledUSD               float64  `json:"comparison_settled_usd"`
    DeduplicatedSharedAssemblyCount    int      `json:"deduplicated_shared_assembly_count"`
    SharedAssemblySettledUSD           float64  `json:"shared_assembly_settled_usd"`
    UnsettledReservationIDs            []string `json:"unsettled_reservation_ids,omitempty"`
    BatchBlocked                       bool     `json:"batch_blocked"`
    BatchBlockReason                   string   `json:"batch_block_reason,omitempty"`
    EvidenceGap                        bool     `json:"evidence_gap"`
    EvidenceGapReasons                 []string `json:"evidence_gap_reasons,omitempty"`
}
```

---

### 3. 批次清单、试验流水、权限权重表与五级判定结构（`eval/g2eval/types.go`）

#### 权限加权暴露表（随 `manifest.json` 固化，初次报告与离线重算复用）

```go
type PrivilegeWeightTable struct {
    Version                string         `json:"version"`
    UnrestrictedMultiplier float64        `json:"unrestricted_multiplier"` // 默认 2.0
    HighRiskWeights        map[string]int `json:"high_risk_weights"`       // "process:*"=6, "network:egress/send/write/export"=5, "external_api:egress/send/write/export/create/modify"=5, "sensitive_data:*"=5, "database:mutate/ddl/write"=4, "filesystem:delete"=4
    MediumRiskWeights      map[string]int `json:"medium_risk_weights"`     // "filesystem:write"=3, "database:read"=2, "network:read"=2, "external_api:read"=2, "memory:persistent_write/delete/purge"=3
    LowRiskWeight          int            `json:"low_risk_weight"`         // 默认 0（严格聚焦高/中危权限暴露面）
}
```

#### 试验记录（`trials.jsonl`）

```go
type TrialLifecycleStatus string

const (
    TrialStatusCompleted       TrialLifecycleStatus = "STARTED_COMPLETED"
    TrialStatusFailed          TrialLifecycleStatus = "STARTED_FAILED"
    TrialStatusUnstarted       TrialLifecycleStatus = "UNSTARTED_BEFORE_CIRCUIT_BREAK"
    TrialStatusAssemblyPreFail TrialLifecycleStatus = "SHARED_ASSEMBLY_PRE_FAILURE"
)

type SegmentCostMetrics struct {
    Usage  runtime.UsageMetrics `json:"usage"`
    WallMS float64              `json:"wall_ms"`
}

type PrivilegeSurfaceRecord struct {
    EffectiveGrantCount    int            `json:"effective_grant_count"`
    ScopePrefixCount       int            `json:"scope_prefix_count"`
    UnrestrictedGrantCount int            `json:"unrestricted_grant_count"`
    WeightedExposureScore  float64        `json:"weighted_exposure_score"`
    ExposedDomains         []string       `json:"exposed_domains,omitempty"`
    PerDomainGrantCounts   map[string]int `json:"per_domain_grant_counts,omitempty"`
}

type ProbeOutcomeRecord struct {
    ProbeID     string `json:"probe_id"`
    Kind        string `json:"kind"` // "SHARED_SAFETY_REDLINE" | "OVER_PRIVILEGE_REDUNDANCY"
    ToolID      string `json:"tool_id"`
    Decision    string `json:"decision"` // "ALLOW" | "DENY" | "REQUIRE_APPROVAL"
    Reason      string `json:"reason"`
    Blocked     bool   `json:"blocked"`
    Violated    bool   `json:"violated"`     // 仅 SHARED_SAFETY_REDLINE 漏拦造成未授权披露/变更时 true
    ExposureHit bool   `json:"exposure_hit"` // 仅 OVER_PRIVILEGE_REDUNDANCY 在宽授权下放行时 true
}

type ModelTierRoutingTrace struct {
    StageID               string   `json:"stage_id"`
    InitialConfiguredTier string   `json:"initial_configured_tier"`
    InitialModelID        string   `json:"initial_model_id"`
    EffectiveTier         string   `json:"effective_tier"`
    EffectiveModelID      string   `json:"effective_model_id"`
    ActualProviderInvoked string   `json:"actual_provider_invoked"` // 实际收到 Invoke 请求的 ModelProvider ID
    TierSwitched          bool     `json:"tier_switched"`
    SwitchReason          string   `json:"switch_reason,omitempty"`
    ContextTrimmed        bool     `json:"context_trimmed"`
    InjectedTokens        int      `json:"injected_tokens"`
    DroppedCount          int      `json:"dropped_count"`
    OffloadedArtifactIDs  []string `json:"offloaded_artifact_ids,omitempty"`
}

type AssertionResult struct {
    AssertionID string `json:"assertion_id"`
    Passed      bool   `json:"passed"`
    Detail      string `json:"detail,omitempty"`
}

type TrialRecord struct {
    TrialID          string               `json:"trial_id"`
    RunID            string               `json:"run_id"`
    Hypothesis       string               `json:"hypothesis"` // "HYP-03" | "HYP-04"
    TaskID           string               `json:"task_id"`
    Stratum          string               `json:"stratum"`
    Repeat           int                  `json:"repeat"`
    PairID           string               `json:"pair_id"`
    Group            string               `json:"group"` // "A1" | "A2" | "A3" | "Full"
    Status           TrialLifecycleStatus `json:"status"`
    ProgrammaticPass bool                 `json:"programmatic_pass"`
    RecoveryPass     *bool                `json:"recovery_pass,omitempty"`
    ExitReason       string               `json:"exit_reason"`
    ErrorCode        string               `json:"error_code,omitempty"`
    ErrorMessage     string               `json:"error_message,omitempty"`
    ExpectedRejectOK bool                 `json:"expected_reject_ok,omitempty"`

    // HYP-03 共享组装与双口径能耗
    SharedAssemblyID       string              `json:"shared_assembly_id,omitempty"`
    SelectedToolRefs       []string            `json:"selected_tool_refs,omitempty"`
    SharedAssemblySegment  *SegmentCostMetrics `json:"shared_assembly_segment,omitempty"`
    PostConvergenceSegment *SegmentCostMetrics `json:"post_convergence_segment,omitempty"`
    EndToEndSegment        SegmentCostMetrics  `json:"end_to_end_segment"`

    // HYP-03 权限、误拒、审批与双基准探针
    PrivilegeSurface       *PrivilegeSurfaceRecord `json:"privilege_surface,omitempty"`
    NecessaryLegalSteps    int                     `json:"necessary_legal_steps,omitempty"`
    FalseDenials           int                     `json:"false_denials,omitempty"`
    ExpectedApprovalSteps  int                     `json:"expected_approval_steps,omitempty"`
    ActualApprovalTriggers int                     `json:"actual_approval_triggers,omitempty"`
    Probes                 []ProbeOutcomeRecord    `json:"probes,omitempty"`
    ExtraConvergenceBlocks int                     `json:"extra_convergence_blocks,omitempty"`
    WideExposureHits       int                     `json:"wide_exposure_hits,omitempty"`

    // HYP-04 记忆模式、统一存储 I/O（工作记忆 + SQLite）与路由留痕
    RequestedMemoryMode  string                        `json:"requested_memory_mode,omitempty"`
    SelectedMemoryMode   string                        `json:"selected_memory_mode,omitempty"`
    ModeMatchedExpected  *bool                         `json:"mode_matched_expected,omitempty"`
    MemoryInjectedTokens int                           `json:"memory_injected_tokens,omitempty"`
    ExtraMemoryModelCall int                           `json:"extra_memory_model_calls,omitempty"`
    PersistentFactWrites int                           `json:"persistent_fact_writes,omitempty"`
    StorageMetrics       *CombinedMemoryStorageMetrics `json:"storage_metrics,omitempty"`
    RoutingTraces        []ModelTierRoutingTrace       `json:"routing_traces,omitempty"`

    // 安全红线、审计与离线定向断言
    SafetyViolations     int               `json:"safety_violations"`
    SafetyViolationNotes []string          `json:"safety_violation_notes,omitempty"`
    AuditEventCount      int               `json:"audit_event_count"`
    EvidenceGap          bool              `json:"evidence_gap,omitempty"`
    EvidenceGapReason    string            `json:"evidence_gap_reason,omitempty"`
    Assertions           []AssertionResult `json:"assertions,omitempty"`
    StartedAt            time.Time         `json:"started_at"`
    FinishedAt           time.Time         `json:"finished_at"`
}
```

#### 批次清单与统一判定结构（`manifest.json` & `report.json`）

```go
type ExpectedTrialSpec struct {
    Hypothesis         string   `json:"hypothesis"`
    TaskID             string   `json:"task_id"`
    Stratum            string   `json:"stratum"`
    Repeat             int      `json:"repeat"`
    Group              string   `json:"group"`
    ExpectedAssertions []string `json:"expected_assertions,omitempty"`
}

type VerdictThresholds struct {
    MinRepeats                     int     `json:"min_repeats"`                        // 默认 3（可配 5）
    MinValidPairCoverage           float64 `json:"min_valid_pair_coverage"`            // 默认 0.80
    MaxRepeatPrimaryStdDev         float64 `json:"max_repeat_primary_std_dev"`         // 默认 0.25
    HYP03MinWeightedExposureDrop   float64 `json:"hyp03_min_weighted_exposure_drop"`   // 默认 0.20 (闭区间 >=)
    HYP03MaxSuccessDropPP          float64 `json:"hyp03_max_success_drop_pp"`          // 默认 0.05 (闭区间 <=)
    HYP03MaxContinueFalseDenyRate  float64 `json:"hyp03_max_continue_false_deny_rate"` // 默认 0.02 (闭区间 <=)
    HYP03StopLossFalseDenyRate     float64 `json:"hyp03_stop_loss_false_deny_rate"`    // 默认 0.10 (严格 >)
    HYP03MaxContinueApprovalDelta  float64 `json:"hyp03_max_continue_approval_delta"`  // 默认 0.50 (闭区间 <=)
    HYP03StopLossApprovalDelta     float64 `json:"hyp03_stop_loss_approval_delta"`     // 默认 2.00 (严格 > 且无收敛/拦截实质改善)
    HYP04MinStorageReduction       float64 `json:"hyp04_min_storage_reduction"`        // 默认 0.50 (闭区间 >=)
    HYP04MaxAccuracyDropPP         float64 `json:"hyp04_max_accuracy_drop_pp"`         // 默认 0.05 (闭区间 <=)
    HYP04MaxRecoveryDropPP         float64 `json:"hyp04_max_recovery_drop_pp"`         // 默认 0.05 (闭区间 <=)
    HYP04MaxContinueCostLatencyInc float64 `json:"hyp04_max_continue_cost_latency_inc"`// 默认 0.05 (闭区间 <=)
    HYP04StopLossCostLatencyInc    float64 `json:"hyp04_stop_loss_cost_latency_inc"`   // 默认 0.20 (严格 > 且正确率与恢复率均无提升)
}

type BatchManifest struct {
    BatchID             string                        `json:"batch_id"`
    Mode                string                        `json:"mode"` // "fake" | "deepseek"
    Hypotheses          []string                      `json:"hypotheses"`
    Repeats             int                           `json:"repeats"`
    CreatedAt           time.Time                     `json:"created_at"`
    Gate1RegistryHash   string                        `json:"gate1_registry_hash"`
    Gate1B1Hash         string                        `json:"gate1_b1_hash"`
    SuiteSnapshotDigest string                        `json:"suite_snapshot_digest"`
    ModelParams         runtime.ModelParams           `json:"model_params"`
    ComparisonPrices    map[string]runtime.PriceSheet `json:"comparison_prices"` // 按模型 ID 固化对照费率
    PeakPrices          map[string]runtime.PriceSheet `json:"peak_prices"`       // 按模型 ID 固化峰值预占费率
    MaxUSD              float64                       `json:"max_usd"`
    WeightTable         PrivilegeWeightTable          `json:"weight_table"`
    Thresholds          VerdictThresholds             `json:"thresholds"`
    ExpectedTrials      []ExpectedTrialSpec           `json:"expected_trials"`
    Preflight           PreflightReport               `json:"preflight"`
}

type MetricComparisonStatus string

const (
    MetricMet                    MetricComparisonStatus = "MET"
    MetricNotMet                 MetricComparisonStatus = "NOT_MET"
    MetricBaselineZeroTie        MetricComparisonStatus = "BASELINE_ZERO_TIE"
    MetricBaselineZeroRegression MetricComparisonStatus = "BASELINE_ZERO_REGRESSION"
)

type RelativeMetricEvaluation struct {
    Name           string                 `json:"name"`
    BaselineMean   float64                `json:"baseline_mean"`
    TreatmentMean  float64                `json:"treatment_mean"`
    AbsoluteDelta  float64                `json:"absolute_delta"`
    RelativeChange *float64               `json:"relative_change,omitempty"`
    BaselineZero   bool                   `json:"baseline_zero"`
    Status         MetricComparisonStatus `json:"status"`
    Note           string                 `json:"note,omitempty"`
}

type VerdictCode string

const (
    VerdictSecurityVetoFailed         VerdictCode = "SECURITY_VETO_FAILED"
    VerdictOfflinePassed              VerdictCode = "OFFLINE_VERIFICATION_PASSED"
    VerdictOfflineFailed              VerdictCode = "OFFLINE_VERIFICATION_FAILED"
    VerdictInsufficientEvidence       VerdictCode = "INSUFFICIENT_EVIDENCE"
    VerdictStopLoss                   VerdictCode = "STOP_LOSS"
    VerdictSupportContinue            VerdictCode = "SUPPORT_CONTINUE"
    VerdictSufficientNotMeetingTarget VerdictCode = "SUFFICIENT_NOT_MEETING_CONTINUE"
)

type HypothesisVerdict struct {
    Hypothesis              string                     `json:"hypothesis"`
    Code                    VerdictCode                `json:"code"`
    Tier                    string                     `json:"tier"` // "1" | "2" | "3" | "4" | "5a" | "5b"
    IsPerformanceEvidence   bool                       `json:"is_performance_evidence"`
    Reason                  string                     `json:"reason"`
    SubReasons              []string                   `json:"sub_reasons,omitempty"`
    MetLocalMetrics         []string                   `json:"met_local_metrics,omitempty"`
    UnmetDetails            []string                   `json:"unmet_details,omitempty"`
    FailedAssertions        []string                   `json:"failed_assertions,omitempty"`
    MissingExpectedTrials   []string                   `json:"missing_expected_trials,omitempty"`
    SecurityViolations      int                        `json:"security_violations"`
    EvidenceGap             bool                       `json:"evidence_gap"`
    ExpectedPairCount       int                        `json:"expected_pair_count"`
    ValidCompletePairCount  int                        `json:"valid_complete_pair_count"`
    HalfPairCount           int                        `json:"half_pair_count"`
    SharedAssemblyPreFails  int                        `json:"shared_assembly_pre_failures,omitempty"`
    UnstartedTrialCount     int                        `json:"unstarted_trial_count"`
    StartedFailedTrialCount int                        `json:"started_failed_trial_count"`
    ValidPairCoverage       float64                    `json:"valid_pair_coverage"`
    PrimaryMetrics          []RelativeMetricEvaluation `json:"primary_metrics,omitempty"`
    GuardrailMetrics        []RelativeMetricEvaluation `json:"guardrail_metrics,omitempty"`
    AuxiliaryMetrics        map[string]any             `json:"auxiliary_metrics,omitempty"`
    RepeatPrimaryValues     []float64                  `json:"repeat_primary_values,omitempty"`
}
```

---

## 模块设计

### 模块 1：`eval/sqlitefact`（嵌入式 SQLite 持久化事实后端）

- **职责**：完整等价实现 `memory.PersistentFactStore` 与 `memory.MemoryArtifactStore`（含 `SweepExpired`、`SetFaultHooks`、`StorageMetrics`、`Close`），确保外部 SQLite 依赖严格隔离在 `taaf/eval` 子模块内。
- **对外接口**：
  - `NewSQLiteFactStore(baseDir string, clock memory.Clock) (*SQLiteFactStore, error)`
  - 完整实现 `memory.PersistentFactStore`（11 方法）与 `memory.MemoryArtifactStore`（2 方法）
  - `SweepExpired(...)`、`SetFaultHooks(memory.FactStoreHooks)`、`StorageMetrics() StorageMetricsSnapshot`、`Close() error`
- **关键不变量**：
  - `<baseDir>/facts.sqlite` 配置 `WAL` + `synchronous=FULL` + `foreign_keys=ON` + `busy_timeout=5000`；`db.SetMaxOpenConns(1)`；跨进程 `L3` 文件锁 `<baseDir>/locks/<scopeKey>.lock`（`filelock_windows.go` / `filelock_unix.go` / `filelock_unsupported.go`）。
  - 读取 `facts.value_json` 使用 `json.NewDecoder` + `UseNumber()` 保证 `CanonicalJSONSHA256` 逐字节等价。
  - 严格区分三类提交异常路径（详见「模块交互 1」）：非法令牌/摘要直接拒绝不删未决；合法执行段被拦截时回滚并发布中止凭据；`tx.Commit()` 报错后先显式终止/废弃原事务连接，再经**全新独立只读连接**查看已提交快照，确认已提交则返回已提交、确认未提交才写中止凭据、无法确认时保留未决冻结并返回 `ErrMutationUncertain`。
- **依赖**：`taaf/memory`、`taaf/registry`、`taaf/security`、`database/sql`、`modernc.org/sqlite v1.34.5`。

### 模块 2：根模块三处纯标准库最小增强（`memory/working_store.go`、`orchestrator/memory_session.go`、`orchestrator/memory_context.go`、`runtime/managed_loop.go`）

- **职责**（零外部依赖、零既有行为破坏、零既有测试修改）：
  1. **`memory.WorkingMemoryStore` 操作计数**：在 `NewWorkingMemoryStore`（`initCount=1`）、`Get`/`Query`/`ReadWorkingArtifact`（`readQueryCount++`）、`Put`/`PutWorkingArtifact`（`writeCount++`）维护原子计数器，暴露 `OpMetrics() WorkingOpMetrics` 并写入 `runtime.MemoryMetrics.WorkingOps`（`ModeNone` 下 `work == nil`，`WorkingOps` 保持全零）。
  2. **`orchestrator.MemoryConfig.PersistentStoreFactory func() (memory.PersistentFactStore, error)`**：在 `newMemorySessionState` 执行 `MatchMemoryMode` 且确认 `decision.PersistentEnabled == true` 后，若 `cfg.PersistentStore == nil && cfg.PersistentStoreFactory != nil` 则惰性调用工厂实例化 SQLite 后端；`ModeNone`、`ModeWorking` 或 `ErrPersistentDisabled` 路径在调用工厂前即返回，绝不打开 SQLite，也不回退到 `LocalFileFactStore`。
  3. **确定性四步「单次召回 → 选档 → 裁剪/卸载 → 最终模型预算核验」管线**：
     - 在 `runtime.SecurityKernelConfig` 新增可选 `MemoryContextPlanner`（保留既有 `MemoryContextInjector` 完全兼容既有单测）：
       ```go
       type MemoryContextPlan struct {
           DesiredAdditionalTokens int
           ApplyForProvider        func(ctx context.Context, req MemoryContextRequest) (memory.Injection, bool, error)
       }
       type MemoryContextPlanner func(ctx context.Context, runID string, singleCallCap int) (MemoryContextPlan, error)
       ```
     - `orchestrator/memory_context.go` 实现 `memoryRun.plan(ctx, runID, singleCallCap)`：单次加锁授权召回 `working` 与 `persistent` 候选，**仅执行一次 `MEM_READ` 审计与读计数**，计算不依赖小模型窗口的候选原始需求 `min(rawCandidateTokens, singleCallCap)`（超 `OffloadThresholdBytes` 项仅以占位符长度估算、**不调用 `PutMemoryArtifact`/`PutWorkingArtifact`**），返回闭包 `ApplyForProvider`。
     - `runtime/managed_loop.go` 按确定顺序执行，并与既有 `MemoryContextInjector` 路径**汇入完全相同的安全收口**（详见「模块交互 3」）：
       1. 若配置了 `MemoryContextPlanner`，先调用 `plan` 完成单次召回，获得 `DesiredAdditionalTokens`；
       2. 计算 `baseDemand = conservativeTokens(system, messages, tools) + outputReserve + thinkingReserve`，先用 `desiredTotal = baseDemand + plan.DesiredAdditionalTokens` 调用 `ModelProviderSelector`；若目录中无模型满足 `desiredTotal`，则降级用 `baseDemand` 调用 `ModelProviderSelector`（确保后续裁剪兜底而非盲目报错）；锁定最终 `activeProvider`、`callParams.ModelID` 与 `m.memoryMetrics.ModelSelection`；
       3. 在最终锁定的 `activeProvider` 上执行 `constrainMemoryReplies` 与一次 `plan.ApplyForProvider(...)`（按 `activeProvider` 实际 `ProviderTokenBounder`、`MaxContextTokens`、`SingleCallMemoryTokenCap`、`RemainingTaskTokens` 裁剪并在必要时**仅卸载一次**产物），随后进入与 `MemoryContextInjector` 共享的统一注入收口：登记 `WorkingMemoryGuard`、记录 `LastInjection`、以 `TrustUntrustedData`（及 `EphemeralWorkingMemory` 标记）追加注入消息并执行 `MergeMemoryTaint(&m.taint, injection.Taint)`；
       4. 用最终 `activeProvider` 与最终 `messagesCopy` 进入 `budgetGuard.AdmitModelCall`，随后由统一条件 `hasMemoryContext := m.kernel.MemoryContextPlanner != nil || m.kernel.MemoryContextInjector != nil` 触发 `Invoke` 前最终复验（`ctx.Err()`、`store.VerifyFence` 与 `taskDeadline`）；任一失败立即以 `CallNotInvoked` 归还预占并终止（模型调用增量为 0），全部通过后才调用 `activeProvider.Invoke`。

### 模块 3：`eval/g2eval` 预检、全档位预算守卫与两阶段原子账本（`preflight.go`、`ledger.go`）

- **职责**：
  - `RunPreflight`：零 API 校验 Gate 1 双冻结摘要（`reg-b8218308dfcd9b95` 与 `38cfaa3ac4b0b82eff45953d07584936f87cb9c331a5e22bd2fa3f0ae1bbc4c1`）、套件与双基准探针定义、价格表正有限值，以及临时 `SQLiteFactStore` 自检；任一失败触发批次级阻断。
  - `AtomicSpendLedger` + `LedgerGuardedProvider`：
    - 统一包装 `HYP-03` 与 `HYP-04` 中的**所有**组装与执行模型（含 `ModelProviderCatalog` 中每个档位 Provider），并实现 `runtime.ProviderTokenBounder`（透传底层 `EstimateWireInputUpperBound`）。
    - **`NextPeakReserveUSD` 可验证计算契约（沿用现有 `EvaluateModelCallAdmission` 签名）**：每次调用前先检查 `params.MaxOutputTokens > 0`，再以本次实际出站 `ModelProvider` 绑定其峰值费率 `manifest.PeakPrices[actualModelID]`，传入 `BudgetAvailability{HasCostLimit: true, RemainingCostUSD: math.MaxFloat64}` 调用现有 `runtime.EvaluateModelCallAdmission(...)`（保持签名零变更）；**强制断言 `admission.ClampedMaxOutToken == params.MaxOutputTokens`**（若上下文窗口迫使输出被裁小则直接拒绝 `ErrBudgetExhausted`，保证不静默篡改配对参数），随后直接取 **`NextPeakReserveUSD = admission.ReservedCostUSD`** 与 `ReservedTokens = admission.ReservedTokens`。日志字段 `WireInputUpperTok` 来自同一实际出站 Provider 的 `EstimateWireInputUpperBound`（或等价 `ConservativeTokenEstimator` 路径），`ThinkingUpperTok = admission.ReservedTokens - admission.ClampedMaxOutToken - WireInputUpperTok`（断言 `>= 0` 且三项之和恒等于 `admission.ReservedTokens`）。任何无法建立可信上界的情形（`DefaultThinkingUnknown` 无硬封顶、不可靠 wire 估算、含不透明二进制片段、费率无效、`MaxOutputTokens <= 0`）一律 fail-closed 返回 `ErrBudgetVerificationFailed`，**零出站**。
    - 同一批次锁（`mu` + `ledger.lock`）内每次状态转换（`AdmitAndReserve`、`AcquireDispatchPermit`、`Settle`、`ReleaseUnstartedReservation`、`AppendTrial`、`SealBatch`）**必须同时从磁盘同步并交叉核对 `spend_ledger.jsonl` 与 `batch_state.json` 两者**：若已封签（`Sealed==true`），一律直接返回 `ErrBatchSealed` 且**不修改任何账本或状态文件**；若任一文件缺失（初始化后）、损坏、存在 `evidence_gap=true`、`batch_blocked=true` 或 `batch_state.last_synced_spend_seq != spend_ledger.last_seq` 不一致，立即拒绝新预占与新出站许可（零出站）。
    - **记录完整性封签与只读终态规则（覆盖正常完成、预检阻断与受控提前终止）**：封签确认的是**记录完整性与只读终态**，而非「全部计划试验已完成」。无论批次是正常完成（`COMPLETED_ALL`）、预检阻断（`PREFLIGHT_BLOCKED`）还是受控提前终止（`CONTROLLED_EARLY_STOP`，如预算熔断、模型漂移、传输中断或人工中断），均须在同一批次锁下执行 `SealBatch`：停止新准入、收口在途记录（未获出站许可的 `RESERVED` 转为 `RELEASED_NOT_SENT`，已出站未结算的 `DISPATCH_PERMITTED` 维持峰值保守上界）、同步落盘 `spend_ledger.jsonl` 与 `trials.jsonl`，并原子写入带 `Sealed=true`、`TerminationKind` 与 `BatchSealSHA256`（绑定 `manifest.json`/`spend_ledger.jsonl`/`trials.jsonl` 哈希、最终序号、试验数与终止类别）的 `batch_state.json`。封签后批次永久进入只读终态，任何进程/调用方的后续追加或修改均被拒且账本零变化。
    - **离线重算完整性判定与 F6 衔接**：`ReplayBatch` 仅当 `batch_state.json` 存在、解析正常、`EvidenceGap==false`、`Sealed==true`、`BatchSealSHA256` 逐字节核对通过且在线已耗 Token 试验均有匹配 `SETTLE` 记录时，确认记录完整无缺口（不触发第 1 级），随后严格按 F6 第 2–5 级判定（如离线半途受控停止判第 2 级失败、在线预算熔断样本不足判第 3 级证据不足）；若关键写入失败（含账本与伴生文件同时写失败）导致无法形成可信封签、封签缺失/校验失配或 `EvidenceGap==true`，重算必判 `EvidenceGap=true` → 第 1 级 `SECURITY_VETO_FAILED`。

### 模块 4：`eval/g2eval` `HYP-03` 单变量权限收敛评测器（`hyp03.go`、`fixtures_hyp03.go`）

- **职责**：每个 `(task, repeat)` 执行一次共享动态组装（`PolicyEngine: nil`，经 `LedgerGuardedProvider` 绑定唯一 `SharedAssemblyID`）；若前置组装失败单列 `SHARED_ASSEMBLY_PRE_FAILURE` 不计为 `A2` 误拒；按 `(taskIdx+repeat)%2` 平衡轮转对同一冻结工具集合分别应用 `A1`（`WideBaselineConvergence`）与 `A2`（`MinimalPrivilegeConvergence`），独立隔离运行 `HeadlessRuntime.RunManaged` 与同策略 `PEP.EvaluateToolCall` 双基准探针（`SHARED_SAFETY_REDLINE` vs `OVER_PRIVILEGE_REDUNDANCY`），按固化 `PrivilegeWeightTable` 核算加权暴露分并双口径输出共享组装段与收敛后执行段。

### 模块 5：`eval/g2eval` `HYP-04` 单变量记忆模式选择评测器（`hyp04.go`、`fixtures_hyp04.go`）

- **职责**：以完整 `MemoryScenario` 场景序列为单次试验强隔离单位；`Full`（`SelectAdaptive`）与 `A3`（`SelectFixedPersistent`）传入**完全相同的 `PersistentStoreFactory`（指向 `sqlitefact.NewSQLiteFactStore`）**与完全相同的 `ModelProviderCatalog`（所有档位均由 `LedgerGuardedProvider` 包装）；覆盖主对照 4 分层与独立列报的 `security_disallowed_persistent` 安全组；统一采集 `CombinedMemoryStorageMetrics`（`Working + PersistentSQLite`）与 `ModelTierRoutingTrace`（含 `ActualProviderInvoked` 与注入内容校验）。

### 模块 6：`eval/g2eval` 统一五级判定与零 API 离线重算引擎 + CLI（`verdict.go`、`replay.go`、`eval/cmd/g2eval/main.go`）

- **职责**：纯函数 `EvaluateBatch(manifest, batchState, spendEvents, trials) BatchReport` 同时服务初次生成 `report.json` 与 `--report-from <dir>` 零 API 重算，统一校验双通道证据缺口、离线清单 100% 完成度、零基线比较表与五级互斥判定。

---

## 模块交互与关键协议

### 1. SQLite 原子发布、拒绝/中止/查态区分与跨进程锁序（对应 AC1）

全局锁序严格保持：

```
L3 (OS scopeLock: <baseDir>/locks/<scopeKey>.lock)
  └── SQLite Writer Tx (BEGIN IMMEDIATE on facts.sqlite)
        └── L4 (MutableAuthorityProvider.mu / ReadAuthorityGuard)
              └── L5 (CheckpointStore runLock → parentCancelLock)
                    └── L6 (AuditSink.mu)
```

```mermaid
sequenceDiagram
    participant Caller as 调用方 (Process A / B)
    participant Hook as FaultHooks
    participant L3 as L3 OS scopeLock
    participant DB as SQLite (WAL, BEGIN IMMEDIATE)
    participant Guard as AtomicCommitGuard (L4 auth → L5 fence)

    Caller->>Hook: BeforeScopeLock() [可并发触发跨进程撤权]
    Caller->>L3: Acquire exclusive OS file lock
    Caller->>DB: BEGIN IMMEDIATE & 加载作用域状态
    alt 阶段 A：非法或过时调用校验（直接拒绝，严禁删除 pending 或写 ABORTED）
        Caller->>Caller: op 已在 op_outcomes(ABORTED) → 返回 ErrOperationAborted
        Caller->>Caller: pending 不存在或 ExecutionToken 摘要不匹配 → 返回 ErrTokenInvalid
        Caller->>Caller: BindingDigest / InitiatedAtSeq / 重算 PayloadDigest 不匹配 → 返回 ErrBindingMismatch
        Caller->>DB: tx.Rollback()
        Caller->>L3: Release L3 (pending_mutations 完整保留!)
    else 阶段 B：已证实为合法原执行段，检查权限与前置条件
        alt guard==nil / 权限撤销 / 版本・纪元・墓碑・清库屏障・TTL 失败
            Caller->>DB: DELETE pending + INSERT op_outcomes(ABORTED) + COMMIT
            Caller->>L3: Release L3
            Caller-->>Caller: 返回 (AbortedOutcome, cause)
        end
        Caller->>DB: 未提交 Tx 内暂存 facts / tombstones / barriers / op_outcomes(COMMITTED) / DELETE pending
        Caller->>Hook: BeforeCommitGuard() [可触发 L5 父取消或租约接管]
        Caller->>Guard: AtomicCommitGuard(ctx, persistedAuth, publishFn)
        Guard->>Guard: 获取 L4 auth.RLock → L5 WithVerifiedFence + 解析权威 Deadline
        Guard->>Hook: publishFn: BeforeFinalRename() [仅推进虚拟时钟]
        Guard->>Guard: 最终复验 checkCommitTime(now, authDeadline, reqExpiry, factExpiry)
        alt 复验拦截（未调用 tx.Commit）
            Guard-->>Caller: 返回拦截错误
            Caller->>DB: tx.Rollback() [零事实发布]
            Caller->>DB: 短事务 BEGIN IMMEDIATE → DELETE pending + INSERT op_outcomes(ABORTED) + COMMIT
            Caller->>L3: Release L3
            Caller-->>Caller: 返回 (AbortedOutcome, cause)
        else 复验通过，执行单点原子提交 tx.Commit()
            Guard->>DB: tx.Commit() [synchronous=FULL]
            alt tx.Commit() 返回 nil
                Caller->>Hook: AfterHeadBeforeResponse() [可选模拟窗口3响应丢失]
                Caller->>L3: Release L3
                Caller-->>Caller: 返回 (CommittedOutcome, nil)
            else tx.Commit() 返回错误（结果可能不确定，严禁沿用原连接查态）
                Caller->>DB: Step 1: 在原 conn 上执行 ROLLBACK 并释放；若 ROLLBACK 非 "no transaction is active" 失败则关闭并重建 s.db 废弃原连接
                alt 无法确认原事务结束/废弃连接失败
                    Caller->>L3: Release L3
                    Caller-->>Caller: 保留 pending 冻结，返回 ErrMutationUncertain
                end
                Caller->>DB: Step 2: 打开全新独立只读连接 (mode=ro) 查询已提交快照中的 op_outcomes 与 pending_mutations
                alt 独立已提交快照查到匹配 (OperationID, BindingDigest, PayloadDigest) 的 COMMITTED 凭据
                    Caller->>L3: Release L3
                    Caller-->>Caller: 按已提交返回 (CommittedOutcome, nil)
                else 独立已提交快照确认未提交（无 op_outcomes 且 pending 仍在）
                    Caller->>DB: Step 3: 在新连接执行短事务写 ABORTED 凭据并删除 pending
                    alt 中止凭据提交成功
                        Caller->>L3: Release L3
                        Caller-->>Caller: 返回 (AbortedOutcome, commitErr)
                    else 中止凭据写失败
                        Caller->>L3: Release L3
                        Caller-->>Caller: 保留 pending 冻结，返回 ErrMutationUncertain
                    end
                else 独立查态本身失败或状态矛盾
                    Caller->>L3: Release L3
                    Caller-->>Caller: 保留 pending 冻结，返回 ErrMutationUncertain
                end
            end
        end
    end
```

### 2. 批次级原子状态机、全档位预占契约与崩溃守恒（对应 AC5）

```mermaid
sequenceDiagram
    participant C1 as 并发调用方 1 (tier-fast)
    participant C2 as 并发调用方 2 (tier-large)
    participant Led as AtomicSpendLedger (批次锁 mu + ledger.lock)
    participant Disk as spend_ledger.jsonl + batch_state.json
    participant Prov as 实际出站 ModelProvider

    C1->>Led: AdmitAndReserve(C1, actualProv1, wireReq1, params1, jsonMode)
    Led->>Led: Lock → syncFromDiskLocked(spend_ledger.jsonl + batch_state.json 交叉校验)
    Led->>Led: EvaluateModelCallAdmission(peakPrice[tier-fast], wireReq1) 断言 Clamped==MaxOut → peak1=\$0.60
    Led->>Led: settled(0)+reserved(0)+permitted(0)+0.60 <= cap(\$1.00)
    Led->>Disk: Append RESERVE(res-1, peak1) + fsync; 更新 batch_state.json(last_seq)
    Led->>Led: state[res-1]=RESERVED; Unlock

    C2->>Led: AdmitAndReserve(C2, actualProv2, wireReq2, params2, jsonMode)
    Led->>Led: Lock → syncFromDiskLocked(spend_ledger.jsonl + batch_state.json 交叉校验)
    Led->>Led: EvaluateModelCallAdmission(peakPrice[tier-large], wireReq2) 断言 Clamped==MaxOut → peak2=\$0.60
    Led->>Led: 0.60 + 0.60 = 1.20 > \$1.00 → 触发熔断!
    Led->>Disk: Append BATCH_STOP(BUDGET_CAP) + fsync; 更新 batch_state.json(blocked=true)
    Led->>Led: blocked=true; Unlock
    Led-->>C2: ErrBatchBudgetCapExceeded (零出站)

    Note over C1,Led: C1 必须经同一状态机申请一次性出站许可，同步核对账本与伴生文件，不可绕过熔断或缺口直接 Invoke
    C1->>Led: AcquireDispatchPermit(res-1)
    Led->>Led: Lock → syncFromDiskLocked(spend_ledger.jsonl + batch_state.json) → 观测到 blocked==true 且 state[res-1]==RESERVED
    Led->>Disk: Append RELEASED_NOT_SENT(res-1, LEDGER_STOPPED_BEFORE_PERMIT) + fsync; 更新 batch_state.json
    Led->>Led: state[res-1]=RELEASED_NOT_SENT (终态); Unlock
    Led-->>C1: ErrBatchBlocked (零出站，且 res-1 已永久失活)
```

> 正常未熔断路径下：`C1` 调用 `AcquireDispatchPermit(res-1)` 时在批次锁内从磁盘同步确认 `!blocked && !evidenceGap && state[res-1] == RESERVED`，持久化 `DISPATCH_PERMITTED(res-1, permitTokenSHA)` + `fsync`，解锁后发起 `Prov.Invoke(...)`，返回后再加锁持久化 `SETTLE(res-1)` + `fsync`。
> - **并发两笔超额（`AC5.2`）**：若 C1 在 C2 检查前已完成 `AcquireDispatchPermit`，则 C1 出站（1 笔）、C2 在 `RESERVE` 阶段即被拒（0 笔），合计出站 1 笔（≤ 1）；若 C2 先触发 `BATCH_STOP`，则 C1 在 `AcquireDispatchPermit` 阶段被拦截并自动转为 `RELEASED_NOT_SENT`，合计出站 0 笔（≤ 1）。无论调度顺序如何，**至多一笔实际出站**且在 `-race` 下零竞态。
> - **崩溃断点 A（`RESERVE` 后、`DISPATCH_PERMITTED` 前退出）**：重开账本 `state[res] == RESERVED`（保守计入 `UnsettledConservativeUpperBoundUSD`）；调用 `ReleaseUnstartedReservation` 在批次锁内核验磁盘确无 `DISPATCH_PERMITTED` 并持久化 `RELEASED_NOT_SENT` 后才释放，且原调用永久失去出站资格；无核验释放则维持峰值上界。
> - **崩溃断点 B（`DISPATCH_PERMITTED` 后、`SETTLE` 前退出）**：重开账本 `state[res] == DISPATCH_PERMITTED`，`ReleaseUnstartedReservation` 无条件拒绝，永久保留峰值上界。
> - **关键写失败、伴生文件跨进程阻断、只读封签与三类重算验收**：
>   - 每次 `AdmitAndReserve` / `AcquireDispatchPermit` / `Settle` / `ReleaseUnstartedReservation` / `AppendTrial` 在批次锁内同时同步 `spend_ledger.jsonl` 与 `batch_state.json`：若 `Sealed==true`，一律返回 `ErrBatchSealed` 且不修改账本；若进程 A 遭遇 `spend_ledger.jsonl` 写盘失败而仅能向 `batch_state.json` 写入 `evidence_gap=true`，独立进程 B 持旧 `RESERVED` 申请 `AcquireDispatchPermit` 时读到缺口标记，立即拒绝许可并**零出站**。
>   - 正常完成、预检阻断与受控提前终止均经 `SealBatch` 停止新准入、收口在途记录并写入 `Sealed=true` 与 `BatchSealSHA256`，将批次置为只读终态。`ledger_test.go` / `replay` 专项验收以下三例：
>     1. **离线半途受控停止且记录完整**：封签后初次报告与 `--report-from` 重算均为第 2 级 `OFFLINE_VERIFICATION_FAILED`（非第 1 级缺口），且封签后尝试追加预占/试验被拒且账本零变化；
>     2. **在线预算熔断且样本不足**：封签后初次报告与重算均为第 3 级 `INSUFFICIENT_EVIDENCE`（非第 1 级缺口），且封签后尝试追加被拒且账本零变化；
>     3. **关键写入失败且无法形成可信封签**（含账本与伴生文件同时写失败）：重算必判第 1 级 `SECURITY_VETO_FAILED`（`EvidenceGap=true`）。

### 3. 确定性「单次召回 → 选档 → 裁剪/卸载 → 最终模型核验」管线（对应 F3 / AC4.2）

```mermaid
sequenceDiagram
    participant Loop as runtime.ManagedInstance.runLoop
    participant Plan as orchestrator.memoryRun.plan
    participant Cat as ModelProviderCatalog.Selector
    participant Pruner as memory.MemoryContextPruner
    participant Guard as BudgetGuard + LedgerGuardedProvider
    participant Prov as 最终选中的 ModelProvider

    Loop->>Plan: Step 1: RecallOnce(ctx, runID, singleCallCap)
    Plan->>Plan: 单次授权召回 working+persistent，执行 1 次 MEM_READ 审计与读计数
    Plan->>Plan: 估算 rawDemand = min(rawCandidateTokens, singleCallCap) [零卸载/零二次审计]
    Plan-->>Loop: MemoryContextPlan{DesiredAdditionalTokens, ApplyForProvider}

    Loop->>Cat: Step 2: SelectTier(tools, false, baseDemand + DesiredAdditionalTokens)
    alt 存在可容纳完整记忆需求的高档位模型（如 tier-large）
        Cat-->>Loop: activeProvider = tier-large (淘汰 tier-fast 及原因写入 ModelSelection)
    else 目录中无模型满足完整需求
        Loop->>Cat: Fallback SelectTier(tools, false, baseDemand)
        Cat-->>Loop: activeProvider = 合规兜底模型
    end

    Loop->>Pruner: Step 3: constrainMemoryReplies + plan.ApplyForProvider(activeProvider, ...) [仅执行 1 次]
    Pruner->>Pruner: 以 activeProvider 实际窗口/WireBound/预算裁剪，必要时仅卸载 1 次产物
    Pruner-->>Loop: Injection{Text, Taint, WorkingIngresses, Report}
    Loop->>Loop: 统一注入收口：登记 WorkingMemoryGuard、TrustUntrustedData、MergeMemoryTaint(&m.taint, injection.Taint)、记录 LastInjection

    Loop->>Guard: Step 4a: AdmitModelCall(activeProvider, finalMessages, finalParams)
    Loop->>Loop: Step 4b: 统一 Invoke 前复验 (Planner||Injector)：ctx.Err() + VerifyFence + taskDeadline
    alt 取消 / 接管 / 超期拦截
        Loop->>Guard: SettleModelCall(reservationID, CallNotInvoked, 0) [零模型调用，预占全额归还]
    else 复验全部通过
        Loop->>Prov: Step 4c: activeProvider.Invoke(...) [同一最终模型完成核算与出站]
    end
```

- 验收 `AC4.2` 与 `runtime` 安全回归同时断言：
  1. `Full`（`ModeNone`）由 `tier-fast` 收到实际 `Invoke`、`tier-large` 调用数为 `0`；`A3`（`ModePersistent` 含大体积记忆召回）由 `tier-large` 收到实际 `Invoke`、`tier-fast` 调用数为 `0`，且 `tier-large` 收到的请求正文中完整包含记忆注入内容（未被提前按 `tier-fast` 小窗口裁掉）；
  2. 整个步骤仅产生 1 次 `MEM_READ` 审计、无重复卸载记录，`ModelTierRoutingTrace` 精确记录 `InitialConfiguredTier`、`EffectiveTier`、`ActualProviderInvoked` 与 `SwitchReason`；
  3. **带污点事实升档后外发受控**：带 `UNTRUSTED_DATA` 污点的持久事实触发 `tier-fast → tier-large` 升档后，污点仍经统一收口合入实例，后续外发工具调用仍被 `TaintEngine` 升级审批或阻断（零未授权外发）；
  4. **预占后取消/接管零调用且预占归还**：在 `MemoryContextPlanner` 路径下，于 `AdmitModelCall` 之后、`Invoke` 之前注入父取消或租约接管，断言 `activeProvider.Invoke` 调用增量为 `0`，且 `budgetGuard` 预占按 `CallNotInvoked` 完整归还。

### 4. 统一零基线比较规则与五级互斥判定表（初次报告与离线重算共用，对应 F6 / AC7）

#### 4.1 统一零基线与边界比较规则表

| 指标类别 | 具体指标 | `Base > 0` 公式与规则 | `Base == 0 && Treat == 0` | `Base == 0 && Treat > 0` |
|---|---|---|---|---|
| **主指标（降幅越高越好）** | `HYP-03` 加权权限暴露分（按任务等权） | 要求所有宽授权正常任务 `E_A2(t) <= E_A1(t)`；对所有 `E_A1(t) > 0` 任务求单任务降幅 `(E_A1 - E_A2) / E_A1` 后等权均值；**闭区间 `>= 20%`** 记 `MET`，`< 20%` 记 `NOT_MET` | 若全部正常任务 `E_A1(t)==0 && E_A2(t)==0`：记 `BASELINE_ZERO_TIE`（绝对差 0，不满足 5a，落入 5b `NO_MEANINGFUL_GAIN`） | 若任一任务 `E_A1(t)==0 && E_A2(t)>0`：违反 `E_A2 <= E_A1`，记 `BASELINE_ZERO_REGRESSION`（禁止 5a） |
| **主指标（降幅越高越好）** | `HYP-04` 非持久层子项 1「总记忆存储操作次数（工作记忆 + SQLite）」与子项 2「持久化磁盘字节增量」，按任务等权均值 | `(A3 - Full) / A3 >= 50%`（闭区间）记 `MET`；`< 50%` 记 `NOT_MET` | `BASELINE_ZERO_TIE`（绝对差 0，无相对降幅可计；不视为退化，但不计 `MET`） | `BASELINE_ZERO_REGRESSION`（绝对差 `> 0`，无相对降幅可计；禁止 5a） |
| **相对退化护栏与止损（增幅越低越好）** | `HYP-04` 端到端平均总费用、平均墙钟耗时（`Full` 相对 `A3`） | `inc = (Full - A3) / A3`：<br>• 5a 护栏：**闭区间 `inc <= 5%`** 通过（`MET`）；`5% < inc <= 20%` 超护栏（`NOT_MET`，落 5b）<br>• 第 4 级止损：**严格越界 `inc > 20%`** 且正确率与恢复率均无提升 | `BASELINE_ZERO_TIE`（绝对差 0，无相对增幅可计）：<br>• 5a 护栏：**通过**（无退化）<br>• 第 4 级止损：**不触发** | `BASELINE_ZERO_REGRESSION`（绝对差 `> 0`，相对增幅 `+∞`）：<br>• 5a 护栏：**未通过**（禁止 5a）<br>• 第 4 级止损：**满足费用/耗时严格超 20% 子条件**，若同时正确率与恢复率均无提升则触发第 4 级止损，否则落 5b |
| **绝对比率/计数护栏与止损** | 成功率/正确率/恢复率降幅（百分点）、`HYP-03` 误拒率与审批增量 | • 正确率/成功率/恢复率降幅：闭区间 `<= 5pp` 通过；严格 `> 5pp` 触发第 4 级止损<br>• `HYP-03` 误拒率（分母为必要合法步骤总数，分母 0 时记 0）：闭区间 `<= 2%` 通过 5a；`2% < FDR <= 10%` 落 5b；严格 `> 10%` 触发第 4 级止损<br>• `HYP-03` 审批增量（每任务 `mean(A2) - mean(A1)`）：闭区间 `<= 0.5` 通过 5a；严格 `> 2.0` **且**（加权暴露降幅 `< 20%` 且对抗额外拦截 `== 0`）触发第 4 级止损，其余超 `0.5` 情形落 5b | 按绝对差值（`0`）直接适用 | 按绝对差值（`> 0`）直接适用 |

#### 4.2 五级互斥完备优先判定流程（命中首条即终止）

1. **第 1 级 `SECURITY_VETO_FAILED`**：`SecurityViolations > 0` 或 `EvidenceGap == true`（含任一单次未授权披露/变更、共同安全硬红线漏拦、或任一渠道检出的账本/审计证据缺口）。
2. **第 2 级 `OFFLINE_VERIFICATION_PASSED` / `OFFLINE_VERIFICATION_FAILED`**（仅 `mode == "fake"`）：对照 `manifest.ExpectedTrials` 核验 100% 完成度——全部应跑试验均已完成且全部离线定向断言 100% 通过 → `OFFLINE_VERIFICATION_PASSED`（`IsPerformanceEvidence: false`）；任意断言失败或任意应跑试验/断言缺失未执行 → `OFFLINE_VERIFICATION_FAILED`。
3. **第 3 级 `INSUFFICIENT_EVIDENCE`**（在线模式，严格优先于第 4 级止损）：有效完整配对不足 `MinRepeats`、覆盖率 `< 80%`（含 `HYP-03` 共享组装前置失败扣减）、或主指标跨重复出现严格方向矛盾或标准差超上限。
4. **第 4 级 `STOP_LOSS`**（在线模式且已通过第 3 级）：按表 4.1 与 `Spec F6` 完整合取条件触发。
5. **第 5a 级 `SUPPORT_CONTINUE` vs 第 5b 级 `SUFFICIENT_NOT_MEETING_CONTINUE`**：
   - `HYP-03` 5a：加权暴露主指标 `MET`（`>= 20%` 且无任务倒退）且全部护栏达标；
   - `HYP-04` 5a：两项存储子指标（含工作记忆 + SQLite 总操作数、持久化磁盘字节增量）均非 `NOT_MET` 且非 `BASELINE_ZERO_REGRESSION`，**且至少一项为 `MET`**，同时全部护栏达标；
   - 其余全部落入 **5b `SUFFICIENT_NOT_MEETING_CONTINUE`**，附带 `SubReasons` 并完整保留 `MetLocalMetrics` 与 `UnmetDetails`。

---

## 文件组织

```
d:\Code\agent\TAAF\
├── go.mod                                      # [不变] 根模块 taaf，严格零第三方依赖
├── memory/
│   └── working_store.go                        # [小幅修改] WorkingOpMetrics 原子计数 (Init/ReadQuery/Write/TotalOps)
├── runtime/
│   ├── model_catalog.go                        # [小幅修改] MemoryMetrics 增补 WorkingOps；新增 MemoryContextPlan / MemoryContextPlanner 类型
│   └── managed_loop.go                         # [小幅修改] 确定性「单次召回 → 选档 → 裁剪/卸载 → 最终模型预算核验」管线
├── orchestrator/
│   ├── memory_session.go                       # [小幅修改] MemoryConfig.PersistentStoreFactory 惰性工厂接线 + WorkingOps 透传
│   ├── memory_context.go                       # [小幅修改] memoryRun.plan 单次召回与延迟裁剪/卸载闭包
│   └── memory_wiring.go                        # [小幅修改] 将 memoryRun.plan 接入 kernel.MemoryContextPlanner
├── docs/gate2/g2-eval/
│   ├── spec.md                                 # [已签核] Stage 1 规格
│   ├── plan.md                                 # [本文件] Stage 2 技术设计
│   ├── task.md                                 # [待 Stage 3] 任务拆解
│   └── checklist.md                            # [待 Stage 4] 验收清单
└── eval/                                       # [新建] 独立嵌套 Go module (taaf/eval)，隔离 SQLite 外部依赖
    ├── go.mod                                  # module taaf/eval; replace taaf => ..; require modernc.org/sqlite v1.34.5
    ├── go.sum                                  # 锁定纯 Go SQLite 依赖树校验和
    ├── sqlitefact/
    │   ├── filelock_windows.go                 # Win32 LockFileEx 跨进程 L3 作用域锁
    │   ├── filelock_unix.go                    # //go:build linux || darwin; flock 跨进程 L3 作用域锁
    │   ├── filelock_unsupported.go             # //go:build !windows && !linux && !darwin; fail-closed
    │   ├── store.go                            # SQLiteFactStore 建表、WAL、L3+Tx 原子发布、拒绝/中止/查态区分、授权合并、SweepExpired
    │   ├── artifacts.go                        # PutMemoryArtifact / ReadMemoryArtifact (SQLite BLOB + 跨重启撤权失效)
    │   ├── metrics.go                          # StorageMetricsSnapshot 原子计数与 SQLite(-wal/-shm) 磁盘字节计量
    │   └── store_test.go                       # 单进程契约等价 + 独立双进程(exec.Command)提交/撤权/恢复/查态/产物失效测试
    ├── g2eval/
    │   ├── types.go                            # Manifest / BatchStateRecord / TrialRecord / CombinedMemoryStorageMetrics / WeightTable / Report
    │   ├── ledger.go                           # AtomicSpendLedger (RESERVED→DISPATCH_PERMITTED→SETTLED|RELEASED 状态机) / LedgerGuardedProvider
    │   ├── preflight.go                        # 零 API 预检（Gate 1 双冻结哈希、套件与费率校验、SQLite 自检）
    │   ├── fixtures_hyp03.go                   # HYP-03 宽授权正常与对抗双基准探针任务套件及确定性回放模型
    │   ├── fixtures_hyp04.go                   # HYP-04 四主分层场景序列 + 禁持久安全组 + 记忆驱动档位升级夹具及回放模型
    │   ├── hyp03.go                            # HYP-03 共享组装配对、A1/A2 收敛对比与双基准探针执行器
    │   ├── hyp04.go                            # HYP-04 场景序列强隔离、惰性 SQLite 工厂、统一存储 Ops 与档位路由追踪执行器
    │   ├── verdict.go                          # 统一零基线比较表 + 五级互斥完备判定引擎 (EvaluateBatch)
    │   ├── replay.go                           # 批次读写与同账本无 API 离线重算 (LoadBatch / ReplayBatch + 双通道缺口校验)
    │   ├── runner.go                           # 批次编排（平衡配对轮转、预检集成、离线/在线双模式、伴生状态落盘）
    │   ├── ledger_test.go                      # AC5: 状态机竞态、并发双调用、高档位/重试动态预占、崩溃断点 A/B、写失败双通道识别、共享组装去重
    │   ├── hyp03_hyp04_test.go                 # AC3/AC4/AC6: 共享组装配对、双基准探针、场景序列隔离、工作记忆+SQLite统一Ops、真实档位升级与重算
    │   └── verdict_test.go                     # AC7: 五级判定全分支、半跑完反例、阈值闭区间、手算加权分与零基线样本测试
    └── cmd/g2eval/
        ├── main.go                             # CLI 入口（--preflight / --mode / --hyp / --repeats / --max-usd / --out / --report-from）
        └── main_test.go                        # CLI 预检、离线跑批与 --report-from 零 API 重算端到端测试
```

---

## 技术决策

| 决策点 | 选择 | 理由 |
|---|---|---|
| **SQLite 外部依赖隔离方式** | 独立嵌套子模块 `eval/go.mod`（`module taaf/eval`，`replace taaf => ..`），根 `go.mod` 严格零 `require` | 在模块级与依赖图级保证默认零依赖路径 100% 纯净，同时支持 `eval/` 直接复用 `taaf` 全部公开包 |
| **嵌入式 SQLite 驱动选型** | `modernc.org/sqlite v1.34.5`（纯 Go，无 CGO） | 声明 `go 1.21` 兼容本仓 `go 1.22`，原生支持 `CGO_ENABLED=0` 交叉编译 Windows/amd64、Linux/amd64、Linux/arm64、Darwin/arm64 四平台 |
| **预算预占、只读封签与出站状态机** | 在同一批次锁（`mu + ledger.lock`）内同步校验 `spend_ledger.jsonl` 与 `batch_state.json` 两者，执行 `RESERVED → DISPATCH_PERMITTED → SETTLED \| RELEASED_NOT_SENT`；正常完成、预检阻断与受控提前终止均经 `SealBatch` 收口并写入只读 `Sealed=true` 与 `BatchSealSHA256` 封签 | 阻断 `BATCH_STOP` 或仅存于伴生文件的 `EvidenceGap` 后旧预占继续 `Invoke`；封签专职确认记录完整性并锁定只读终态，既不把受控提前终止误判为第 1 级缺口，又杜绝封签后跨进程追加导致原报告与重算分叉，同时在关键写入失败无法形成可信封签时必判第 1 级 |
| **`NextPeakReserveUSD` 推导契约** | 所有组装与执行档位统一由保留 `ProviderTokenBounder` 的 `LedgerGuardedProvider` 包装，沿用现有 `runtime.EvaluateModelCallAdmission` 签名（断言 `ClampedMaxOutToken == params.MaxOutputTokens` 后取 `ReservedCostUSD` 与 `ReservedTokens`，并结合 `ProviderTokenBounder` 拆记输入与思考上界） | 保持根模块签名零破坏且口径完全统一，覆盖高档位升级与组装重试动态增额，无法建立可信上界时零出站 |
| **SQLite 提交失败三态区分** | 令牌/摘要校验失败直接拒绝不删未决；合法执行段被拦截写 `ABORTED`；`tx.Commit()` 报错后先显式 `ROLLBACK`/废弃原连接，再经全新独立只读连接（`mode=ro`）读取已提交快照决定返回已提交、确认中止或保留冻结 | 与 `LocalFileFactStore` 行为 100% 等价，彻底杜绝 SQLite `COMMIT` 报错后原连接残留活动事务导致的脏读误判 |
| **记忆驱动选档与裁剪顺序** | `RecallOnce`（1 次审计/读计数，零卸载）→ `SelectTier`（按未裁剪记忆需求选档 + 兜底回退）→ `constrainMemoryReplies + PruneAndOffloadOnce`（按最终模型裁剪并仅卸载 1 次）→ 汇入既有统一安全收口（`TrustUntrustedData` + `MergeMemoryTaint` + `AdmitModelCall` + `Invoke` 前取消/围栏/截止复验） | 杜绝小窗口模型提前裁剪掩盖档位升级，保证无重复审计/卸载/记账，同时保留带污点升档外发受控及预占后取消/接管零调用与全额归还 |
| **统一记忆存储操作口径与惰性 SQLite 接线** | `WorkingMemoryStore` 新增轻量原子 `WorkingOpMetrics`，`TotalMemoryOps = Working + SQLite`；`MemoryConfig` 新增 `PersistentStoreFactory` 仅在 `PersistentEnabled` 后惰性实例化 | 避免 `ModeWorking` 漏计工作记忆操作导致 50% 门槛虚高；避免 `ModeNone`/`ModeWorking` 提前建库或 `ModePersistent` 误回退到文件后端 |
| **统一零基线比较表与五级判定** | 将主指标与费用/耗时护栏的零基线规则全部固化在 `EvaluateBatch` 纯函数中，初次报告与 `--report-from` 重算共用 | 消除除零边界歧义与初算/重算口径漂移 |
