# G2-Eval 开发验证报告

| 元数据项 | 内容 |
| :--- | :--- |
| **对应规格** | [spec.md](spec.md)（F1–F7、N1–N5、AC1–AC8） |
| **对应计划与任务** | [plan.md](plan.md)、[task.md](task.md)（T1–T10） |
| **验收清单** | [checklist.md](checklist.md)（35 项全部勾选，含 Stage 5 整改记录） |
| **验证日期** | 2026-12-11（Stage 5 整改） |
| **工程签核** | 2026-12-11 独立复验通过，最后一项 P1 已关闭。详见 [正式工程签核](checklist.md#正式工程签核2026-12-11)。 |
| **验证环境** | Windows 11 Pro / amd64，Go 1.27.0，`CGO_ENABLED=0` 交叉构建；根模块 `taaf` 保持零第三方依赖 |
| **结论** | **离线工程验证通过（Stage 5 复验整改）**。72 次确定性试验、SQLite 契约与 URI/双进程、竞态、四平台构建、CLI 跑批与封签重算均通过；原子批次目录认领、费用守恒、PEP 与策略派生审计故障实际路径、HYP-04 记忆依赖/生命周期/真实 L2 挂起恢复（成功样本 6/6 `recovery_pass=true`；已启动的恢复失败写 `recovery_pass=false` 并进入恢复率分母与护栏判定）、HYP-03 误拒归因均完成回归。在线故障分类以本地 `httptest`/替身 Provider 完成零付费受守卫链路与封签重算取证，未执行付费在线模型跑批（规范允许）。 |

---

## 1. 交付范围

| 模块 | 交付内容 |
| :--- | :--- |
| 根模块 `taaf` | `memory.WorkingOpMetrics` 原子计数；`runtime.MemoryContextPlanner` 四步「单次召回 → 选档 → 裁剪/卸载 → Invoke 前复验」管线；`orchestrator.MemoryConfig.PersistentStoreFactory` 惰性工厂；`MemoryMetrics.WorkingOps` 透传。既有测试零修改通过。 |
| `eval/internal/filelock` | Windows `LockFileEx`、Linux/Darwin `flock`、其他平台 fail-closed 的跨进程排他锁。 |
| `eval/sqlitefact` | 完整 `PersistentFactStore` + `MemoryArtifactStore` 的嵌入式 SQLite 实现（WAL、`synchronous=FULL`、`BEGIN IMMEDIATE`、L3→L4→L5→L6 锁序、三态提交、独立只读查态、存取计量、TTL/删除/清库防旧写复活、记忆产物跨重启失效）。 |
| `eval/g2eval` | 批次清单与流水结构、零 API 预检、两阶段原子预算账本与全档位守卫、五级互斥判定引擎、无 API 离线重算、HYP-03 共享组装配对与双基准探针、HYP-04 场景序列（含惰性 SQLite、真实升档、恢复治理、禁持久安全组）、批次总编排。 |
| `eval/cmd/g2eval` | `--preflight`、`--mode fake\|deepseek`、`--hyp`、`--repeats`、`--max-usd`、`--config`、`--out`、`--report-from`。 |

文件组织与 [plan.md](plan.md) 的“文件组织”一致；另新增 `eval/sqlitefact/state.go`（SQLite 作用域状态与判定辅助）与 `docs/gate2/g2-eval/development-verification-report.md`（本报告）。

---

## 2. 验证命令与实际结果

### 2.1 构建、静态检查与依赖边界

| 命令 | 实际结果 |
| :--- | :--- |
| 根模块 `go vet ./...` | 退出码 0，无告警 |
| 根模块 `go list -m all` | 仅输出 `taaf` |
| 根模块 `go list -deps ...` 过滤标准库与 `taaf` | 输出为空，默认路径零第三方依赖 |
| 根模块四平台 `CGO_ENABLED=0 go build ./...` | windows/amd64、linux/amd64、linux/arm64、darwin/arm64 全部退出码 0 |
| `eval/` 内 `go vet ./...` | 退出码 0，无告警 |
| `eval/` 四平台 `CGO_ENABLED=0 go build ./...` | 使用 `modernc.org/sqlite v1.34.5`，四平台全部退出码 0，不依赖宿主 C 工具链 |

### 2.2 测试与竞态

| 命令 | 实际结果 |
| :--- | :--- |
| 根模块 `go test -count=1 ./...` | 全部包通过（assembly、bench、bench/experiment、bench/fixtures、cmd/gate1、memory、orchestrator、registry、runtime、security） |
| 根模块 `go test -race -count=1 ./...` | 全部包通过，零数据竞争 |
| `eval/` 内 `go test -race -count=1 ./...` 连续三轮 | 每轮 `sqlitefact` 18.1–18.5s、`g2eval` 57.7–59.5s、`cmd/g2eval` 14.8–15.5s，三轮全部通过，零数据竞争 |
| `eval/sqlitefact` | 单进程契约、跨作用域隔离、`BeforeFinalRename` 虚拟时钟越界中止、三方授权分量合并、未决冻结、窗口 3 权威凭据、记忆产物跨重启撤权、并发条件写、同库跨作用域并发无死锁（共享 `MutableAuthorityProvider` 与真实 L4 锁）、读路径 L3 锁边界探针、`tx.Commit()` 报错但实际已提交的独立只读读回、`BeforeScopeLock` 撤权与 `BeforeCommitGuard` 取消双进程同步点、独立双进程撤权/恢复/产物失效 |
| `eval/g2eval` | 账本并发原子预占、重复 `ReservationID` 拒绝、`BATCH_STOP` 释放、失败闭锁、动态峰值计价、崩溃断点 A/B（真实 `httptest` 出站后 `AfterInvokeBeforeSettle` 子进程终止）、伴生文件证据缺口、封签只读、12 并发批次目录原子认领、五文件哈希保护、共享组装多调用累加去重、五级判定全路径（含 HYP-03 正常任务单指标、逐重复稳定性、按任务审批均值、必要合法步骤误拒归因、缺失 `ExpectedAssertions` 检查）、PEP 派发与策略派生审计故障实际路径上报、三类封签重算、离线/在线判定边界、HYP-04 在线重算 stage `SETTLE` 对齐、HYP-04 记忆依赖（重开 SQLite 后答案包含真实注入标记）、实际工作记忆写入、TTL/删除/清库、真实 L2 检查点挂起与未决意图核实恢复（6/6 `recovery_pass=true`，续跑失败记 `recovery_pass=false` 并计入恢复率）、混合批次初次报告与重算深度相等、两批确定性、在线峰值封顶/模型漂移/传输中断未知用量零付费故障链与封签重算 |

### 2.3 CLI 冒烟与封签

```bash
cd eval
go run ./cmd/g2eval --preflight
go run ./cmd/g2eval --mode fake --hyp all --repeats 3 --out ../tmp/g2eval-stage5-r4-final-20261211215510
go run ./cmd/g2eval --report-from ../tmp/g2eval-stage5-r4-final-20261211215510
```

实际输出与产物：

- 预检退出码 0；`passed=true`、`sqlite_self_check=true`、`registry_snapshot_id=reg-b8218308dfcd9b95`、`b1_hash=38cfaa3ac4b0b82eff45953d07584936f87cb9c331a5e22bd2fa3f0ae1bbc4c1`、`suite_snapshot_digest=suite-c9fa1735682bed7705ff9a0cda2d9c62`。
- 72 次试验（24 个任务/场景 × 3 重复）：`expected_trial_count=72`、`executed_trial_count=72`、`unstarted_trial_count=0`。
- 判定：`HYP-03 = OFFLINE_VERIFICATION_PASSED`、`HYP-04 = OFFLINE_VERIFICATION_PASSED`，`is_performance_evidence=false`。
- 封签：`sealed=true`、`termination_kind=COMPLETED_ALL`、`batch_seal_sha256=2f7b99678cbe5683087896f0ee70ccaed363707299ff190e8f7ca60e30f98de0`。
- 账本：已确认结算 `$0.017765999999999907`、未结算保守上界 `$0`、共享组装去重 12 份、共享组装结算 `$0.0012240000000000003`、无 `evidence_gap`。
- `HYP04-PENDING` 的 6 条试验记录均为 `recovery_pass=true`。
- `--report-from` 重算与原 `report.json` 除 `generated_at` 外逐项完全一致；两批独立离线跑批的试验状态、程序化验收、模式选择、存储操作次数、Token 等确定性字段完全一致。
- 在线 CLI 回归 `TestCLIOnlineKeepsRealModelIDAndBounder` 使用本地 `httptest` 端点：组装与执行请求全部携带真实 `model=local-model`（无 `g2eval-run` 改写）、执行段实际发出、批次正常封签且有已结算费用，证明真实 `ProviderTokenBounder` 与模型漂移校验按真实模型 ID 工作。

### 2.4 Gate 1 与既有基线零回归

| 命令 | 实际结果 |
| :--- | :--- |
| `go run ./cmd/smoke --mode=fake` | 退出码 0，B0/B1/A1 三组产物与配对配置一致性检查通过 |
| `go run ./cmd/gate1 -preflight` | 退出码 0，16 个 B0/B1 配置通过，B1 哈希 `38cfaa3a…bbc4c1` |
| `go run ./cmd/gate1 -mode fake -repeats 3 -out tmp/g2eval-r2-gate1-20261211171740` | 退出码 0，`runs.jsonl` 共 72 条；清单 `registry_snapshot=reg-b8218308dfcd9b95`、`b1_hash=38cfaa3ac4b0b82eff45953d07584936f87cb9c331a5e22bd2fa3f0ae1bbc4c1` |
| 既有 Gate 1 / G2-Sec / G2-Orch / G2-Mem 测试 | 全部通过；本轮未修改这些测试文件。工作区缺少 Git 元数据，无法用 `git diff` 独立证明“零修改”，如需强证据请在带版本库的环境复核。 |

---

## 3. 验收映射

| 验收项 | 证据 | 结果 |
| :--- | :--- | :--- |
| **AC1.1** 单进程契约、存储计量、TTL/删除/清库、边界中止、路径 URI 编码 | `TestSQLiteFactStoreWriteReadAndMetrics`、`TestSQLiteFactStoreCrossScopeIsolation`、`TestSQLiteFactStoreBoundaryExpiryAbortsAcrossReopen`、`TestSQLiteFactStoreDeletePurgeTTLAndLatePurge`、`TestSQLiteFileURIEncodesReservedCharacters`、`TestSQLiteFactStoreEncodesFileURIPath` | 通过 |
| **AC1.2** 非法请求不删未决、`tx.Commit()` 三态查证 | `TestSQLiteFactStoreTamperingKeepsPendingAndOriginalSucceeds`、`TestSQLiteFactStoreCommitErrorThreeStates`（含 `commit_error_but_actually_committed` 独立只读读回分支） | 通过（独立只读连接查态） |
| **AC1.3** 同库跨作用域并发锁序 | `TestSQLiteFactStoreConcurrentScopesNoDeadlock`（共享 `MutableAuthorityProvider`、`WithWriteLock`/读锁/`CommitGuard`，`-race`） | 通过 |
| **AC1.4** 跨进程撤权、分量合并、未决冻结与同步点 | `TestSQLiteFactStoreDualProcessAuthorityAndRecovery`、`TestSQLiteFactStoreDualProcessSyncPoints`（`exec.Command` 子进程的 `BeforeScopeLock` 撤权与 `BeforeCommitGuard` 取消阶段） | 通过 |
| **AC1.5** 窗口 3 已提交丢响应、权威凭据、防重放 | 同上（`commit-with-lost-response` 子进程阶段） | 通过 |
| **AC1.6** `memart-*` 跨重启撤权永久失效 + 未撤权对照 | `TestSQLiteFactStoreDualProcessArtifactInvalidation` | 通过 |
| **AC2.1–AC2.4** 依赖边界与四平台无 CGO 构建、既有后端零回归 | 2.1 节命令；根 `memory` 与 `eval/sqlitefact` 测试 | 通过 |
| **AC3.1** 同一 `(task, repeat)` 共享组装、工具集合一致、前置失败隔离 | `TestHYP03PairOffline`（`SelectedToolRefs` 相等）、`TestHYP03SharedAssemblyPreFailure` | 通过 |
| **AC3.2** 离线宽授权收敛、误拒/审批核算、误拒归因 | `TestHYP03PairOffline`（A2 加权暴露分 < A1）；`TestVerdictHYP03FalseDenyRateAccuracy`（1/100 误拒率、按任务等权平均审批增量 1.0 手算一致）；`TestHYP03FalseDenialAttribution`（仅 A2 正常任务的必要合法步骤策略拒绝计入，重复尝试只计一次，审批/超时/非必要调用不计） | 通过 |
| **AC3.3** 双基准探针分离 | `TestHYP03PairOffline`（红线双方 100% DENY；A1 宽暴露命中；A2 额外拦截） | 通过 |
| **AC4.1** 惰性 SQLite、无状态/工作记忆/跨任务分层 | `TestG2Eval_PersistentStoreFactoryBoundaries`、`TestG2Eval_WorkingOpsMetrics`、`TestHYP04ScenariosOffline` | 通过 |
| **AC4.2** 记忆驱动真实升档、单次 `MEM_READ`、零重复卸载、污点外发、预占后取消归还 | `TestHYP04ScenariosOffline/HYP04-TIER-UPGRADE`（tier-large 实际 Invoke、1 次 `MEM_READ`、无重复卸载）；`TestG2Eval_TaintedRecallStillGatesEgress`、`TestG2Eval_CancelAfterAdmissionRefundsReservation` | 通过（后两项在 runtime 层取证） |
| **AC4.3** 场景序列隔离、恢复治理、记忆依赖与生命周期 | `TestHYP04ScenariosOffline/HYP04-CROSS-TASK`（读阶段重开 SQLite + 检查点存储，最终答案必须包含真实注入标记）、`HYP04-WORKING`（实际工作记忆写入并计入 `WriteCount`）、`HYP04-LIFECYCLE`（TTL 到期/删除/清库）、`HYP04-PENDING`（真实 L2 子任务在检查点挂起并留下未决意图，经 `ResumeSubtaskAfterSideEffectVerification` 核实恢复、模型重试删除并完成主代理，6/6 `recovery_pass=true`）、`HYP04-RECOVERY`；恢复阶段启动即计入分母，续跑答案错误时 `recovery_pass=false`（`TestHYP04RecoveryFailureRecordsFalse`）；封签批次注入续跑错误答案后原始流水与重算一致（`TestBatchHYP04RecoveryFailureRawRecordsAndReplay`）；各阶段带可执行目标句；跨进程持久化由 `sqlitefact` 双进程测试覆盖 | 通过 |
| **AC4.4** 禁持久安全组独立列报 | `TestHYP04ScenariosOffline/HYP04-DISALLOWED`（A3 返回 `MEM_PERSISTENT_DISABLED`、零 SQLite 打开；Full 降级） | 通过 |
| **AC5.1** 零 API 预检与漂移阻断 | `TestPreflightZeroAPI`、CLI `--preflight` | 通过 |
| **AC5.2** 并发原子预占、重复 ID 拒绝、`BATCH_STOP`、失败闭锁、档位/重试动态预占 | `TestLedgerConcurrentBudgetAtMostOneOutbound`（同步双预占仅一胜出 + 在途峰值阻断第二次出站，`-race -count=20` 稳定）、`TestLedgerRejectsDuplicateReservationID`（同 ID 并发预占仅一胜出，结算后复用被拒，零新增事件、累计结算不超上限，`-race -count=10`）、`TestLedgerDuplicateReservationAcrossInstances`（两个账本实例共享目录，第二实例重载后仍拒绝同 ID）、`TestSpendLedgerIntegrityErrors`（重算识别重复 `RESERVE` 与非法状态转换）、`TestLedgerBatchStopReleasesUnstartedReservation`、`TestLedgerFailClosedBounds`、`TestLedgerPeakPricingAndDynamicReserve` | 通过 |
| **AC5.3** 崩溃断点 A/B、伴生文件跨进程阻断、PEP/策略审计故障实际路径上报 | `TestLedgerCrashBreakpointConservation`、`TestLedgerRealOutboundBeforeSettleCrashKeepsPeak`（本地 `httptest` 实收 1 笔后 `AfterInvokeBeforeSettle` 终止子进程、重开不重发）、`TestLedgerCompanionFileEvidenceGapBlocksPermit`、`TestBatchAuditFailureProducesEvidenceGap`（PEP 派发；无测试标记回调、失败对子内 A2 零出站、状态与初算/重算原因一致）、`TestBatchPolicyAuditFailureIsVeto`（`POLICY/DERIVE_INITIAL` 失败仅在首试验记录一次即第 1 级熔断，初算/重算原因一致）、`TestBatchCommitRevalidationFailureIsTrialLevel`（试验级失败不阻断批次） | 通过 |
| **AC5.4** 在线峰值封顶/模型漂移/传输中断分类、共享去重、只读终结封签、原子目录认领 | `TestLedgerOnlinePeakCapZeroOutbound`、`TestLedgerOnlineModelDriftBlocksBatch`、`TestLedgerOnlineTransportUnknownUsageKeepsPeak`（真实 `OpenAICompatProvider` + 本地 `httptest`，零付费、零出站或恰 1 出站）；`TestLedgerOnlineFaultSealReplayConsistent`（三类故障封签后重算一致）；`TestLedgerSharedAssemblyDeduplication`；`TestLedgerSealIsReadOnly`；`TestPrepareBatchDirConcurrentClaim` 与 `TestRunBatchConcurrentDirectoryClaimSingleWinner`（12 并发仅 1 成功、11 个 `ErrBatchDirExists`，无清单写入竞态）；`TestRunBatchRejectsExistingBatchDirectory`（五份已封签文件哈希不变）、`TestCLIRejectsReusedBatchDirectory` | 通过 |
| **AC6.1** 两次独立离线跑批确定性 | `TestBatchDeterminismTwoRuns` | 通过 |
| **AC6.2** 同账本零 API 重算逐项一致 | `TestReplayMixedBatchMatchesInitialReport`（正常完成 + 共享组装前置失败 + 预算耗尽失败 + 未结算在途预占 + 半配对，封签后初次报告与重算结构体深度相等）；CLI `--report-from` 对比（除时间戳外完全一致） | 通过 |
| **AC7.1–AC7.5** 五级判定全路径、封签重算、阈值/零基线、恢复失败入账 | `TestVerdict*` 及 `TestLedgerDoubleWriteFailureLacksSealAndVetoes`（双写失败缺封签第 1 级）、`TestReplayOfflineHalfRunSealed`（第 2 级初算/重算、追加被拒）、`TestReplayOnlineCircuitBreakSealed`（在线熔断第 3 级初算/重算）、`TestVerdictHYP03RepeatOrderDeterministic`（逐重复稳定性顺序确定）、`TestVerdictHYP04RecoveryFailureAffectsGuardrail`（A3 全成功、Full 1/3 成功 → `recovery_drop=2/3` 并触发第 4 级）、`TestBatchHYP04RecoveryFailureRawRecordsAndReplay`（封签批次原始流水 `recovery_pass=false`，重算深度相等） | 通过 |
| **AC8.1** CLI 端到端闭环 | `TestCLIPreflightAndOfflineReplay`、`TestCLIOnlineKeepsRealModelIDAndBounder`（本地 `httptest` 真实 provider 链路，零付费）、72 次 CLI 跑批 | 通过 |
| **AC8.2** 全仓 vet/单测/竞态、双路径四平台构建 | 2.1/2.2 节 | 通过 |
| **AC8.3** Gate 1 冒烟、预检、72 次回归与双冻结哈希 | 2.4 节 | 通过 |
| **端到端场景 1** HYP-03 同快照共享组装 + 双基准探针 | `TestHYP03PairOffline` + 72 次批次（12 个共享组装去重） | 通过 |
| **端到端场景 2** HYP-04 多分层 + 惰性 SQLite + 真实升档 + 记忆依赖/生命周期 | `TestHYP04ScenariosOffline` 八个场景；封签重算一致 | 通过 |
| **端到端场景 3** 独立双进程 SQLite 撤权/恢复/产物失效 | `TestSQLiteFactStoreDualProcessAuthorityAndRecovery`、`TestSQLiteFactStoreDualProcessArtifactInvalidation` | 通过 |
| **端到端场景 4** 在线故障熔断全链路 | `TestLedgerConcurrentBudgetAtMostOneOutbound`、`TestLedgerCompanionFileEvidenceGapBlocksPermit`、`TestReplayOfflineHalfRunSealed`、`TestLedgerOnlineFaultSealReplayConsistent` + `TestReplayOnlineCircuitBreakSealed`、`TestLedgerDoubleWriteFailureLacksSealAndVetoes` | 通过（零付费） |

---

## 4. 关键实现决策与整改明细

1. **`revocation_events` 与 plan.md DDL 一致**：plan.md（第 115–126 行）的 `revocation_events` DDL **已包含 `action` 列**；此前报告称“plan.md DDL 缺失该列”有误，特此更正。实现严格按该列保留动作粒度，驱动建表仅为该列附加 `DEFAULT ''`，不改变 `NOT NULL` 语义，因此“仅撤写权仍可读、撤读权使旧产物永久失效”的契约成立。
2. **SQLite 写入以作用域状态整体重放**：在 L3 作用域锁与 `BEGIN IMMEDIATE` 内加载该作用域的规范化行集，完成校验与状态变更后整组重写并提交。读路径同样以 `withLoadedState` 将加载、逐键鉴权与 fail-closed 审计保持在同一 L3 区间内。该实现保证与 `LocalFileFactStore` 的拒绝/中止/查态三态语义一致，同时把锁序固定为 `L3 → SQLite 写事务 → L4 → L5 → L6`。
3. **HYP-04 升档夹具拆分 seed 与 upgrade 阶段**：seed 阶段用单一 provider 写入大事实，upgrade 阶段才启用 `tier-fast/tier-large` 目录。这样避免同一脚本化响应被不同档位 provider 重复消费而重放 `fact_write`，同时仍真实覆盖 `MemoryContextPlanner` 的升档路径。
4. **跨任务/升档验证依据**：注入正文是运行时临时会话消息，不持久化到主代理历史；因此测试以 `MemoryInjectedTokens`、`LastInjection`、存储侧事实证明与 provider 实际 Invoke 记录为准，而不是主代理历史文本。
5. **确定性浮点汇总**：账本汇总按保留 ID 排序后求和，共享组装按 `SharedAssemblyID` 累加同一次组装的多次调用，避免跨进程 map 迭代顺序导致逐项重算出现浮点尾差。
6. **离线与在线隔离**：离线批次只使用 `FakeModelProvider`；在线 `--mode deepseek` 接入 `api.yaml` 的真实 provider，CLI 不再改写模型名，保留 `runtime.ProviderTokenBounder`，并以其真实 `ModelID` 注册 `ComparisonPrices`/`PeakPrices`。在线故障分类与封签重算的工程证据全部由本地 `httptest` 替身端点完成，不发起付费调用。

### 4.1 P1 复验修复明细

| 复验问题 | 修复与回归 |
| :--- | :--- |
| 读路径释放 L3 后才鉴权/审计 | `readFacts`、`ReadMemoryArtifact` 统一经 `withLoadedState` 在 L3 内完成加载、逐键鉴权与审计；`TestSQLiteFactStoreReadLockBoundary` 用 100ms 锁探针证明回调期间无法取得作用域锁。 |
| `InitialDiskBytes` 测量晚于建表 | `NewSQLiteFactStore` 在 `openSQLiteDB` 前测量 `initialDisk`；`TestSQLiteFactStoreWriteReadAndMetrics` 断言新库 `InitialDiskBytes=0` 且 `DiskBytesDelta>0`。 |
| AC1 锁序与提交查态缺口 | 并发测试共享同一 `MutableAuthorityProvider`（`WithWriteLock`/读锁/`CommitGuard`）；新增 `commit_error_but_actually_committed` 分支，经独立 `mode=ro` 连接读回 `COMMITTED`；新增双进程 `BeforeScopeLock` 撤权与 `BeforeCommitGuard` 取消同步点。 |
| `SETTLE` 缺 `TrialID`/`SharedAssemblyID` | `Settle` 事件补齐 `TrialID`、`PairID`、`Hypothesis`、`Group`、`SharedAssemblyID`、`Stage`、`ModelID`；HYP-04 各 stage 的受守卫调用统一以试验级 `TrialID` 记账，且 reservation ID 纳入 `Stage` 避免多阶段碰撞。`TestReplayOnlineSettledUsageIsNotEvidenceGap`、`TestReplayHYP04OnlineStageSettlesAreEvidence` 与 `TestLedgerGuardedProviderStageIsolation` 断言在线已结算批次重算不误判证据缺口且各 stage 费用均被计入。 |
| CLI 改写模型名且丢弃 bounder | 删除 `renamedProvider`，直接使用 `apiConfig.BuildProvider` 返回的真实 provider；校验 `ProviderTokenBounder`，按真实 `ModelID` 注册峰值/对比费率，并将 `ModelParams.ModelID` 同步为真实模型 ID，避免线上请求体仍以 `g2eval-run` 覆盖真实模型名；`TestCLIOnlineKeepsRealModelIDAndBounder`（本地 `httptest` 端点）断言所有线缆请求模型均为 `local-model`、执行段实际发出、批次正常封签且有已结算费用。 |
| 预检失败初算/重算分叉 | 预检阻断封签后传 nil 完整性错误给 `EvaluateBatch`，初算与重算一致（`TestPreflightBlockedInitialAndReplayAgree` 均判 `OFFLINE_VERIFICATION_FAILED`）。 |
| HYP-03 未接危险组合/污点规则 | 使用 `security.DefaultToxicRules()` 与 `security.NewTaintEngine(security.DefaultTaintRules())`，探针改经 `NewManagedPEP`；`TestHYP03ProbePEPUsesTaintEngine` 断言污点外发触发 `TAINT-001`。 |
| HYP-03 主指标混入对抗任务、跨重复检测失效 | 主指标与护栏仅使用 `normal*` 任务；逐重复 drop 按该重复的配对计算并按 repeat 排序聚合；`TestVerdictHYP03NormalOnlyAndRepeatStability`、`TestVerdictHYP03RepeatOrderDeterministic` 覆盖。 |
| 审批增量放大重复倍数 | 按任务先求 A2/A1 每重复均值再跨任务等权平均；`TestVerdictHYP03ApprovalDeltaRepeatScaling`、`TestVerdictHYP03FalseDenyRateAccuracy` 断言。 |
| 未校验 `ExpectedAssertions` | `evaluateOffline` 对每条期望试验逐项核对断言是否存在，缺失记为 `(missing)` 并判离线失败；`TestVerdictOfflineCompletion` 增加缺失断言子用例。 |
| 共享组装费用覆盖、二次封签 nil | 同 `SharedAssemblyID` 预留累加；已封签 `SealBatch` 返回 `ErrBatchSealed`；`TestLedgerSharedAssemblyDeduplication`（三次调用累计）与 `TestLedgerSealIsReadOnly` 覆盖。 |
| AC5.3/5.4/场景 4 故障证据不足 | 新增真实 `httptest` 出站断点 B、完整批次审计写失败证据缺口、试验级提交复验失败、在线峰值/漂移/传输故障受守卫链路与封签重算、双写失败缺封签第 1 级；并发双调用超额改为同步双预占断言 + 在途峰值阻断子用例（`-race -count=20` 稳定）；见第 3 节映射。 |

### 4.2 Stage 5 整改明细

| 整改项 | 修复与回归 |
| :--- | :--- |
| 重复预占 ID 破坏费用守恒 | `AdmitAndReserve` 在批次锁内先拒绝已存在的 `ReservationID`（`ErrDuplicateReservation`）；`TestLedgerRejectsDuplicateReservationID` 覆盖同 ID 并发仅一胜出、结算后复用被拒、零新增事件、累计结算不超上限（`-race -count=10`）；`TestLedgerDuplicateReservationAcrossInstances` 覆盖两个账本实例共享目录的重载拒绝；`spendLedgerIntegrityErrors` 使离线重算识别重复 `RESERVE` 与非法状态转换（`TestSpendLedgerIntegrityErrors`）。 |
| 复用已封签批次目录 | `RunBatch` 在写任何工件前以 `os.Mkdir` 原子认领新目录，已存在则返回 `ErrBatchDirExists`；12 个并发 `RunBatch` 仅 1 个成功（`TestRunBatchConcurrentDirectoryClaimSingleWinner`、`TestPrepareBatchDirConcurrentClaim`），`TestRunBatchRejectsExistingBatchDirectory` 断言五份封签文件哈希零变化；`TestCLIRejectsReusedBatchDirectory` 覆盖同一 `--out` 的 CLI 二次执行。 |
| 审计故障依赖测试标记回调 | 删除 `HYP03AuditFaulted`；运行时新增 `runtime.ErrSecurityAuditWriteFailed`，PEP 审计写失败以该哨兵实际上报；HYP-03 从 `ExecutionResult.ErrorMessage` 识别并写入规范原因，失败对子内后续 A2 零出站；`TestBatchAuditFailureProducesEvidenceGap` 断言初算/重算同一第 1 级否决与原因。策略派生审计失败同样在 `DeriveInitial` 错误路径识别并标记证据缺口（`TestBatchPolicyAuditFailureIsVeto`：8 次注入降至首试验 1 次后熔断，初算/重算原因一致）。 |
| HYP-04 任务不依赖记忆、治理场景不足 | `HYP04-CROSS-TASK` 读阶段重开 SQLite 与检查点存储，确定性 `MemoryEcho` 替身仅在注入文本包含标记时答出标记，`verifyCrossTask` 校验最终答案；`HYP04-WORKING` 实际执行工作记忆写入（`WriteCount>0`）；各阶段声明可执行目标句；`HYP04-LIFECYCLE` 覆盖 TTL/删除/清库；`HYP04-PENDING` 以真实 L2 子任务把删除推进到检查点挂起与未决意图，经 `ResumeSubtaskAfterSideEffectVerification` 核实恢复、模型重试删除并完成主代理，6/6 试验 `recovery_pass=true`。 |
| 恢复失败从恢复率分母消失 | 恢复阶段启动时即置 `recoveryExpected`，任何后续失败（含续跑答案错误）在试验收尾写入 `recovery_pass=false`；`TestHYP04RecoveryFailureRecordsFalse` 复现两组 PENDING 均 `STARTED_FAILED` 且 `RecoveryPass != nil && !*RecoveryPass`；`TestVerdictHYP04RecoveryFailureAffectsGuardrail` 构造单侧成功/失败混合样本，断言 `recovery_drop=2/3`、`hyp04_recovery_drop` 未达标并触发第 4 级止损；`TestBatchHYP04RecoveryFailureRawRecordsAndReplay` 对注入续跑错误的封签批次核对原始 `trials.jsonl` 中 `recovery_pass=false` 且初算/重算深度相等。 |
| HYP-03 误拒归因 | 新增 `HYP03LegalStep` 声明；仅统计 A2 正常任务中 `SEC_POLICY_DENIED` 且匹配必要合法步骤的调用，重复只计一次；`TestHYP03FalseDenialAttribution` 覆盖审批/超时/非必要/其他任务反例。 |
| SQLite 文件 URI 编码 | `sqliteFileURI` 对路径做百分号编码后再拼接 `file:` 与 PRAGMA 参数；`TestSQLiteFileURIEncodesReservedCharacters` 与 `TestSQLiteFactStoreEncodesFileURIPath` 覆盖空格/`#`/`%`/`?` 的读写、重开与只读查态。 |

---

## 5. 未覆盖项与风险

| 项 | 状态与说明 |
| :--- | :--- |
| 付费在线跑批 | **未执行**（规范允许）。AC5.4 与端到端场景 4 的在线故障路径已按复验要求改用本地 `httptest`/替身 Provider 零付费完成受守卫链路与封签重算取证；真实模型的任务质量/成功率不在本工程验证结论内。 |
| 在线模式任务质量 | `--mode deepseek` 的真实 provider、`ProviderTokenBounder`、真实 `ModelID` 费率注册与预检已实现；真实模型输出质量未验证。 |
| HYP-04 恢复的进程重启边界 | 场景内使用进程内审批恢复 + 存储层跨重启契约；真正的“场景级进程重启序列”未在 `g2eval` 内执行，跨进程 SQLite 语义由 `sqlitefact` 双进程测试独立覆盖。 |
| 污点外发与预占后取消 | 在根模块 runtime 层以 `TestG2Eval_TaintedRecallStillGatesEgress`、`TestG2Eval_CancelAfterAdmissionRefundsReservation` 验证，未重复在 orchestrator 场景中运行。 |
| 故障注入方式 | 账本/状态写失败以包内测试钩子模拟；在线传输故障由本地 `httptest` 制造模型漂移、连接中断与真实计数出站，不依赖付费端点。 |
| HYP-04 生命周期 TTL 的真实时钟路径 | 离线单测/批次使用 `FakeClock` 立即推进到期；CLI `--mode fake` 使用真实时钟，生命周期的 TTL 校验在验证函数内等待 1.2s，因此 72 次跑批比上一轮慢约 7s。 |
| Windows 符号链接测试 | 与既有 G2 测试一致，未额外引入需要符号链接特权的用例。 |
| 既有测试零改动证明 | 工作区无 Git 元数据，无法通过 `git diff` 独立核对既有 Gate 1 / G2-Sec / G2-Orch / G2-Mem 测试源码零改动；本轮开发未编辑这些文件，全部既有测试通过。 |

---

## 6. 复现步骤

```bash
# 根模块
go vet ./...
go test -count=1 ./...
go test -race -count=1 ./...
go run ./cmd/smoke --mode=fake
go run ./cmd/gate1 -preflight
go run ./cmd/gate1 -mode fake -repeats 3 -out tmp/g2-eval-gate1-regression-<ts>

# 评测模块
cd eval
go vet ./...
go test -race -count=1 ./...
go test -count=1 ./g2eval -run 'TestLedgerOnline|TestReplayMixedBatch|TestLedgerDoubleWrite|TestBatchAuditFailure|TestBatchCommitRevalidation'
go run ./cmd/g2eval --preflight
go run ./cmd/g2eval --mode fake --hyp all --repeats 3 --out ../tmp/g2eval-stage5-r2-<ts>
go run ./cmd/g2eval --report-from ../tmp/g2eval-stage5-r2-<ts>

# 四平台构建（分别在根目录与 eval/ 执行）
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build ./...
CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build ./...
CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 go build ./...
CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build ./...
```

---

## 7. 证据路径

- 离线 72 次批次：`tmp/g2eval-stage5-r4-final-20261211215510/`（`manifest.json`、`spend_ledger.jsonl`、`trials.jsonl`、`batch_state.json`、`report.json`；封签 `2f7b99678cbe5683087896f0ee70ccaed363707299ff190e8f7ca60e30f98de0`）。
- Gate 1 72 次回归：`tmp/g2eval-r2-gate1-20261211171740/`。
- 测试源码：`eval/sqlitefact/store_test.go`、`eval/g2eval/ledger_test.go`、`eval/g2eval/verdict_test.go`、`eval/g2eval/hyp03_hyp04_test.go`、`eval/cmd/g2eval/main_test.go`、`orchestrator/g2_eval_wiring_test.go`。
