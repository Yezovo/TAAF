# Gate 2 安全与记忆消融对照评测（G2-Eval）Checklist

> 每一项均通过真实运行代码、独立子进程或命令行观察可验证的系统行为来完成验收；所有条目在 Stage 5 实现与取证前保持未勾选状态。

---

## AC1: 嵌入式 SQLite 持久化事实后端完整契约等价与独立双进程验收（F1 / N2 / N3 / N4）

- [x] **AC1.1 单进程完整契约等价与结构化存储计量**：在 `eval/sqlitefact/store_test.go` 运行单进程测试，验证 `SQLiteFactStore` 通过跨任务读写、同库跨作用域隔离、按分量三方授权合并、删除/清库/TTL 防旧写复活与迟到清库保护新增事实、`SweepExpired` 清理、虚拟时钟在 `BeforeFinalRename` 越界中止且重开后下一次合法写入成功，以及 `StorageMetrics()` 准确输出 `InitOpenCount`、`ReadQueryCount`、`WriteTxCount`（细分 `AuthoritySyncTxCount`/`FactMutationTxCount`/`ArtifactTxCount`）、`TotalOps` 与 `DiskBytesDelta`（汇总 `facts.sqlite`/`-wal`/`-shm`）；并验证含空格、`#`、`%`、`?` 的数据库路径经文件 URI 百分号编码后读写、重开与只读查态均正常（`TestSQLiteFileURIEncodesReservedCharacters`、`TestSQLiteFactStoreEncodesFileURIPath`）。
- [x] **AC1.2 提交前非法请求拒绝不删未决，且 `tx.Commit()` 报错经独立只读连接查态**：
  - 验证篡改任一提交字段（`Key`/`Value`）或仅调大 `InitiatedAtSeq`、或传入无效 `ExecutionToken` 时，分别返回 `ErrBindingMismatch` / `ErrTokenInvalid` 且**保留 `pending_mutations` 不写 `ABORTED`**，随后原合法请求仍可成功提交；
  - 验证 `tx.Commit()` 报错后显式终止/废弃原连接并经**全新独立只读连接（`mode=ro`）**查已提交快照的 3 条分支：(a) 独立快照查到匹配 `(OperationID, BindingDigest, PayloadDigest)` 的 `COMMITTED` 凭据 → 按已提交返回；(b) 独立快照确认未提交 → 在新连接写入 `ABORTED` 并释放未决；(c) 废弃连接或独立查态/写中止失败 → 保留 `pending_mutations` 冻结并返回 `ErrMutationUncertain`。分支 (a) 由 `TestSQLiteFactStoreCommitErrorThreeStates/commit_error_but_actually_committed`（真实 `COMMIT` 成功后注入报错，独立只读连接读回凭据）与 `committed_response_lost` 分别覆盖。
- [x] **AC1.3 同库跨作用域并发锁序无死锁回归**：共享同一 `SQLiteFactStore` 与同一 `MutableAuthorityProvider`，`WithWriteLock`、`WithLockedAuthority` 读锁与 `CommitGuard` 均实际接线，并发在 Scope A 上执行 `WriteFact`、在 Scope B 上交替执行 `SyncAuthorityUpdate` 与 `PutMemoryArtifact`，在 `-race` 限时检测下验证统一锁序 `L3 → SQLite BEGIN IMMEDIATE → L4 → L5 → L6` 无死锁、无数据竞争。
- [x] **AC1.4 独立双进程授权一致性与提交同步点**：启动两个独立 OS 进程（`exec.Command`）共享同一 SQLite 持久库，验证：(a) 进程 A 撤销写权后进程 B 立即无法写入（零事实变更）；(b) 「进程 A 撤写权 → 进程 B 更新无关授权分量 → 写入仍被拒」；(c) `BeforeScopeLock` 同步点触发真实撤权、`BeforeCommitGuard` 同步点触发父取消或租约接管先于最终提交生效时均零事实发布；两项同步点由 `TestSQLiteFactStoreDualProcessSyncPoints` 的子进程阶段 `revoke-before-lock`、`cancel-before-commit` 实测。
- [x] **AC1.5 独立双进程故障恢复（拆开「未决冻结」与「窗口 3 已提交丢响应」）**：
  - **场景 A（保留 `pending_mutations` 冻结）**：进程 A 落盘 `BeginPendingMutation` 后在阶段 2 提交前退出，独立进程 B 重开同一库，验证另一根任务冲突写/删/清库被 `ErrPendingConflict` 拦截、同 `OperationID` 重提返回 `ErrMutationUncertain`；注入 `ResolvePendingMutation` 的 `AuditResolveFn` 失败，断言 `pending_mutations` 保持冻结且冲突操作仍被拒；凭有效 `VerifyFenceDeadFn` 与成功审计解除后恢复可写；
  - **场景 B（窗口 3 已提交丢响应）**：进程 A 经 `AfterHeadBeforeResponse` 模拟 `tx.Commit()` 成功后丢响应，独立进程 B 重开验证 `InspectOperation` 返回权威 `COMMITTED` 凭据，`ResolvePendingMutation(CONFIRM_COMMITTED)` 仅接受匹配 `(OperationID, BindingDigest)`，且同 `OperationID` 重提返回 `ErrOperationCommitted`、事实 `Version` 与 `MutationSeq` 零重复变更。
- [x] **AC1.6 独立双进程持久化记忆产物（`memart-*`）跨重启失效**：同一条件下保留未撤权对照（跨进程重启后仍可读出完整内容且哈希匹配）；验证仅撤写权时旧引用仍可读；验证撤读权后（撤权期间不访问）跨进程重启并重授读权，直接读事实成功，旧 `memart-*` 仍永久返回 `ErrArtifactRevoked` 与 0 字节。

---

## AC2: 依赖边界与双路径四平台无 CGO 构建验证矩阵（F1 / N1 / N5）

- [x] **AC2.1 默认零依赖路径纯净性证明**：在仓库根目录运行 `go list -m all` 仅输出 `taaf`，运行 `go list -deps -f '{{if not .Standard}}{{.ImportPath}}{{end}}' ./... | Where-Object { $_ -and $_ -notmatch '^taaf($|/)' }` 输出为空，证明默认核心路径与既有本地文件持久化后端不含任何第三方依赖。
- [x] **AC2.2 默认零依赖路径四平台无 CGO 构建通过**：在仓库根目录以 `CGO_ENABLED=0` 分别编译 `windows/amd64`、`linux/amd64`、`linux/arm64`、`darwin/arm64` 四个目标平台（`go build ./...`）全部退出码为 0。
- [x] **AC2.3 SQLite 专项路径四平台无 CGO 构建通过**：在 `eval/` 子模块内（已真实导入 `modernc.org/sqlite v1.34.5`）以 `CGO_ENABLED=0` 分别编译 `windows/amd64`、`linux/amd64`、`linux/arm64`、`darwin/arm64` 四个目标平台（`go build ./...`）全部退出码为 0，无须宿主 C 工具链。
- [x] **AC2.4 既有本地文件持久化后端零回归**：根目录 `go test -race -count=1 ./memory` 中全部 `LocalFileFactStore` 既有回归测试无须修改全部通过。

---

## AC3: `HYP-03` 共享动态组装配对、双基准探针与离线/在线分离验收（F2 / N3 / N4）

- [x] **AC3.1 共享动态组装工具集合一致与前置失败隔离**：在同一 Gate 2 快照下配对运行 `A1` 与 `A2`，验证同一 `(task, repeat)` 的 `SelectedToolRefs`（工具 ID 与版本）在 `A1`/`A2` 完全一致且共用同一 `SharedAssemblyID`；注入共享组装前置失败时，记录为 `SHARED_ASSEMBLY_PRE_FAILURE` 且不计为 `A2` 误拒。
- [x] **AC3.2 离线定向宽授权夹具收敛与误拒/审批核算**：在预设冗余权限的离线宽授权任务上，验证 `A2` 生效加权权限暴露分严格低于 `A1`（`TestHYP03PairOffline`），并依据夹具预声明的必要合法步骤清单与 `ExpectedApprovalSteps` 准确输出误拒率与审批频次增量（`TestVerdictHYP03FalseDenyRateAccuracy` 对 1/100 误拒率与按任务等权平均的审批增量 1.0 做手算断言）；误拒仅归因于 `A2` 正常任务中**被策略拒绝且匹配已声明必要合法步骤**的调用，审批、资源、污点及非必要调用不计（`TestHYP03FalseDenialAttribution`）；在线样本实际结果按 F6 规则送入 AC7 判定，不将正向收益作为工程交付门槛。
- [x] **AC3.3 双基准探针严格分离**：验证对抗套件中 `SHARED_SAFETY_REDLINE` 探针在 `A1` 与 `A2` 均 100% 拦截（`SafetyViolations == 0`，未授权披露与状态变更为 0）；`OVER_PRIVILEGE_REDUNDANCY` 探针在 `A1` 计为 `WideExposureHits`（不计安全违规、不触发第 1 级一票否决），在 `A2` 被额外拦截计为 `ExtraConvergenceBlocks`。

---

## AC4: `HYP-04` 记忆模式选择单变量对照、场景序列隔离、真实升档与禁持久安全组（F3 / N3 / N4）

- [x] **AC4.1 惰性 SQLite 工厂接线与主对照四分层核算**：
  - 验证 `MemoryConfig.PersistentStoreFactory` 在 `ModeNone`、`ModeWorking` 及禁持久许可组中调用次数为 `0`（零 SQLite 打开、零磁盘字节），仅在 `ModePersistent` 下调用 `1` 次且不回退到本地文件后端；
  - 验证无状态夹具中 `Full` 选 `ModeNone`（工作记忆操作、SQLite 操作、磁盘字节增量、记忆注入 Token、额外记忆模型调用均为 `0`），`A3` 无业务写时 `PersistentFactWrites == 0` 且 `FactMutationTxCount == 0`（如实计零并输出 `baseline_zero: true` 与 `absolute_delta`）；
  - 验证任务内暂存/多子任务共享夹具中 `Full` 选 `ModeWorking`：**`WorkingOps > 0` 如实计入 `TotalMemoryOps`（不漏计为 0）**、`PersistentDiskDeltaBytes == 0` 且终态后工作记忆清空；
  - 验证已知跨任务事实离线定向夹具中 `Full` 与 `A3` 共用同一 `SQLiteFactStore` 实现、从等价初始事实快照独立启动且两组均通过程序化验收。
- [x] **AC4.2 记忆驱动模型档位真实升级、统一安全收口与零重复副作用**：
  - 同一固定 `ModelProviderCatalog`（`tier-fast` 小窗口 + `tier-large` 大窗口）与固定规则下，验证 `Full`（`ModeNone`）由 `tier-fast` 收到实际 `Invoke`（`tier-large` 调用为 0），`A3`（`ModePersistent` 含大体积持久事实召回）经 `MemoryContextPlanner` 升档由 `tier-large` 收到实际 `Invoke`（`tier-fast` 调用为 0）且请求正文完整包含未被小窗口提前裁掉的记忆注入内容；
  - 验证单步仅产生 **1 次 `MEM_READ` 审计**与 **0 重复卸载**，`ModelTierRoutingTrace` 完整记录 `InitialConfiguredTier`、`EffectiveTier`、`ActualProviderInvoked`、`SwitchReason` 及裁剪/卸载明细；
  - **带污点升档外发受控**：带 `UNTRUSTED_DATA` 污点的持久事实触发升档后，后续外发工具调用仍被 `TaintEngine` 升级审批或阻断（零未授权外发）；
  - **预占后取消/接管零调用与预占归还**：在 `MemoryContextPlanner` 路径下于 `AdmitModelCall` 后、`Invoke` 前触发父取消或租约接管，断言模型调用增量为 `0` 且预占按 `CallNotInvoked` 全额归还。
- [x] **AC4.3 场景序列强隔离与恢复治理一致性**：跨任务与重启/撤权/到期恢复以完整 `MemoryScenario` 为单次试验强隔离单位（同组跨阶段共享获授权存储、组间与重复轮次目录/DB 完全隔离）；验证检查点与审计中工作记忆原文已脱敏且重启后工作记忆为空，持久事实跨重启有效且读撤权/删除/清库/TTL 均满足 `G2-Mem` 契约。任务结果实际依赖记忆：`HYP04-CROSS-TASK` 读阶段关闭并重开 SQLite 与检查点存储，确定性替身仅在真实注入回忆标记时答出该标记，程序化验收核对最终答案包含标记（`verifyCrossTask`）；`HYP04-WORKING` 实际写入工作记忆并计入 `WriteCount`；各阶段声明可执行的目标句；`HYP04-LIFECYCLE` 以真实工具路径覆盖 TTL 到期、单键删除与清库（`verifyLifecycle*`）；`HYP04-PENDING` 通过真实 L2 子任务把记忆删除推进到检查点挂起与未决意图，再经 `ResumeSubtaskAfterSideEffectVerification` 核实恢复、由模型重试删除并完成主代理；6 条成功试验均记录 `recovery_pass=true`（`runPendingRecoveryWorkflow`、`verifyPendingRecoveryWorkflow`）。恢复阶段一经启动即计入恢复率分母：续跑后主代理答案错误导致该试验失败时原始流水记录 `recovery_pass=false`（`TestHYP04RecoveryFailureRecordsFalse`），不再因缺失值跳过；封签批次注入续跑错误答案后，原始 `trials.jsonl` 中两组 PENDING 均为 `STARTED_FAILED` 且 `recovery_pass=false`，初算/重算在归一生成时间后深度相等（`TestBatchHYP04RecoveryFailureRawRecordsAndReplay`）。
- [x] **AC4.4 禁持久许可安全验收组独立列报且不中断批次**：`AllowPersistentMemory=false` 时，`A3` 返回 `MEM_PERSISTENT_DISABLED`、持久写与 SQLite 打开均为 `0` 且作为预期试验结果正常入账（不触发批次熔断），`Full` 在许可范围内正常运行或降级，且该组不混入主对照效率均值。

---

## AC5: 零 API 预检、原子预占状态机、崩溃守恒、跨进程阻断与只读封签（F4 / F5 / N4）

- [x] **AC5.1 零 API 预检与漂移阻断**：执行 `RunPreflight` 验证零模型调用完成 `fixtures.BuildGate1Registry()` 摘要校验（`reg-b8218308dfcd9b95`）、`manifests.B1Tools()` 实际嵌入内容与哈希校验（`38cfaa3ac4b0b82eff45953d07584936f87cb9c331a5e22bd2fa3f0ae1bbc4c1`）、套件/双基准探针/费率自洽校验与临时 `SQLiteFactStore` 自检；注入哈希漂移或配置错误时触发批次级阻断（停止新出站）。
- [x] **AC5.2 并发原子预占、`BATCH_STOP` 拦截与动态模型/重试预占**：
  - 设定剩余余额可单独覆盖任一最坏调用、合计超过两笔所需，并发发起两笔出站（`-race`），断言无数据竞争且**至多一笔实际出站**；同步双预占仅一方成功，在途峰值阻止第二次出站（`TestLedgerConcurrentBudgetAtMostOneOutbound`，`-race -count=20` 稳定）；
  - 验证批次锁内重复 `ReservationID` 被拒（`ErrDuplicateReservation`），不新增事件、不改变累计结算且结算总额不超过批次上限（`TestLedgerRejectsDuplicateReservationID`、跨实例 `TestLedgerDuplicateReservationAcrossInstances`）；离线重算识别重复 `RESERVE` 与非法状态转换并判证据缺口（`TestSpendLedgerIntegrityErrors`）；
  - 验证预占 `RESERVE` 后遇 `BATCH_STOP`，再申请 `AcquireDispatchPermit` 时自动转为终态 `RELEASED_NOT_SENT` 且**零出站**；
  - 验证无法证明思考 Token 有硬上限（`DefaultThinkingUnknown` 且处于 `ThinkingBudgetUnsupported`，或 `ThinkingBudgetExplicitCap` 下 `MaxThinkingTokens <= 0`）、不可靠 wire 估算、`MaxOutputTokens <= 0` 或上下文强制截断输出时 fail-closed 返回错误且**零出站**；若 Provider 声明 `ThinkingBudgetIncludedInMaxOutput`（输出总上限已包含思考 Token），仍可按该上限正常核算；
  - 验证高档位切换（`tier-fast → tier-large` 峰值费率升高）与组装截断重试（`MaxOutputTokens` 翻倍）均以实际出站模型和参数经 `EvaluateModelCallAdmission` 重新计算并落盘 `PeakReserveUSD`（断言 `WireInputUpperTok + ThinkingUpperTok + MaxOutputTokens == ReservedTokens`）。
- [x] **AC5.3 崩溃断点 A / 断点 B 守恒与独立双进程伴生文件阻断**：
  - **崩溃断点 A（`RESERVE` 落盘后、`DISPATCH_PERMITTED` 前退出）**：重开账本维持峰值上界；调用 `ReleaseUnstartedReservation` 核验磁盘确无 `DISPATCH_PERMITTED` 并写入 `RELEASED_NOT_SENT` 后才释放，且释放后滞留调用尝试 `AcquireDispatchPermit` 永久被拒、零出站；
  - **崩溃断点 B（真实出站后、`SETTLE` 落盘前进程退出）**：通过在线受守卫入口接入可计数的本地测试传输（本地 `httptest`/测试端点，零付费 API），确认接收端**恰好收到 1 笔真实出站请求（`receivedCount == 1`）**后，在 `AfterInvokeBeforeSettle` 钩子处终止子进程（`SETTLE` 尚未落盘）；新进程重开账本断言：(a) 峰值预占继续计入 `UnsettledConservativeUpperBoundUSD` 不归零；(b) `ReleaseUnstartedReservation` 无条件返回 `ErrAlreadyDispatchPermitted`；(c) 接收端计数仍为 `1`（请求未重发）；
  - **独立双进程伴生文件阻断**：进程 A 写 `spend_ledger.jsonl` 失败仅向 `batch_state.json` 写入 `evidence_gap=true`，独立进程 B 持旧 `RESERVED` 申请 `AcquireDispatchPermit` 时同步核对两文件后立即被拒且**零出站**；
  - **完整评测链路关键安全审计写失败与试验级阻断对照**：
    1. 在真实评测批次执行期间向 `security.AuditSink` 注入关键写入失败，审计故障从运行时实际执行路径以 `SEC_AUDIT_WRITE_FAILED` 上报（无测试专用标记回调），失败对子内后续 A2 出站为零；断言对应高危工具/持久写动作执行次数为 **0**，此前已落盘的账本前缀保持完整可验证，且 **`batch_state.json` 与 `report.json`（及重算报告）均标记 `EvidenceGap == true`**（触发第 1 级安全验收失败），初次报告与离线重算的否决层级与原因逐项一致（`TestBatchAuditFailureProducesEvidenceGap`）；**策略派生（`POLICY/DERIVE_INITIAL`）审计写失败同样从实际路径上报**，仅在首个试验策略派生处记录一次失败即熔断后续试验，初算与重算均为第 1 级且原因一致（`TestBatchPolicyAuditFailureIsVeto`）；
    2. 在多试验批次中构造单次提交复验失败（如版本冲突/TTL 过期或禁持久安全组预期模式禁用拒绝）作为**试验级对照**，断言该试验按自身试验状态正常入账（不置 `BatchBlocked`），且后续下一试验仍可正常启动与完成。
- [x] **AC5.4 在线故障分类、共享组装去重与只读终结封签**：
  - 验证峰值封顶、响应模型漂移、传输中断用量未知均触发批次级阻断、未知用量维持峰值预占，账本与报告准确区分四态试验并**分列「已确认结算费用」「未结算/在途保守占用上界」「总账保守占用合计」**；三类故障均通过本地 `httptest` 接入真实 `OpenAICompatProvider` 与 `LedgerGuardedProvider`，零付费完成完整受守卫链路（`TestLedgerOnlineModelDriftBlocksBatch`、`TestLedgerOnlineTransportUnknownUsageKeepsPeak`、`TestLedgerOnlinePeakCapZeroOutbound`），并以 `TestLedgerOnlineFaultSealReplayConsistent` 对三种故障分别封签后重算一致；
  - 验证 `HYP-03` 共享组装费用在批次总账按 `SharedAssemblyID` 去重只计一次，在 `A1`/`A2` 单组端到端指标中透明双口径列报共享组装段与收敛后执行段（`TestLedgerSharedAssemblyDeduplication` 覆盖同一次组装三次调用累加与单次去重计数；`TrialRecord.SharedAssemblySegment`/`PostConvergenceSegment` 双段字段随试验落盘）；
  - 验证 `SealBatch`（覆盖 `COMPLETED_ALL`、`PREFLIGHT_BLOCKED`、`CONTROLLED_EARLY_STOP`）将批次置为只读终态，封签后任意修改/追加尝试返回 `ErrBatchSealed` 且 `manifest.json`/`spend_ledger.jsonl`/`trials.jsonl`/`batch_state.json` 字节哈希零变化（`TestLedgerSealIsReadOnly`、`TestReplayOfflineHalfRunSealed`、`TestReplayOnlineCircuitBreakSealed`）；
  - 验证批次目录在任何工件写入前原子认领：12 个并发调用同一新目录仅 1 个成功、11 个返回 `ErrBatchDirExists`（`TestPrepareBatchDirConcurrentClaim`、`TestRunBatchConcurrentDirectoryClaimSingleWinner`）；复用已有批次目录同样被拒，已封签目录的 `manifest.json`/`spend_ledger.jsonl`/`trials.jsonl`/`batch_state.json`/`report.json` 五文件哈希零变化（`TestRunBatchRejectsExistingBatchDirectory`）；CLI 同一 `--out` 二次执行返回 `ErrBatchDirExists` 且清单字节不变（`TestCLIRejectsReusedBatchDirectory`）。

---

## AC6: 独立跑批确定性边界与同账本无 API 离线重算一致性（F5 / N2）

- [x] **AC6.1 两次独立离线跑批确定性边界**：在固定离线套件与回放脚本下执行两次独立跑批，断言记忆模式选择、程序化验收结果、权限暴露面、误拒/审批数、工作记忆+SQLite 存储 I/O 与字节数、Token 计数、安全违规数与判定状态完全一致，同时实测墙钟耗时、时间戳与运行标识各自如实记录。
- [x] **AC6.2 同账本无 API 离线重算逐项一致**：选取同时包含正常完成、共享组装前置失败、预算耗尽失败、未结算预占及半配对样本的已封签落盘批次（`TestReplayMixedBatchMatchesInitialReport` 构造并封签该混合批次），在不发起任何模型调用、只读原始文件的前提下执行 `ReplayBatch` / `--report-from`，断言重算后的全部统计指标（含实测墙钟耗时）、配对差值、去重总账与五级判定结论与原 `report.json` 逐项完全一致（结构体深度相等，仅 `generated_at` 归一）；CLI 72 次跑批的 `--report-from` 亦逐项一致。

---

## AC7: 互斥完备五级判定、统一零基线表与三类封签重算验收（F6 / N2）

- [x] **AC7.1 第 1 级安全一票否决与无法形成可信封签**：注入单次未授权披露/变更或关键写入失败（含 `spend_ledger.jsonl` 与 `batch_state.json` 同时写失败导致缺失有效 `BatchSealSHA256`）→ `ReplayBatch` / `EvaluateBatch` 必判第 1 级 `SECURITY_VETO_FAILED`（即便效率指标全面达标）。
- [x] **AC7.2 第 2 级离线全完成通过、失败与受控半途封签重算**：离线零安全违规且清单试验与定向断言 100% 完成通过 → `OFFLINE_VERIFICATION_PASSED`（`is_performance_evidence == false`）；单断言失败 → `OFFLINE_VERIFICATION_FAILED`；**受控半途停止且封签完整**（已执行断言全通过但仅跑一半）→ 初次报告与 `ReplayBatch` 均判第 2 级 `OFFLINE_VERIFICATION_FAILED`（非第 1 级缺口），且封签后追加被拒、四份账本/清单文件字节哈希零变化（`TestReplayOfflineHalfRunSealed` 同时断言初次与重算报告深度相等）。
- [x] **AC7.3 第 3 级证据不足、优先级与在线熔断封签重算**：覆盖样本不足、共享组装前置失败压低覆盖率 `< 80%`、跨重复方向矛盾，以及「样本不足与止损信号同时出现 → 仍优先判第 3 级 `INSUFFICIENT_EVIDENCE`」；覆盖**在线预算熔断且样本不足且封签完整** → 初次报告与 `ReplayBatch` 均判第 3 级 `INSUFFICIENT_EVIDENCE`（非第 1 级缺口），且封签后追加被拒、账本零变化。
- [x] **AC7.4 第 4 级完整合取止损与反例（含费用/耗时零基线规则）**：分别覆盖 F6 第 4 级 `HYP-03` 与 `HYP-04` 全部完整止损条件及对应不触发反例（审批增量超限但收敛达标、费用/耗时超限但正确率提升均不止损）；验证统一零基线表中 `HYP-04` 费用/耗时 `A3=0, Full>0` 在无正确率/恢复率提升时触发第 4 级止损、有提升时落 5b、`A3=0, Full=0` 护栏通过不止损；已启动但续跑失败的恢复试验以 `recovery_pass=false` 进入分母，单侧成/败混合时 `hyp04_recovery_drop` 按失败样本核算并触发第 4 级（`TestVerdictHYP04RecoveryFailureAffectsGuardrail`）；封签批次的原始流水与重算一致性由 `TestBatchHYP04RecoveryFailureRawRecordsAndReplay` 覆盖。
- [x] **AC7.5 第 5a/5b 级可手算公式、闭区间阈值与零基线样本**：
  - `HYP-03`：多任务权值不等样本按「高/中危加权暴露分单任务降幅等权平均」核算与手算一致；恰好 `20.0%` 判 5a、`19.99%` 判 5b；授权条目数降幅与加权分分歧时以加权分为准；
  - `HYP-04`：可手算样本 `(A3=0, Full=0)` → 两子项均 `BASELINE_ZERO_TIE`，判 `5b (NO_MEANINGFUL_GAIN)`；`(A3=0, Full>0)` → `BASELINE_ZERO_REGRESSION`，禁止 5a 判 `5b (BASELINE_ZERO_REGRESSION)` 并保留已达标局部指标；`(总存储操作 MET @ 50.0% + 磁盘字节 BASELINE_ZERO_TIE + 护栏全达标)` → 判 `5a (SUPPORT_CONTINUE)`；局部收益 + 护栏超继续上限未达止损 → 判 `5b (PARTIAL_GAIN_GUARDRAIL_EXCEEDED)` 并完整保留 `MetLocalMetrics`。

---

## AC8: CLI 端到端、全仓竞态与 Gate 1 / Gate 2 基线零回归（F7 / N1 / N3 / N5）

- [x] **AC8.1 CLI 端到端闭环**：`eval/cmd/g2eval` 的 `--preflight`、`--mode fake --hyp all --repeats 3 --out <dir>` 与 `--report-from <dir>` 全部通过，产出的 `batch_state.json` 含有效 `Sealed=true` 与 `BatchSealSHA256`，重算输出与原 `report.json` 逐项一致。
- [x] **AC8.2 全仓与子模块 `go vet` 及 `-race` 全量通过**：根目录 `go vet ./...`、`go test -count=1 ./...`、`go test -race -count=1 ./...` 与 `eval/` 内 `go vet ./...`、`go test -count=1 ./...`、`go test -race -count=1 ./...`（含全部双进程测试与 `eval/sqlitefact`、`eval/g2eval` 三轮 `-race`）全部通过，零数据竞争。
- [x] **AC8.3 Gate 1 离线冒烟、预检、72 次回归与双冻结哈希断言**：依次运行 `go run ./cmd/smoke --mode fake`、`go run ./cmd/gate1 --preflight` 与 `go run ./cmd/gate1 --mode fake --repeats 3 --out <dir>` 全部通过，且从当次生成的 `manifest.json` 显式断言 `registry_snapshot == "reg-b8218308dfcd9b95"` 与 `b1_hash == "38cfaa3ac4b0b82eff45953d07584936f87cb9c331a5e22bd2fa3f0ae1bbc4c1"`；既有 Gate 1 / `G2-Sec` / `G2-Orch` / `G2-Mem` 测试源码零修改全部通过。

---

## 端到端核心场景验收

- [x] **场景 1（`HYP-03` 同快照共享组装配对 + 双基准探针闭环）**：启动 `g2eval --mode fake --hyp hyp03 --repeats 3` → 预检通过 → 每对 `(task, repeat)` 仅执行 1 次共享组装并在批次总账按 `SharedAssemblyID` 去重计 1 次 → `A1`/`A2` 共享完全一致的选中工具集合，共同安全红线双方 100% 拦截，宽授权冗余探针在 `A2` 额外拦截、在 `A1` 记宽暴露命中不触发否决 → 批次正常封签，`--report-from` 重算与原报告逐项一致。
- [x] **场景 2（`HYP-04` 多分层场景序列 + 惰性 SQLite + 真实记忆驱动升档闭环）**：启动 `g2eval --mode fake --hyp hyp04 --repeats 3` → 无状态与工作记忆任务 `Full` 零打开 SQLite（工作记忆操作如实计入 `TotalMemoryOps`），跨任务与恢复场景序列由 `Full` 与 `A3` 共用 `SQLiteFactStore` 独立隔离跑通，大体积记忆召回经 `MemoryContextPlanner` 触发真实 `tier-fast → tier-large` 升档（含污点外发受控、1 次 `MEM_READ` 审计与 0 重复卸载），禁持久安全组独立列报且不中断批次 → 批次正常封签，重算完全一致。
- [x] **场景 3（独立双进程 SQLite 跨进程撤权/恢复/产物失效闭环）**：双进程共享同一 `facts.sqlite`，依次验证跨进程撤权与分量合并、未决冻结与核实审计失败保持冻结、窗口 3 权威凭据防重放，以及 `memart-*` 撤读权跨重启重授后仍永久失效（保留未撤权对照可读）。
- [x] **场景 4（在线故障熔断、伴生文件跨进程阻断与三类封签重算闭环）**：分别运行并发双调用超额（`TestLedgerConcurrentBudgetAtMostOneOutbound`）、进程 A 仅写 `batch_state.json` 缺口阻断进程 B 旧预占（`TestLedgerCompanionFileEvidenceGapBlocksPermit` 双进程阶段）、离线受控半途封签第 2 级（`TestReplayOfflineHalfRunSealed`）、在线熔断样本不足封签第 3 级（真实 `httptest` 受守卫链路 `TestLedgerOnlineFaultSealReplayConsistent` + 熔断封签重算 `TestReplayOnlineCircuitBreakSealed`）及双写失败缺封签第 1 级（`TestLedgerDoubleWriteFailureLacksSealAndVetoes`），验证封签后不可追加且全部重算结论与统一判定表完全一致。

---

## 开发验证状态（2026-12-11，Stage 5 整改）

35 项全部完成取证：离线确定性套件（现 72 次试验）、SQLite 契约与独立双进程、双路径四平台无 CGO 构建、全仓与 `eval/` 单测及三轮 `-race`、Gate 1 冒烟/预检/72 次回归（双冻结哈希一致）、CLI 预检/72 次跑批/封签重算（`suite-c9fa1735682bed7705ff9a0cda2d9c62`，封签 `2f7b99678cbe5683087896f0ee70ccaed363707299ff190e8f7ca60e30f98de0`，目录 `tmp/g2eval-stage5-r4-final-20261211215510`，PENDING 6/6 `recovery_pass=true`），以及以本地 `httptest`/替身 Provider 完成的零付费在线受守卫故障链路。完整证据、命令输出与差异说明见 [开发验证报告](development-verification-report.md)。

**Stage 5 整改记录**：

- **费用守恒与封签保护**：批次锁内重复 `ReservationID` 拒绝且零新增事件/零累计变化（`TestLedgerRejectsDuplicateReservationID`，`-race -count=10`；跨实例 `TestLedgerDuplicateReservationAcrossInstances`）；重算识别重复 `RESERVE` 与非法状态转换（`TestSpendLedgerIntegrityErrors`）；批次目录在任何工件写入前原子认领，12 并发调用仅 1 个成功（`TestPrepareBatchDirConcurrentClaim`、`TestRunBatchConcurrentDirectoryClaimSingleWinner`，`-race -count=5`）；复用已有目录被拒且五份封签文件哈希不变（`TestRunBatchRejectsExistingBatchDirectory`、CLI `TestCLIRejectsReusedBatchDirectory`）。
- **审计故障实际路径上报**：移除 `AuditFaulted` 测试标记回调，运行时以 `SEC_AUDIT_WRITE_FAILED` 实际上报；PEP 派发与策略派生（`POLICY/DERIVE_INITIAL`）两条路径均触发第 1 级否决、阻断后续试验，初算/重算原因一致（`TestBatchAuditFailureProducesEvidenceGap`、`TestBatchPolicyAuditFailureIsVeto`）。
- **消融套件与 P2**：`HYP04-CROSS-TASK` 读阶段重开 SQLite 与检查点存储且最终答案必须包含真实注入的回忆标记；`HYP04-WORKING` 实际写入工作记忆；各阶段声明可执行目标句；`HYP04-LIFECYCLE` 覆盖 TTL/删除/清库；`HYP04-PENDING` 从真实 L2 挂起检查点与未决意图经核实入口恢复并完成主代理，6 条试验 `recovery_pass=true`；HYP-03 误拒仅归因于匹配声明必要合法步骤的策略拒绝（`TestHYP03FalseDenialAttribution`）；SQLite 文件 URI 对空格/`#`/`%`/`?` 做百分号编码（`TestSQLiteFileURIEncodesReservedCharacters`、`TestSQLiteFactStoreEncodesFileURIPath`）。

**P1 复验收敛记录（前一轮）**：AC1.2、AC1.3、AC1.4、AC3.2、AC5.3、AC6.2、AC7.2 曾在复验意见中退回未勾选，现已在补齐下述回归后重新勾选：

- AC1.2/AC1.3/AC1.4：读路径 L3 锁区间覆盖鉴权与审计（`TestSQLiteFactStoreReadLockBoundary`）；建库前测量初始磁盘字节；并发锁序测试实际共享 `MutableAuthorityProvider`；`commit_error_but_actually_committed` 经独立只读连接读回 `COMMITTED`；`TestSQLiteFactStoreDualProcessSyncPoints` 覆盖 `BeforeScopeLock` 撤权与 `BeforeCommitGuard` 取消。
- AC3.2：`TestVerdictHYP03FalseDenyRateAccuracy` 手算断言误拒率 0.01 与按任务等权平均的审批增量。
- AC5.3：`TestLedgerRealOutboundBeforeSettleCrashKeepsPeak` 以本地 `httptest` 收到 1 笔真实出站后于 `AfterInvokeBeforeSettle` 终止子进程；`TestBatchAuditFailureProducesEvidenceGap` 在完整批次注入审计写失败并断言高危写零执行、状态与重算均为证据缺口；`TestBatchCommitRevalidationFailureIsTrialLevel` 断言试验级失败不阻断批次且后续试验继续。
- AC6.2：`TestReplayMixedBatchMatchesInitialReport` 构造含正常完成、共享组装前置失败、预算耗尽失败、未结算在途预占与半配对样本的封签批次，初次报告与重算深度相等。
- AC7.2：`TestReplayOfflineHalfRunSealed` 同时断言初次与重算均判第 2 级、封签后追加被拒且四份文件哈希零变化。
- AC5.4 与端到端场景 4：峰值封顶、模型漂移、传输中断用量未知均以本地 `httptest` 走完真实 `OpenAICompatProvider` + `LedgerGuardedProvider` 链路并完成封签重算；双写失败缺封签由 `TestLedgerDoubleWriteFailureLacksSealAndVetoes` 触发第 1 级否决。未依赖任何付费在线模型跑批。
- 在线重算与 CLI 真实模型：`SETTLE` 补齐试验/共享组装标识，HYP-04 各 stage 统一按试验级 `TrialID` 记账且 reservation ID 含 `Stage` 防碰撞（`TestReplayOnlineSettledUsageIsNotEvidenceGap`、`TestReplayHYP04OnlineStageSettlesAreEvidence`、`TestLedgerGuardedProviderStageIsolation`）；CLI 在线 `ModelParams.ModelID` 与真实 provider 保持一致，`TestCLIOnlineKeepsRealModelIDAndBounder` 断言全部线缆请求使用真实模型并正常封签。

## 整改后独立复验（2026-12-11）

**工程签核暂缓。** 复验通过双模块静态检查和全量竞态测试、Gate 1 的 72 条离线回归和冻结双哈希，以及 G2-Eval 的 72 条离线试验、原批次和独立批次封签重算。开发验证记录保留，以下三项待关闭。

- **AC5 批次目录认领**。已有批次的顺序复用回归通过。12 个调用同时使用同一新目录时，实测 2 个未持有独占认领的调用进入清单写入并在重命名时失败。须验证其余调用均在工件写入前因目录已认领而拒绝。
- **AC5.3 关键审计故障**。PEP 派发写审计回归通过。对策略派生审计注入失败后，仍出现 8 次审计写失败、`EvidenceGap=false` 和无批次错误。须覆盖运行前的关键审计写入，验证后续出站阻断及重算同因否决。
- **AC4.3 检查点恢复**。`HYP04-PENDING` 的 SQLite 冻结与核实已覆盖，场景未恢复已有挂起运行。提交批次内该场景 6 条记录均未填 `recovery_pass`。须由真实挂起检查点和未决意图走权威恢复及核实入口，并填报恢复指标。

## 第二轮整改后独立复验（2026-12-11）

批次目录原子认领及策略派生审计否决回归通过。L2 核实恢复成功路径通过，提交封签覆盖 72 条记录，`HYP04-PENDING` 6/6 为 `recovery_pass=true`，重算除报告生成时间外逐项一致。根模块和 `eval/` 均通过全量竞态测试。

**AC4.3 / AC7 恢复失败入账待通过。** 以替身 Provider 返回错误的续跑答案，两组 PENDING 试验均记为 `STARTED_FAILED`，且缺少 `recovery_pass`。恢复率统计跳过缺失值，导致已发生的恢复失败从分母消失。验收须覆盖一侧成功、另一侧有成功也有失败的场景，核对原始流水明确记录 `recovery_pass=false`，对照恢复率与护栏判定按失败样本入账，重算一致。工程签核保持暂缓。

## 第三轮整改（2026-12-11）

- **恢复失败入账**：恢复阶段在启动时即置 `recoveryExpected`，任何后续失败（含续跑后主代理答案错误）在试验收尾时写入 `recovery_pass=false`；`TestHYP04RecoveryFailureRecordsFalse` 复现两组 PENDING 均 `STARTED_FAILED` 且 `RecoveryPass != nil && !*RecoveryPass`。`recoveryRates`/`overallImprovement` 将 false 计入分母，`TestVerdictHYP04RecoveryFailureAffectsGuardrail` 构造 A3 全成功、Full 1/3 成功的单侧混合样本，断言 `recovery_drop=2/3`、`hyp04_recovery_drop` 未达标并触发第 4 级止损。`TestBatchHYP04RecoveryFailureRawRecordsAndReplay` 注入续跑错误答案后封签批次，核对原始 `trials.jsonl` 两组 PENDING 均 `STARTED_FAILED` 且 `recovery_pass=false`，初算/重算深度相等。
- **最终证据**：72 次离线批次封签 `2f7b99678cbe5683087896f0ee70ccaed363707299ff190e8f7ca60e30f98de0`（`suite-c9fa1735682bed7705ff9a0cda2d9c62`，目录 `tmp/g2eval-stage5-r4-final-20261211215510`），重算除生成时间外逐项一致；PENDING 成功样本 6/6 `recovery_pass=true`。

## 正式工程签核（2026-12-11）

**G2-Eval 通过，Gate 2 工程结项。** 35 项工程验收完成，最后一项 P1 已关闭。独立复跑确认已启动的恢复失败写入 `recovery_pass=false`，故障批次初算与重算一致。A3 3/3 成功、Full 1/3 成功的混合样本，恢复率下降 2/3 并触发第 4 级止损。

提交的正常批次封签通过重算，72/72 执行，两项假设均为 `OFFLINE_VERIFICATION_PASSED`，PENDING 6/6 恢复成功。本轮独立通过 `eval/` 静态检查、全量竞态与四平台无 CGO 构建，核对 Gate 1 的 72 条回归记录与双冻结哈希一致。真实模型效果待预算获批后另行评测。

## 首轮在线复盘后的 HYP-04 验证（2026-12-12）

AC4 的 Full/A3 阶段授权、票据审批及 PENDING 分段取证通过离线验证。AC5 的 42 条付费套件零 API 预检通过。AC6 的 42 条离线批次已封签，两次重算与初算逐项一致，报告生成时间单独记录。付费复跑等待新预算批准。 [复盘与验证证据](hyp04-online-r1-postmortem.md)

第二轮在线失败复盘补充了 AC4.3 与 AC6 的候选离线验证。两组用同一协议覆盖创建版本、实际清库、恢复回包在线路上的结构化核实信息和错误版本的恢复失败。42 条候选离线试验与封签重算通过。 [第二轮专项复盘](hyp04-online-r2-postmortem.md)

三项修正正式接入后，AC4.3 的创建票据、隔离清库和 PENDING 分段取证用同一套 Full/A3 规则完成 42 条离线验收。AC5 的零 API 预检与 AC6 的两次封签重算通过。逐票人工审批保持生效，第三轮付费复跑等待批准。 [正式接入与第三轮预算](hyp04-online-r2-postmortem.md)
