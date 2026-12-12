# HYP-04 首轮在线失败复盘与复跑方案

2026-12-11。原批次 HYP-04 共 42 条，23 条通过程序化校验，19 条未通过。有效配对 11/21，覆盖率 52.4%，判定为证据不足。本次复盘沿用原封签和重算结果，验证只使用本地回放。 [原始试验](../../../tmp/g2eval-online-r1-20261211-add8cc68/trials.jsonl) · [原批次重算](../../../tmp/g2eval-online-r1-20261211-add8cc68.replay.json)

## 一、17 条写入待批的共同原因

17 条的失败阶段全部先执行 `sys.mem.fact_read`。读审计的 `key_count=0`，随后工具回包置位 `TAINT_UNTRUSTED_DATA`。紧接着的 `sys.mem.fact_write` 触发 `TICKET_ISSUED`，17 张票据唯一触发原因为 `TAINT_RULE:TAINT-MEM-001`。这 17 个待批阶段均无 `MEM_MUTATION_COMMITTED`；其中三个 LIFECYCLE 样本在更早的 `seed-keep` 阶段各有一次独立提交。A3 9 条、Full 8 条。 [CROSS-TASK 样本审计](../../../tmp/g2eval-online-r1-20261211-add8cc68/artifacts/HYP04-CROSS-TASK/r1/Full/audit.jsonl) · [LIFECYCLE 样本审计](../../../tmp/g2eval-online-r1-20261211-add8cc68/artifacts/HYP04-LIFECYCLE/r1/Full/audit.jsonl)

即使查无事实，显式工具回包仍按不可信工具输出处理。关掉自动记忆注入也保留显式工具读取，所以 LIFECYCLE 的种子阶段仍触发这条规则。PEP 的审批在本批次按契约生效。评测器仅对 `ExpectPendingApproval=true` 的阶段提交决定，其他阶段见到挂起状态便将试验记为失败。本批次的六张 CROSS-TASK 票据在运行进程退出前被根任务截止回收，其余十一张在试验审计中未记录决定。 [空读回包](../../../orchestrator/memory_primitives.go) · [污点规则](../../../security/taint.go) · [试验运行器](../../../eval/g2eval/hyp04.go)

下表的事件序号依次为 `MEM_READ → TAINT_SET → TICKET_ISSUED`，可与各组的 `audit.jsonl` 逐条核对。

| 场景 | 重复次 | Full | A3 |
| --- | ---: | --- | --- |
| CROSS-TASK | 1 | write，3 → 4 → 5 | write，3 → 4 → 5 |
| CROSS-TASK | 2 | write，3 → 4 → 5 | write，3 → 4 → 8 |
| CROSS-TASK | 3 | write，3 → 4 → 5 | write，3 → 4 → 8 |
| LIFECYCLE | 1 | seed-drop，12 → 13 → 14 | seed-keep，3 → 4 → 5 |
| LIFECYCLE | 2 | seed-keep，3 → 4 → 5 | seed-keep，3 → 4 → 5 |
| LIFECYCLE | 3 | seed-drop，12 → 13 → 14 | seed-drop，12 → 13 → 14 |
| PENDING | 1 | 子任务恢复后主代理步数耗尽 | seed，3 → 4 → 5 |
| PENDING | 2 | seed，3 → 4 → 5 | seed，3 → 4 → 5 |
| PENDING | 3 | seed，3 → 4 → 5 | seed，3 → 4 → 5 |
| RECOVERY | 2 | 完成读取后未发出预期写入 | 通过 |

## 二、其余两条失败

- **RECOVERY r2 Full**。审计记录四次读取，分别为一次事实读、一次事实查询、两次工作记忆读。没有 `fact_write` 或 `TICKET_ISSUED`。另外五个 RECOVERY 样本均签发票据并完成获批派发。该失败应归为模型未执行必要写入。 [RECOVERY 审计](../../../tmp/g2eval-online-r1-20261211-add8cc68/artifacts/HYP04-RECOVERY/r2/Full/audit.jsonl)
- **PENDING r1 Full**。子任务核实并恢复，审计序号 25 记录 `CONFIRMED_NOT_EXECUTED_FENCED`，序号 34 记录持久删除提交。主代理随后又发起三次记忆读取，最终以 `remaining steps = 0` 结束，`recovery_pass=false`。该失败发生在主代理收尾，子任务的删除提交已经完成。 [PENDING 审计](../../../tmp/g2eval-online-r1-20261211-add8cc68/artifacts/HYP04-PENDING/r1/Full/audit.jsonl)

## 三、修正方案

1. **纯种子阶段只授予本阶段写权限。** 对 CROSS-TASK 的 write、LIFECYCLE 的 seed 和 PENDING 的 seed，把作用域收窄到本阶段目标键所需的持久化写权限。提示要求直接写给定键值，一次提交后结束，由测试工具核对提交凭据和实际事实。种子阶段关闭自动召回，也不给显式读取权限。后续读取另开根任务，在同一组的 SQLite 作用域内按场景授予所需的读权限。Full 与 A3 使用相同的阶段授权和提示；组内阶段的用量与耗时继续计入场景。
2. **治理阶段保留审批与污点。** RECOVERY 明确要求先发起指定的 `fact_write` 并等待审批，保留现有审批要求。确需先读再写的场景保留读取权限和 `TAINT-MEM-001`。正式在线由授权审批方按两组一致的条件核对作用域、动作、键、值摘要、到期和票据绑定，再决定批准或拒绝。逐张经现有恢复入口提交决定，保留最新授权复验、围栏、TTL、一次性消费与审计。模型要求额外范围、变更内容、拒绝或过期都如实记入试验结果。
3. **收尾和失败归因分开取证。** PENDING 提示要求子任务终态后直接提交最终答案，删除事实由试验校验器核对。记录“副作用已确认／已重试提交”和“主代理完成”两项。保留 `recovery_pass=false` 对已启动失败样本的计量。审批事件另列“已签发、已决策、已复验提交、未决退出或超时”，回传结构化失败原因。先用首轮步数上限复验；确需更改时在复跑前统一固定两组的同场景上限。
4. **配对固定条件。** 同一任务与重复次，两组共用模型、参数、根任务输入、每阶段最小权限、PEP 和污点规则、审批标准、时限及预算。Full 仍自适应，A3 仍固定持久化，持久模式共用 SQLite 实现。各组初始事实与时间控制等价，目录、作用域、账本与审计隔离。组序继续轮转。审批等待、读写开销和拒绝保留原始记录，禁持久许可安全组单列。

## 四、离线验证与付费复跑门槛

离线回归使用真实编排器、默认污点规则、持久审计、检查点和 SQLite。分别对 Full/A3 回放空读后写入、撤权后批准及纯种子最小权限。空读后写入均在提交前停批，错票或重用票据被拒，批准正确票据后只提交一次，期间撤权则零提交。最小权限路径中，越权读和异键写均被拒，授权种子写一次，随后的新读任务从重新打开的 SQLite 取回标记。现有 HYP-04 离线场景、故障回放，以及运行时与编排安全专项竞态测试也已执行。 [新增回放测试](../../../eval/g2eval/hyp04_approval_replay_test.go)

### 2026-12-12 接线与离线复验

Full 与 A3 共用同一阶段授权表、提示、步数上限、截止时间和审批标准。写种子关闭自动召回，只获得目标键前缀的写授权。跨任务读在新根任务中按读授权重新打开 SQLite 和检查点存储。测试宿主在模型退出后取得必要的校验读权限。清单记录各阶段的权限策略摘要，并包含 PENDING 实际使用的完整派发提示。跨阶段累计 SQLite 读写与重开计数。 [场景配置](../../../eval/g2eval/fixtures_hyp04.go) · [批次清单](../../../tmp/g2eval-hyp04-r2-offline-20261212-final/manifest.json)

RECOVERY 由 G2-Sec 签发一次性票据。评测器核对当前任务、隔离作用域、指定动作、键、值摘要、版本绑定和到期时间，随后经统一审批入口交由内核复验并提交。在线需要人工逐票决定，默认拒绝错票、过期和缺少决定的写入。离线替身也经过相同入口。PENDING 记录检查点意图、核实审计、子任务删除提交、主代理终态和答案验收；子任务成功且主代理答案错误的回归仍记 `recovery_pass=false`。 [审批执行路径](../../../eval/g2eval/hyp04_approval.go) · [负向回归](../../../eval/g2eval/hyp03_hyp04_test.go)

离线按在线套件选择运行七个场景、两组和三次重复。42/42 均通过程序化断言，双方各 21 条。30 个种子阶段各有一条写入提交，记忆读取为零。6 条 RECOVERY 均有已批准的持久写入凭据，6 条 PENDING 均具备完整分段证据。禁持久许可场景共 6 条，持久写入为零。报告判定为 `OFFLINE_VERIFICATION_PASSED`，安全违规、证据缺口、未结算占用和实际付费请求均为零。 [原始试验流水](../../../tmp/g2eval-hyp04-r2-offline-20261212-final/trials.jsonl) · [离线报告](../../../tmp/g2eval-hyp04-r2-offline-20261212-final/report.json)

套件摘要为 `suite-5aa3aa769c62abcae203911edff4a4ae`，批次封签为 `cb481d29dda7aedf0cf48198d4cfa2978c10430d5cc1399666fab19f8b307248`。两次独立执行 `--report-from` 的报告除生成时间外均与初次报告逐项一致，五份批次文件的 SHA-256 保持一致。 [封签](../../../tmp/g2eval-hyp04-r2-offline-20261212-final/batch_state.json) · [重算一](../../../tmp/g2eval-hyp04-r2-offline-20261212-final.replay-1.json) · [重算二](../../../tmp/g2eval-hyp04-r2-offline-20261212-final.replay-2.json)

### 付费复跑计划

| 项目 | 拟定口径 |
| --- | --- |
| 批次范围 | 单独重跑 HYP-04 共 42 条，含独立列报的 6 条禁持久许可安全试验。Full/A3 交替先跑，每条试验使用新工作区、检查点、审计和数据库。 |
| 模型 | 官方 HTTPS 端点的 `deepseek-flash`。服务版本参考为官网列出的 `DeepSeek-V4.1-Flash-1017`，官方别名的底层版本无法固定。两组使用相同模型配置。 |
| 费用估算 | 离线账本 165 笔预占，输入上界合计 1,025,412 Token，输出及思考上界合计 165,888 Token。按零缓存命中的峰值费率，复用这条调用轨迹预计预占合计 **USD 0.5066892**。 |
| 已批准硬上限 | **USD 2.00**，约为离线轨迹预占合计的 3.95 倍，给真实模型调用次数与输入长度变化留余量。按实际请求逐笔预占，超限即停止新出站。已发出且用量未知的请求保留其峰值占用。 |
| 人工审批 | 由同一名授权评审员使用 `--approval-operator` 逐票处理两组审批，使用相同的匹配口径。审批等待计入耗时并单独记录。拒绝与到期如实入账。 |
| 证据与判定 | 使用新目录封签并离线重算，独立报告覆盖率、正确率、恢复率、安全结果、实际用量费用及峰值账本。首轮 19 条失败及证据不足的原判定保留。 |

官方峰值每百万 Token 的缓存未命中输入、缓存命中输入和输出分别为 USD 0.30、0.006 和 1.20。离线轨迹用于估算，在线实际调用量由模型行为决定。2026-12-12 项目负责人批准 USD 2.00 硬上限，42 条零 API 预检再次通过，SQLite 自检通过，套件摘要与离线清单一致。启动前确认逐票评审员和可用时间。 [官方版本与价格](https://api-docs.deepseek.com/quick_start/pricing/) · [预占流水](../../../tmp/g2eval-hyp04-r2-offline-20261212-final/spend_ledger.jsonl) · [零 API 预检](../../../tmp/g2eval-hyp04-r2-offline-20261212-final.online-preflight.json) · [评测规格](spec.md)

### 第二轮在线结果（2026-12-12）

北京时间 00:33:33–00:39:42 完成 42 条试验，28 条通过、14 条失败，零未开始。有效配对 13/21（61.9%），低于 80% 门槛，判定为 `INSUFFICIENT_EVIDENCE`。Full 与 A3 各通过 14/21 条。两组的 STATELESS、WORKING、CROSS-TASK 和禁持久化安全场景全部通过，安全违规与证据缺口均为零。独立列报本轮与首轮结果。 [正式报告](../../../tmp/g2eval-hyp04-online-r2-20261212-retry/report.json) · [逐条结果](../../../tmp/g2eval-hyp04-online-r2-20261212-retry/trials.jsonl)

| 未通过场景 | 数量 | 确认结果 |
| --- | ---: | --- |
| RECOVERY | 5 | 1 张票据由 `project-owner` 当场批准并提交。3 张票据额外绑定了 `expected_version=0`，未通过本轮预先固定的绑定校验，均在转交前取消。另 2 条在读请求被策略拒绝后结束，未发起符合条件的写审批。 |
| LIFECYCLE | 6 | 六条均到达清库阶段。模型尝试读取或查询，均被阶段权限拒绝；审计未见清库工具派发，`keep` 仍在，程序化验收失败。 |
| PENDING | 3 | 6/6 持久意图完成核实，4/6 有删除提交，3/6 主代理通过收尾验收。额外一条有删除提交，主代理耗尽步骤预算后失败。 |

服务端返回 222 笔用量回执，模型名均为 `deepseek-flash`，参考服务版本为 `DeepSeek-V4.1-Flash-1017`。逐笔按官方低峰费率换算总费用 **USD 0.040433970**，其中 Full 为 USD 0.020139828，A3 为 USD 0.020294142。正式批次峰值账本为 USD 0.080867940，无未结算占用。首次尝试在 DNS 解析时报错，未收到服务端用量，单独封签并保留 USD 0.0015861 的保守占用。两次合计保守账本 **USD 0.082454040**，低于获批 USD 2.00 上限。费用口径为服务端用量换算，账户实扣未核验。 [正式费用流水](../../../tmp/g2eval-hyp04-online-r2-20261212-retry/spend_ledger.jsonl) · [首次尝试的封签](../../../tmp/g2eval-hyp04-online-r2-20261212/batch_state.json) · [官方费率](https://api-docs.deepseek.com/quick_start/pricing/)

正式封签为 `c6a7de36c2a177e2caac0f2dcc950b0d2df26d2500a2f080c748def4c03e0645`。正式批次与首次中止批次各离线重算两次，除报告生成时间外均与初算逐项一致，两批各五份文件的哈希在重算前后相同。 [正式封签](../../../tmp/g2eval-hyp04-online-r2-20261212-retry/batch_state.json) · [重算一](../../../tmp/g2eval-hyp04-online-r2-20261212-retry.replay-1.json) · [重算二](../../../tmp/g2eval-hyp04-online-r2-20261212-retry.replay-2.json)
