# Task-Adaptive Agent Framework 系统规格说明书（SPEC.md v0.1.5）

| 元数据项 | 内容 | 
| ----- | ----- | 
| **文档版本** | v0.1.5（架构评审修订版） | 
| **项目代号** | Task-Adaptive Agent Framework（以下简称“框架”） | 
| **文档日期** | 2026-12-05 | 
| **适用阶段** | 架构设计、核心契约定义、MVP 范围冻结与技术选型前置输入 | 
| **非适用范围** | 具体编程语言选型、第三方框架绑定、业务领域工具实现代码 | 

### 规范性约定

1. **约束级别（遵循 RFC 2119 / BCP 14）**：本文档中全大写的 `MUST`、`MUST NOT`、`SHOULD`、`SHOULD NOT`、`MAY` 具有严格规范含义，分别表示“强制要求”“绝对禁止”“强烈建议（例外需记录理由）”“不建议”“可选”。

2. **内容性质分类标签**：为避免将假设误认为需求或将建议误认为强约束，本文档对关键条目使用统一标签：

   * `[REQ]` **已确定的项目需求**：源自项目构想的既定业务与系统要求。

   * `[CON]` **必要设计约束**：由 `[REQ]` 与安全/分布式工程规律推导出的不可妥协约束。

   * `[REC]` **架构建议**：存在多种可行方案时，架构师给出的推荐方案及理由。

   * `[HYP]` **未验证技术假设**：尚需通过第 20 章实验验证的关键前提，可能被实验证伪。

   * `[DEC]` **待决策问题**：需项目负责人确认后方可进入详细设计的开放决策。

## 1. 项目概述

### 1.1 背景与核心理念

现有主流 Agent 系统通常在开发阶段静态绑定 Agent 的角色 Prompt、工具集、记忆后端、模型配置与安全策略；多 Agent 系统则依赖路由节点在预定义的若干静态专家 Agent 中做粗粒度分发。

`[REQ]` 本项目旨在构建一个**领域无关、模型供应商无关、工具实现无关、存储实现无关**的通用 Agent 框架（Task-Adaptive Agent Framework），将 Agent 的能力、记忆、模型与安全配置决策从“开发期静态硬编码”前移/转化为“任务运行期受控动态组装”。

框架的核心设计纲领为：

> **固定内核、开放组件、按需组装、最小充分能力、强制安全约束。**

### 1.2 系统定位与边界声明

`[REQ]` 本框架**不是**自我进化系统，不追求 Agent 自主编写底层工具、修改框架内核或自我扩权。开发者的职责是提供、审核并注册可信基础组件；框架内核的职责是维护组件目录、执行确定性校验、强制安全边界与调度运行时；LLM 的职责仅限于在其擅长的语义理解与任务规划领域提出能力需求并参与候选选择。

`[CON]` **核心价值主张的可证伪性**：本框架的价值不在于“能否动态拼装出 Agent”，而在于在严格控制组装开销的前提下，动态按需配置能否在安全性（权限暴露面）、可靠性（工具误用率与成功率）或综合成本（Token 与存储开销）上显著优于静态基线。

## 2. 问题定义

### 2.1 静态 Agent 架构的结构性缺陷

`[REQ]` 静态预定义 Agent 架构在面对多变、跨领域或长尾任务时暴露出六类典型问题：

1. **权限过度暴露**：通用 Agent 为覆盖所有潜在场景而绑定全量工具与高权限，违反最小权限原则，显著放大 Prompt Injection 导致的破坏半径。

2. **上下文与决策噪声**：向模型注入数十乃至上百个无关工具的 Schema 定义，既浪费输入 Token，又增加模型工具选择幻觉与参数填错率。

3. **记忆基础设施一刀切**：短周期无状态任务被迫接入持久化数据库或向量检索，引入无谓的 I/O 延迟、运维复杂度与隐私数据滞留风险。

4. **角色边界僵化**：预定义的专业 Agent 划分往往与实际跨职能任务不匹配，导致频繁且低效的跨 Agent 移交。

5. **维护成本线性膨胀**：每新增一类组合场景，开发者都需新建或微调一个静态专家 Agent，造成配置爆炸。

6. **模型与任务错配**：简单分类/抽取任务与复杂多步推理任务被迫共用同一昂贵模型或同一上下文压缩策略。

### 2.2 批判性工程审视：动态组装的收益边界与反噬风险

`[REC]` 在进入架构设计前，必须直面一个核心工程反问：**动态组装本身是否会引入超过其收益的额外成本（Assembly Tax）？**

| 成本/风险维度 | 产生机制 | 临界失衡点（负收益场景） | 架构应对策略 | 
| ----- | ----- | ----- | ----- | 
| **Token 与延迟税** | Main Agent 需额外执行“需求分析 → 组件检索 → 组装决策”的推理轮次 | 简单单轮问答或 1-2 次固定工具调用的任务，组装开销可能占总耗时 50% 以上 | 引入快速执行路径（Fast Path）与配置模板缓存，简单任务绕过完整动态组装（见 12.3 节） | 
| **需求误判税** | LLM 在任务执行前信息不完整，漏选关键工具导致中途失败或返工 | 探索型任务（如未知环境排障）初期无法预知全部所需工具 | 放弃“一次选中全局最优”幻想，支持**受控运行时增量申请**或有界重规划（见 13.4 节） | 
| **元数据维护税** | 每个组件需编写详尽的能力描述、依赖关系与安全清单 | 维护成本超过直接写静态配置的成本 | 区分必填核心字段与可选增强字段，将依赖/安全声明尽量从代码契约自动提取 | 
| **可靠性退化税** | 动态组合产生未经人工端到端测试的新配置矩阵 | 工具间隐式冲突、模型不支持特定工具调用格式导致运行期崩溃 | 强制注册期与组装期两阶段确定性兼容性验证（见 11.3 节） | 

`[HYP]` **核心待验证假设（HYP-01）**：对于中高复杂度、工具池规模较大（例如 $\ge 20$ 个异构工具）或涉及敏感权限的任务，动态组装带来的上下文节省、错误率下降与权限收敛收益，显著大于组装阶段新增的 Token 与延迟开销。

## 3. 项目目标与非目标

### 3.1 项目目标（Goals）

| 编号 | 标签 | 目标描述 | 
| ----- | ----- | ----- | 
| `G-01` | `[REQ]` | 构建与具体业务、LLM 厂商、工具实现和存储后端完全解耦的通用 Agent Runtime，Main Agent 与 SubAgent 复用同一内核。 | 
| `G-02` | `[REQ]` | 建立标准化的组件描述、注册、检索与验证体系，支持大规模组件库下的按需发现而不撑爆推理上下文。 | 
| `G-03` | `[REQ]` | 实现混合决策（LLM 语义推理 + 确定性规则/图解析）驱动的动态工具选择、自适应记忆匹配与模型/上下文配置。 | 
| `G-04` | `[REQ]` | 建立不可绕过的多维安全权限模型与运行时强制执行层（PEP），确保最小权限、默认拒绝与子任务权限单调递减。 | 
| `G-05` | `[REQ]` | 支持 Main Agent 编排动态生成的 SubAgent，并支持脱离 Main Agent 直接以合法 `AgentSpec` 启动独立 Agent（Headless 模式）。 | 
| `G-06` | `[REQ]` | 提供端到端的决策可解释性（配置依据与拒绝原因）与可观测性（执行轨迹、组装开销与安全审计）。 | 
| `G-07` | `[REQ]` | 建立严谨的对照评估体系，用可复现的量化指标验证（或证伪）各动态配置机制的真实工程收益。 | 

### 3.2 明确的非目标（Non-Goals）

`[REQ]` 第一版（v0.1 \~ MVP）明确**不以**以下能力为目标，且架构设计 `MUST NOT` 将其作为隐含前提：

| 编号 | 非目标项 | 架构排除意义 | 
| ----- | ----- | ----- | 
| `NG-01` | LLM 自主创造、编写并注册新的底层工具 | 消除任意代码生成并即时注册带来的供应链安全风险；所有组件必须经人工审核注册。 | 
| `NG-02` | LLM 自主修改 Runtime 或框架源码 | 保证内核不可变性与信任根（Root of Trust）稳定。 | 
| `NG-03` | LLM 自主设计新的安全规则语义或扩大权限 | 安全策略语法与授权上限由可信程序与人类管理员定义，LLM 仅可提出申请或收紧约束。 | 
| `NG-04` | Agent 自我进化、自主微调或修改模型参数 | 保持执行行为可重现、可审计，避免模型漂移干扰评估对照。 | 
| `NG-05` | 完全开放的动态工作流编程语言 / 图编排 DSL | v0.1 聚焦 Agent 动态配置而非复杂 DAG 工作流引擎，避免过度设计。 | 
| `NG-06` | 无约束的递归 Agent 自治网络（Arbitrary Multi-hop Swarms） | v0.1 严格限制调用深度（默认单层 SubAgent），避免失控成本与死锁。 | 
| `NG-07` | 保证每次动态组装达到理论全局最优 | 承认前置信息不完全性，以“最小充分 + 可控纠偏”替代“全局最优”。 | 
| `NG-08` | 提供全行业完备的业务领域工具库 | v0.1 仅提供用于架构验证与对照实验的最小代表性测试组件集。 | 
| `NG-09` | 构建完整的企业级多租户分布式集群调度平台 | v0.1 聚焦单机/单节点可运行的清晰内核契约，分布式扩展保留接口边界但不提前实现。 | 

## 4. 核心术语及抽象

### 4.1 组装与执行核心对象

`[REQ]` `[REC]` 系统围绕以下 7 个核心不可变/受控数据对象流转：

| 抽象名称 | 职责定义 | 主要生成者 | 可变性 | 
| ----- | ----- | ----- | ----- | 
| `TaskSpec` | 描述待执行任务的目标、输入数据/引用、验收条件、截止时间、资源预算上限及发起者授权上下文。 | 用户入口 / Main Agent | 创建后不可变（修订生成新版本） | 
| `AgentRequirements` | 面向具体任务的**抽象能力需求声明**，包含所需能力标签、语义意图、记忆特征需求、模型能力下限及安全敏感度提示（**不含具体组件 ID 或数据库产品名**）。 | Main Agent（LLM 推理） | 可在增量申请时追加修订 | 
| `ComponentDescriptor` | 已审核注册组件的标准化静态元数据契约，描述能力、I/O Schema、依赖/冲突、成本画像、安全清单与生命周期。 | 开发者编写 + 审核系统签发 | 版本化不可变（按 SemVer 迭代） | 
| `AgentSpec` | 经过组件解析、依赖补全、兼容性校验后生成的**完整、确定、可执行**的 Agent 配置蓝图（绑定具体组件 ID 与版本、提示词模板、预算与策略引用）。 | 确定性 Assembler | 实例化前冻结；运行时变更须经重校验生成新修订版 | 
| `EffectivePolicy` | 结合系统安全基线、父任务可委派权限边界、用户显式授权及所选组件清单推导出的实际生效策略，**严格拆分为直接执行权限（`direct_execution_permissions`，即** $P_{\text{exec}}$**）与可向下委派权限上限（`delegatable_permissions`，即** $P_{\text{deleg}}$**）**，并附带审批规则。 | 确定性 Security Policy Engine | 仅允许运行时收紧，严禁未经人工重授权扩大 | 
| `AgentInstance` | `AgentSpec` 与 `EffectivePolicy` 在 Runtime 中绑定具体组件实例、执行上下文与状态机后的运行时实体。 | Agent Runtime | 拥有独立生命周期与隔离状态 | 
| `ExecutionResult` | Agent 执行结束后的结构化产出，包含终态码、结构化输出、产物引用（Artifact Ref）、消耗统计、关键证据及错误详情。 | Agent Runtime | 终态不可变 | 

### 4.2 易混淆状态与记忆概念辨析

`[CON]` 为防止架构概念污染，系统严格区分以下 6 类数据：

| 概念 | 本质定位 | 是否按任务动态切换 | 能否被 Agent 禁用 | 
| ----- | ----- | ----- | ----- | 
| **当前上下文（Active Context）** | 单次 LLM 推理窗口内的消息序列与工作槽位 | 管理策略可切换 | 否（推理必需） | 
| **记忆策略（Memory Strategy）** | 决定“存什么、何时写、何时检索、如何淘汰”的业务记忆算法 | **是**（按任务需求选择） | 可选 `None`（无业务记忆） | 
| **记忆存储后端（Memory Storage Backend）** | 承载业务记忆的物理/逻辑存储驱动（内存/文件/关系库/向量库） | 由确定性匹配器从部署池分配 | 当策略为 `None` 时不挂载 | 
| **任务执行状态（Execution State）** | Runtime 维护的状态机状态、步数、预算余额、子任务句柄 | 否（内核统一模型） | **绝对不能** | 
| **Checkpoint 与恢复快照** | 任务中断后用于断点续跑的序列化状态快照 | 策略可按任务级别开启/关闭 | 短任务可不落盘，长任务/高成本任务强制 | 
| **系统审计日志（Audit Log）** | 记录配置决策、权限校验、工具调用及审批结果的防篡改记录 | 否（部署期统一配置） | **绝对不能** | 

## 5. 系统设计原则

### 5.1 七项核心原则

1. **领域无关（Domain-Agnostic）** `[REQ]`：内核 `MUST NOT` 包含针对编程、金融、办公等任何具体业务领域的硬编码逻辑、Prompt 模板或特化分支。

2. **组件解耦（Component Decoupling）** `[REQ]`：内核仅依赖第 10 章定义的抽象契约；替换模型供应商、记忆后端或工具实现 `MUST NOT` 修改内核代码。

3. **混合决策（Hybrid Decision-Making）** `[REQ]`：坚持“LLM 管语义，程序管确定性”，严禁将图依赖解析、安全权限计算、预算核算或存储驱动匹配交给 LLM 自由生成。

4. **最小充分配置（Minimal Sufficient Configuration）** `[REQ]`：在保证任务可完成的前提下收敛工具、权限、记忆与算力；但 `MUST NOT` 为极端精简而牺牲核心任务成功率。

5. **安全优先（Security-First / Fail-Closed）** `[REQ]`：所有安全约束由独立于 LLM 的可信代码在调用边界强制执行，任何校验异常默认拒绝（Default Deny）。

6. **渐进式复杂度（Progressive Complexity）** `[REQ]`：简单任务走低开销快速路径，复杂任务按需激活完整组装、持久化记忆与多 Agent 编排。

7. **可解释与可观测（Explainable & Observable）** `[REQ]`：每次组件入选、淘汰、权限授予/拒绝及额外组装开销 `MUST` 留下结构化决策证据。

### 5.2 混合决策职责划分矩阵

`[CON]` `[REC]` 明确界定哪些决策由 LLM 完成、哪些由确定性引擎完成、哪些属于部署期/人工静态治理，防止“万物皆 Prompt”：

| 决策事项 | 决策归属 | 理由说明 | 
| ----- | ----- | ----- | 
| 理解用户意图、判断是否拆分任务、生成抽象 `AgentRequirements` | **LLM（Main Agent）** | 需要自然语言语义理解与开放域任务规划能力。 | 
| 从粗排候选集中基于任务语境筛选最贴合的 1-N 个工具 | **LLM + 确定性约束护栏** | 语义贴合度适合 LLM 评判，但必须在确定性过滤后的安全/兼容子集内选择。 | 
| 补全工具隐式依赖、剔除冲突/不兼容组件、检测危险工具组合 | **确定性引擎（Resolver）** | 属于图论与规则约束求解问题，LLM 易遗漏且不可靠。 | 
| 将抽象记忆需求（持久化/事务/共享/语义检索）映射为具体存储后端 | **确定性引擎（Matcher）** | 存储选型受部署环境可用池、并发限制和合规策略约束，LLM 不应直接指定数据库产品。 | 
| 计算 `EffectivePolicy`、执行权限继承裁剪与单次工具调用鉴权 | **确定性引擎（Policy Engine / PEP）** | 安全边界不可信任概率模型输出，必须严格遵循默认拒绝与单调递减法则。 | 
| 高风险操作审批、越权/超预算升级授权 | **人类用户 / 审批者** | 涉及外部不可逆副作用或超出预授信任边界的责任主体必须是人。 | 
| 审计日志管线、安全策略内核、基础沙箱运行时、监控导出器 | **部署期统一配置（Ops）** | 属于平台基础设施信任根，绝不允许按任务动态降级或替换。 | 

### 5.3 反过度设计护栏（Anti-Over-Abstraction Guardrails）

`[REC]` 为防止框架演变为难以维护的“元框架（Meta-Framework）”：

* **扩展点上限**：v0.1 仅允许开放 **6 类**标准组件扩展点（Tool、ModelProvider、MemoryStrategy、MemoryStorageBackend、ContextManager、SecurityPolicyProvider），其余机制（事件总线、状态机、预算器、PEP 拦截器）固化在内核中。

* **禁止无场景抽象**：任何接口方法必须有至少 2 个差异化的真实组件实现需求支撑，否则不得抽象为可插拔接口。

* **扁平配置优先**：`AgentSpec` 必须能序列化为人类可读的扁平声明式文档（JSON/YAML），不引入图灵完备的配置脚本语言。

## 6. 功能需求

### 6.1 通用 Agent Runtime

| 需求编号 | 标签 | 约束级别 | 需求描述 | 
| ----- | ----- | ----- | ----- | 
| `FR-RT-001` | `[REQ]` | `MUST` | Runtime 必须提供统一的 Agent Loop（感知/上下文构建 → 模型推理 → 策略校验 → 工具/子任务执行 → 状态更新 → 终止判定），Main Agent 与 SubAgent 复用同一内核。 | 
| `FR-RT-002` | `[REQ]` | `MUST` | Runtime 必须独立管理每个 `AgentInstance` 的生命周期状态机、独立执行上下文与资源预算（Token、费用、步数、工具调用次数、墙钟时间）。 | 
| `FR-RT-003` | `[REQ]` | `MUST` | Runtime 必须支持外部触发的协作式与强制式任务取消，以及单步/全局超时控制。 | 
| `FR-RT-004` | `[CON]` | `MUST` | 以下机制属于**不可绕过的框架内核**，禁止通过组件替换或配置禁用：安全策略执行点（PEP）、资源预算硬限制器、状态机转换守卫、父子关系与深度限制器、不可变安全审计写入器。 | 
| `FR-RT-005` | `[REQ]` | `MUST` | Runtime 必须支持通过可插拔接口挂载 ModelProvider、Tool、MemoryStrategy、MemoryStorageBackend、ContextManager 与 SecurityPolicyProvider。 | 
| `FR-RT-006` | `[REQ]` | `MUST` | Runtime 必须在不依赖具体 LLM 厂商 SDK、具体数据库或具体业务工具代码的前提下完成编译与单元测试。 | 
| `FR-RT-007` | `[REQ]` | `SHOULD` | Runtime 应支持任务执行状态的检查点持久化与恢复，且恢复机制独立于 Agent 业务记忆开关。 | 
| `FR-RT-008` | `[REQ]` | `MUST` | Runtime 必须在每个关键生命周期节点发射标准化执行事件，供可观测性与审计子系统消费。 | 

### 6.2 组件注册与能力发现

| 需求编号 | 标签 | 约束级别 | 需求描述 | 
| ----- | ----- | ----- | ----- | 
| `FR-REG-001` | `[REQ]` | `MUST` | 注册中心必须仅接受经人工审核并携带合法 `ComponentDescriptor` 的组件注册；禁止运行期由 LLM 自动注册新组件。 | 
| `FR-REG-002` | `[REQ]` | `MUST` | 每个组件必须具备全局唯一标识（`component_id`）及语义化版本（SemVer），支持多版本共存与弃用（Deprecated）标记。 | 
| `FR-REG-003` | `[REQ]` | `MUST` | 注册中心必须提供分阶段能力发现接口：支持按类型、能力标签、环境前提与安全上限进行**确定性预过滤**，再结合结构化/语义索引返回摘要视图（Summary View），而非一次性全量加载完整定义。 | 
| `FR-REG-004` | `[CON]` | `MUST` | 注册期必须执行静态 Schema 校验与依赖完整性检查；声明缺失安全清单（Security Manifest）的 Tool 组件必须被拒绝注册。 | 
| `FR-REG-005` | `[REQ]` | `SHOULD` | 注册中心应支持组件健康状态与部署环境可用性标记，过滤当前部署环境不可用的组件（如未配置凭证或无 GPU/无特定数据库）。 | 

### 6.3 动态工具选择

| 需求编号 | 标签 | 约束级别 | 需求描述 | 
| ----- | ----- | ----- | ----- | 
| `FR-TOOL-001` | `[REQ]` | `MUST` | 框架必须根据任务需求动态组装“最小充分工具集（Minimal Sufficient Tool Set）”，避免向 SubAgent 暴露无关工具。 | 
| `FR-TOOL-002` | `[REQ]` | `MUST` | 工具解析器必须建模并确定性处理工具间关系：强依赖（`requires`）、互斥/冲突（`conflicts_with`）、互补推荐（`complements`）、替代组（`alternatives`）及前置环境约束（`preconditions`）。 | 
| `FR-TOOL-003` | `[CON]` | `MUST` | 工具选择器必须在安全边界内工作：任何超出父任务可委派权限上限（$P_{\text{parent,deleg}}$）或用户授权上限的候选工具必须在进入 LLM 精选前被确定性剔除（而非受限于主 Agent 自身的直接执行权限 $P_{\text{parent,exec}}$）。 | 
| `FR-TOOL-004` | `[REQ]` | `MUST` | 当工具选择结果触发已定义的“高风险工具组合规则”（如“敏感文件读取 + 公网任意外发”）时，必须触发策略阻断、强制降级或人工审批。 | 
| `FR-TOOL-005` | `[REC]` | `SHOULD` | 当 SubAgent 执行期间因初始工具不足而受阻时，框架应支持**受控的运行时增量工具申请机制**（向 Main Agent / Assembler 发起能力增补请求，经完整安全重算与审批后生效），而非盲目重试。 | 
| `FR-TOOL-006` | `[REQ]` | `SHOULD` | 在存在专用安全工具与通用高危工具（如通用 Shell）能力重叠时，默认策略应优先选择专用、窄权限、结构化输出的工具。 | 

### 6.4 自适应记忆系统

| 需求编号 | 标签 | 约束级别 | 需求描述 | 
| ----- | ----- | ----- | ----- | 
| `FR-MEM-001` | `[REQ]` | `MUST` | 框架必须将“记忆策略（MemoryStrategy）”与“记忆存储后端（MemoryStorageBackend）”解耦为两个正交抽象。 | 
| `FR-MEM-002` | `[REQ]` | `MUST` | Main Agent 必须能够输出结构化的抽象记忆需求（`MemoryRequirements`），覆盖持久化、跨任务访问、恢复需求、多 Agent 共享、并发读写、结构化查询、语义检索、保留周期（TTL）及隐私隔离级别。 | 
| `FR-MEM-003` | `[CON]` | `MUST` | 具体记忆存储后端的匹配必须由确定性匹配器根据 `MemoryRequirements`、部署期可用后端池及合规约束完成；LLM 不得直接指定底层存储驱动。 | 
| `FR-MEM-004` | `[REQ]` | `MUST` | 框架必须支持 `MemoryStrategy = None`（零业务记忆）模式，且该模式下 Runtime 的任务状态管理、Checkpoint（若开启）及审计日志必须保持完全正常。 | 
| `FR-MEM-005` | `[REQ]` | `MUST` | 所有记忆读写操作必须携带作用域标识（`scope_id`：如任务级/会话级/用户级）与访问控制标签，防止跨任务越权读取或数据污染。 | 

### 6.5 自适应安全系统

| 需求编号 | 标签 | 约束级别 | 需求描述 | 
| ----- | ----- | ----- | ----- | 
| `FR-SEC-001` | `[REQ]` | `MUST` | 系统必须采用**默认拒绝（Default Deny）**的**多维细粒度权限模型**（涵盖文件系统、网络、进程、数据库、外部副作用、敏感数据访问等维度），禁止仅凭单一标量安全等级自动授予全部低等级权限。 | 
| `FR-SEC-002` | `[REQ]` | `MUST` | 权限模型必须严格区分 Agent 自身的**直接执行权限（**$P_{\text{exec}}$**）**与任务持有的**可委派权限上限（**$P_{\text{deleg}}$**）**。SubAgent 权限推导必须满足单调递减约束：$P_{\text{sub,exec}} \subseteq P_{\text{parent,deleg}} \cap P_{\text{user\_grant}} \cap P_{\text{system\_ceiling}}$，且 $P_{\text{sub,deleg}} \subseteq P_{\text{parent,deleg}} \cap P_{\text{user\_grant}} \cap P_{\text{system\_ceiling}}$（在 MVP `max_delegation_depth = 1` 下，$P_{\text{sub,deleg}} = \emptyset$）。 | 
| `FR-SEC-003` | `[REQ]` | `MUST` | LLM 可在 `AgentRequirements` 中声明权限诉求或主动收紧约束，但严禁自行签发权限、修改 `EffectivePolicy` 或绕过安全上限。 | 
| `FR-SEC-004` | `[REQ]` | `MUST` | 每次具有安全影响的工具调用、记忆写入或子任务创建，必须在执行前经过独立于 LLM 的运行时策略执行点（PEP）逐次校验。 | 
| `FR-SEC-005` | `[REQ]` | `MUST` | 外部工具返回内容、外部文档及检索出的记忆条目必须被标记为**不可信数据（Untrusted Data）**，并在上下文构建中与系统指令隔离，防止间接 Prompt Injection 触发未授权操作。 | 
| `FR-SEC-006` | `[REQ]` | `MUST` | 命中高风险阈值（如不可逆外部写操作、危险工具组合、敏感数据外发）的操作必须暂停执行并触发人工审批（Human-in-the-Loop），审批超时或拒绝则阻断执行。 | 
| `FR-SEC-007` | `[CON]` | `MUST` | 运行时若发生动态配置变更（如增量工具挂载或记忆作用域扩大），必须触发 `EffectivePolicy` 重新计算与必要的重新授权。 | 

### 6.6 模型与上下文配置

| 需求编号 | 标签 | 约束级别 | 需求描述 | 
| ----- | ----- | ----- | ----- | 
| `FR-MOD-001` | `[REQ]` | `MUST` | 模型选择必须基于已注册模型的声明能力矩阵（推理等级、工具调用支持、结构化输出支持、上下文窗口上限、成本/延迟画像、数据隐私驻留等级）进行确定性硬过滤，再按任务档位选择。 | 
| `FR-MOD-002` | `[CON]` | `MUST` | 组装器必须校验所选模型与所选工具集的兼容性（例如：工具集非空时，所选模型必须声明支持 Tool Calling；工具 Schema 总 Token 数不得超过模型上下文窗口的设定安全占比，如 30%）。 | 
| `FR-MOD-003` | `[REQ]` | `MUST` | `ContextManager` 必须与具体模型实现和记忆存储后端解耦，通过统一的 Token 预算估算器与消息视图接口工作。 | 
| `FR-MOD-004` | `[REC]` | `MAY` | v0.1 不要求自动性能预测路由，但接口必须预留路由策略扩展点（如按任务复杂度分级映射到 `fast` / `balanced` / `reasoning` 模型档位）。 | 

### 6.7 Agent 动态组装

| 需求编号 | 标签 | 约束级别 | 需求描述 | 
| ----- | ----- | ----- | ----- | 
| `FR-ASM-001` | `[REQ]` | `MUST` | 框架必须实现从 `TaskSpec` → `AgentRequirements` → 候选检索 → 依赖与兼容性解析 → 安全权限推导 → `AgentSpec` → `AgentInstance` 的端到端组装流水线。 | 
| `FR-ASM-002` | `[REQ]` | `MUST` | 框架必须支持 **Headless 直接执行模式**：调用方可直接传入合法的 `AgentSpec` 与授权上下文，完全绕过 Main Agent 即可由 Runtime 校验并实例化运行。 | 
| `FR-ASM-003` | `[REQ]` / `[REC]` | `SHOULD` | 框架应为简单任务提供低开销执行机制，避免产生不必要的额外组装推理开销；具体是否采用分级 Fast Path（如推荐的 L0/L2 方案）待 `DEC-01` 确认后同步冻结。 | 
| `FR-ASM-004` | `[REQ]` | `MUST` | 组装流水线必须为每个最终生成或被拒绝的 `AgentSpec` 输出结构化的 `AssemblyDecisionTrace`（解释入选理由、淘汰理由、依赖补全与权限推导依据）。 | 

### 6.8 多 Agent 执行与协作

| 需求编号 | 标签 | 约束级别 | 需求描述 | 
| ----- | ----- | ----- | ----- | 
| `FR-MA-001` | `[REQ]` | `MUST` | 对 Main Agent 而言，调用 SubAgent 表现为标准化的工具调用接口；对 Runtime 而言，SubAgent 必须作为拥有独立状态、上下文、预算与生命周期的执行单元运行。 | 
| `FR-MA-002` | `[REQ]` | `MUST` | 框架必须支持 Main Agent 串行及有界并行（Bounded Parallelism）调度多个 SubAgent。 | 
| `FR-MA-003` | `[REQ]` | `MUST` | SubAgent 返回给 Main Agent 的结果默认必须为结构化的 `ExecutionResult`（含摘要、关键证据、错误信息与产物引用），不得默认倾倒 SubAgent 的完整原始对话历史与工具输出。 | 
| `FR-MA-004` | `[CON]` | `MUST` | 框架必须强制执行最大调用深度限制（`max_delegation_depth`，v0.1 默认为 `1`，即仅允许 Main Agent → SubAgent，禁止 SubAgent 递归派生）与子任务预算切分（子任务预算之和不得超过父任务剩余预算）。 | 
| `FR-MA-005` | `[REQ]` | `MUST` | 父任务取消或超时必须级联传播至所有活跃子任务；子任务异常必须以结构化错误回传给父任务，不得导致父任务进程未受控崩溃。 | 
| `FR-MA-006` | `[CON]` | `SHOULD` | 当多个并行 SubAgent 访问同一可写外部资源或共享记忆作用域时，框架应提供资源租约/锁或隔离工作区机制，防止静默写冲突。 | 

## 7. 非功能需求

| 需求编号 | 维度 | 标签 | 约束级别 | 指标与约束说明 | 
| ----- | ----- | ----- | ----- | ----- | 
| `NFR-SEC-001` | 安全性 | `[CON]` | `MUST` | **零绕过保证**：任何来自 LLM 输出的参数、工具返回值或记忆内容，未经 PEP 校验不得触达操作系统、网络或外部 API。 | 
| `NFR-SEC-002` | 安全性 | `[CON]` | `MUST` | **故障安全（Fail-Closed）**：策略引擎异常、描述符校验失败或审批服务不可达时，系统必须阻断操作而非降级放行。 | 
| `NFR-PERF-001` | 性能开销 | `[REC]` | `SHOULD` | **组装开销预算**：在标准动态组装路径下，确定性检索/解析/校验耗时应控制在 `< 200ms`（P95，不含 LLM 推理）；完整组装阶段消耗的额外 Token 占中等复杂任务总 Token 的比例目标 `< 15%`（具体阈值由第 20 章实验标定）。 | 
| `NFR-PERF-002` | 性能开销 | `[REC]` | `SHOULD` | **简单任务开销上限**：若 `DEC-01` 确认采用 Fast Path 方案，简单任务命中快速路径时不得产生额外的组装 LLM 调用轮次。 | 
| `NFR-REL-001` | 确定性 | `[CON]` | `MUST` | **确定性解析重放**：在固定组件注册表快照、部署环境视图、安全规则集快照（`PolicyRuleSet`）、`TaskSpec` 约束与预算、`AgentRequirements`、LLM 初选结果（`llm_pick`）、父任务可委派权限及用户授权（`user_grants`）的前提下，重放确定性解析器、记忆后端匹配器与安全策略引擎必须产生完全一致的 `AgentSpec`（排除时间戳/UUID）与 `EffectivePolicy`。从自然语言任务重新触发 LLM 推理产生的波动，不纳入本条确定性约束，而由第 20.3 节“配置稳定性”指标统计衡量。 | 
| `NFR-REL-002` | 容错性 | `[REQ]` | `MUST` | 单个工具超时、崩溃或单个 SubAgent 失败不得破坏 Runtime 内核状态或污染其他并发实例的上下文与记忆。 | 
| `NFR-OBS-001` | 可观测性 | `[REQ]` | `MUST` | 所有执行追踪与指标命名应兼容 [OpenTelemetry Semantic Conventions](https://opentelemetry.io/docs/specs/semconv/)（含 GenAI 语义约定），支持通过唯一 `trace_id` 串联 Main Agent、组装器、SubAgent 与每次工具调用。 | 
| `NFR-EXT-001` | 可扩展性 | `[REQ]` | `MUST` | 新增一个合规的 Tool、ModelProvider 或 MemoryStorageBackend 仅需实现对应接口并提交 `ComponentDescriptor`，修改内核代码行数为 `0`。 | 

## 8. 总体逻辑架构

### 8.1 分层逻辑架构图

```
flowchart TB
    User["用户 / 外部调用方"] --> Entry{"执行入口"}
    Entry -->|"自然语言任务"| MainAgent["Main Agent 实例 (复用通用 Runtime)"]
    Entry -->|"Headless 直接模式 (合法 AgentSpec)"| RuntimeKernel

    subgraph ControlPlane["控制与动态组装平面 (Control & Assembly Plane)"]
        ReqParser["需求规范化器"]
        Discovery["分阶段组件发现服务 (过滤 + 检索)"]
        Resolver["确定性依赖与兼容性解析器"]
        MemMatcher["确定性记忆后端匹配器"]
        PolicyEngine["安全策略引擎 (Policy Engine)"]
        Assembler["AgentSpec 组装器 & 决策追踪器"]
    end

    MainAgent -->|"1. 提出 AgentRequirements"| ReqParser
    ReqParser --> Discovery
    Discovery --> Resolver
    Discovery --> MemMatcher
    Resolver --> PolicyEngine
    MemMatcher --> PolicyEngine
    PolicyEngine --> Assembler
    Assembler -->|"2. 输出冻结 AgentSpec + EffectivePolicy"| RuntimeKernel

    subgraph RuntimeKernel["不可绕过通用内核 (Immutable Runtime Kernel)"]
        Loop["Agent Loop 调度器"]
        StateMachine["生命周期状态机 & Checkpoint"]
        Budget["资源预算硬限制器"]
        SubOrch["SubAgent 编排与深度守卫"]
        PEP["运行时策略执行点 (PEP) & 审批闸门"]
        AuditSink["不可变安全审计写入器"]
    end

    subgraph PluggableLayer["开放可插拔组件层 (Pluggable Component Layer)"]
        Tools["已注册 Tool 组件池"]
        Models["已注册 ModelProvider 池"]
        MemStrat["MemoryStrategy 组件池"]
        MemBack["MemoryStorageBackend 池"]
        CtxMgr["ContextManager 组件池"]
        SecProv["SecurityPolicyProvider 扩展"]
    end

    subgraph RegistryInfra["部署期基础设施 (Deployment-Static Infrastructure)"]
        Registry[("组件注册表 Registry")]
        ApprovalUI["人工审批通道 (HITL)"]
        OTel["可观测性导出 (OTel Telemetry)"]
        AuditDB[("防篡改审计存储")]
        Sandbox["隔离执行沙箱驱动"]
    end

    Discovery -.->|"只读查询"| Registry
    PolicyEngine -.->|"读取策略规则"| SecProv
    Loop --> Models
    Loop --> CtxMgr
    Loop --> MemStrat
    MemStrat --> MemBack
    Loop -->|"所有副作用必经"| PEP
    PEP -->|"高风险挂起"| ApprovalUI
    PEP -->|"放行后执行"| Sandbox
    Sandbox --> Tools
    Loop --> SubOrch
    SubOrch -->|"递归复用同一内核"| RuntimeKernel
    PEP --> AuditSink
    Assembler --> AuditSink
    AuditSink --> AuditDB
    RuntimeKernel --> OTel






```

### 8.2 动态按任务选择 vs. 部署期静态配置边界

`[REC]` 避免“全动态化”导致的架构失控，明确各层组件的配置时机：

| 组件/机制类别 | 配置时机 | 说明与理由 | 
| ----- | ----- | ----- | 
| **Tool 集合** | **任务期动态组装** | 不同任务能力需求差异最大，按需暴露收益最高（降上下文、降误用、收权限）。 | 
| **MemoryStrategy** | **任务期动态组装** | 一次性任务无需记忆，长周期研究任务需摘要/语义检索，动态收益显著。 | 
| **Model 档位选择** | **任务期动态组装（受限于部署池）** | 从部署期已接入的合规模型池中，按任务推理/隐私/成本需求选择合适模型。 | 
| **ContextManager 策略** | **任务期动态组装（强绑定模型特征）** | 根据任务轮次预期与模型窗口选择滑动窗口、摘要压缩或引用卸载策略。 | 
| **MemoryStorageBackend** | **部署期预置池 + 任务期确定性绑定** | 数据库实例由运维在部署期初始化并注册能力标签；任务期仅由确定性匹配器从可用池中分配逻辑隔离空间（如 Schema/Namespace/本地临时 SQLite 文件），不在运行期临时拉起陌生数据库集群。 | 
| **Runtime Kernel、PEP、AuditSink、基础沙箱、Telemetry 导出器** | **部署期静态统一配置** | 属于系统信任根与运维基础设施，必须全局一致且不可被任务配置篡改。 | 

## 9. 模块职责与依赖关系

### 9.1 模块依赖约束（有向无环图 DAG）

```
flowchart LR
    API["Entry / API Layer"] --> Main["Main Agent Orchestrator"]
    API --> RT["Agent Runtime Kernel"]
    Main --> ASM["Assembly Pipeline"]
    Main --> RT
    ASM --> REG["Component Registry"]
    ASM --> SEC["Security Policy Engine"]
    RT --> SEC
    RT --> OBS["Observability & Audit"]
    ASM --> OBS
    RT --> SPI["Component SPI Interfaces"]
    REG --> SPI
    PLUG["Concrete Plugins (Tools / Models / Memory)"] -.->|"实现契约"| SPI






```

`[CON]` **严格依赖倒置规则**：

1. `Agent Runtime Kernel` 与 `Assembly Pipeline` `MUST ONLY` 依赖 `Component SPI Interfaces`，绝不可反向引用任何具体插件实现包。

2. `Concrete Plugins` `MUST NOT` 直接访问 `Runtime Kernel` 内部状态或绕过 `PEP` 调用其他 Tool。

3. `Security Policy Engine` `MUST NOT` 依赖 `ModelProvider`（核心鉴权路径必须是纯确定性计算，避免引入 LLM 延迟或递归注入风险）。

### 9.2 核心模块职责摘要

| 模块 | 核心职责 | 不负责什么（边界） | 
| ----- | ----- | ----- | 
| **Component Registry** | 组件描述符存储、版本管理、静态合规校验、多级检索索引。 | 不负责实例化运行态资源，不做任务语义理解。 | 
| **Assembly Pipeline** | 接收 `AgentRequirements`，编排检索、依赖解析、兼容性验证、记忆后端匹配、策略推导，生成冻结 `AgentSpec` 与决策追踪。 | 不执行具体业务工具，不绕过安全引擎签发权限。 | 
| **Security Policy Engine & PEP** | 静态推导 `EffectivePolicy`；运行期拦截每一次工具调用、记忆写入与子任务派生；管理人工审批流。 | 不负责业务规划，不信任来自 LLM 或工具返回体的任何安全声明。 | 
| **Agent Runtime Kernel** | 执行 Agent Loop、维护状态机、计费与预算硬熔断、上下文装配、异常与取消传播、Checkpoint 读写。 | 不做开放式组件发现，不硬编码领域逻辑。 | 
| **Observability & Audit** | 分离记录运行遥测（Trace/Metrics）与防篡改安全审计日志；统计组装税（Assembly Overhead）。 | 不参与业务决策流控制。 | 

## 10. 核心组件接口契约

`[CON]` 以下契约采用语言无关的抽象接口定义（伪代码/IDL 风格），具体语言实现时 `MUST` 保持语义等价。

### 10.1 ToolComponent 契约

```
interface ToolComponent {
    descriptor() -> ComponentDescriptor

    // 校验参数是否符合输入 Schema 及前置条件（无副作用）
    validate_args(args: Map<String, Any>, env: ExecutionEnvView) -> ValidationResult

    // 实际执行；必须接受取消令牌，且严禁在内部绕过 Sandbox / PEP
    execute(
        args: Map<String, Any>,
        ctx: ToolExecutionContext, // 含 trace_id, cancel_token, scoped_credentials, artifact_store
    ) -> ToolOutput            // 含 structured_data, artifact_refs, trust_level=UNTRUSTED, usage
}






```

### 10.2 ModelProvider 契约

```
interface ModelProvider {
    descriptor() -> ComponentDescriptor

    // 声明式能力查询（供确定性校验器使用）
    capabilities() -> ModelCapabilities // tool_calling, structured_output, max_context_tokens, privacy_tier

    // 标准化推理调用
    invoke(
        messages: List<TaggedMessage>, // 每条消息显式携带 role 与 trust_level (SYSTEM / USER / UNTRUSTED_DATA)
        tools: List<ToolSchema>,
        params: InferenceParams,       // temperature, max_output_tokens, response_schema, timeout
        cancel_token: CancelToken
    ) -> ModelResponse                 // content, tool_calls, token_usage, finish_reason, raw_latency_ms

    estimate_tokens(messages: List<TaggedMessage>, tools: List<ToolSchema>) -> Int
}






```

### 10.3 MemoryStrategy 与 MemoryStorageBackend 契约

```
interface MemoryStorageBackend {
    descriptor() -> ComponentDescriptor
    capabilities() -> StorageCapabilities // persistent, transactional, concurrent, structured_query, vector_search

    // 所有操作强制绑定隔离作用域与策略令牌
    put(scope: MemoryScope, key: String, record: MemoryRecord, ttl: Optional<Duration>) -> WriteReceipt
    get(scope: MemoryScope, key: String) -> Optional<MemoryRecord>
    query(scope: MemoryScope, filter: StructuredFilter, limit: Int) -> List<MemoryRecord>
    semantic_search(scope: MemoryScope, query_text: String, top_k: Int, filter: Optional<StructuredFilter>) -> List<ScoredRecord>
    delete_scope(scope: MemoryScope) -> DeleteReceipt
}

interface MemoryStrategy {
    descriptor() -> ComponentDescriptor
    required_backend_capabilities() -> StorageCapabilities

    bind(backend: Optional<MemoryStorageBackend>, scope: MemoryScope) -> Void
    // 决定在推理前检索哪些记忆片段注入上下文（返回结果强制标记为 UNTRUSTED_DATA）
    recall(query_context: ContextSnapshot, budget_tokens: Int) -> List<MemoryItem>
    // 决定在步进后或任务结束时提取、压缩并持久化哪些内容
    ingest(step_event: StepSummary) -> IngestReceipt
}






```

### 10.4 ContextManager 契约

```
interface ContextManager {
    descriptor() -> ComponentDescriptor

    // 将系统提示、任务指令、对话历史、记忆召回与工具输出组装为符合模型窗口限制的消息列表
    build_window(
        system_instructions: String,
        history: List<TaggedMessage>,
        recalled_memory: List<MemoryItem>,
        max_input_tokens: Int,
        token_estimator: Function
    ) -> ContextWindow // messages, dropped_or_compressed_refs, estimated_tokens
}






```

### 10.5 SecurityPolicyProvider 与 PEP 契约

```
interface SecurityPolicyProvider {
    descriptor() -> ComponentDescriptor
    // 静态加载组织/部署级安全规则与危险工具组合规则
    load_rules() -> PolicyRuleSet
}

interface PolicyEnforcementPoint { // 内核固化组件，不可替换
    // 组装期：基于 parent_policy.delegatable_permissions（而非 direct_execution_permissions）推导并签发不可变 EffectivePolicy
    derive_policy(
        task: TaskSpec,
        parent_policy: Optional<EffectivePolicy>,
        selected_components: List<ComponentDescriptor>,
        user_grants: GrantSet
    ) -> PolicyDerivationResult // EffectivePolicy(direct_execution_permissions, delegatable_permissions) | Denied(reasons) | RequiresApproval(items)

    // 运行期：每次动作前强制拦截检查
    authorize_action(
        policy: EffectivePolicy,
        action: ActionRequest, // tool_call / memory_write / subagent_spawn / data_egress
        runtime_state: SecurityRuntimeState // 含污点标签、历史调用频次
    ) -> AuthDecision // ALLOW | DENY(reason) | REQUIRE_APPROVAL(approval_ticket)
}






```

### 10.6 AgentAssembler 与 AgentRuntime 契约

```
interface AgentAssembler {
    assemble(
        task: TaskSpec,
        requirements: AgentRequirements,
        parent_policy: Optional<EffectivePolicy>
    ) -> AssemblyOutcome // 无论成功、待批或任意阶段提前拒绝，均必须附带 AssemblyDecisionTrace（含 failed_stage、candidates、llm_pick、resolved/pruned 及失败依据）：Ready(AgentSpec, EffectivePolicy, DecisionTrace) | NeedsApproval(approval_items, DecisionTrace) | Rejected(error_code, details, DecisionTrace)
}

interface AgentRuntime {
    // 统一实例化入口（同时支持 Main Agent、SubAgent 及 Headless 直接调用）
    create_instance(spec: AgentSpec, policy: EffectivePolicy) -> AgentInstanceHandle
    run(handle: AgentInstanceHandle, cancel_token: CancelToken) -> ExecutionResult
    resume_from_checkpoint(checkpoint_id: String, cancel_token: CancelToken) -> ExecutionResult
    cancel(handle: AgentInstanceHandle, reason: String) -> CancelAck
}






```

## 11. 组件描述及注册规范

### 11.1 `ComponentDescriptor` 规范（JSON Schema 示例）

`[REQ]` 所有注册组件必须提供符合以下结构的声明式元数据（以一个典型受限文件搜索工具为例）：

```
{
  "schema_version": "0.1",
  "component_id": "tool.fs.ripgrep_search",
  "version": "1.2.0",
  "type": "TOOL",
  "status": "ACTIVE",
  "summary": "在指定只读工作目录内使用正则或关键词搜索文本文件内容，返回匹配行号与片段。",
  "capabilities": ["file.search", "text.grep", "workspace.inspect"],
  "io_contract": {
    "input_schema": {
      "type": "object",
      "required": ["query", "root_path"],
      "properties": {
        "query": { "type": "string", "maxLength": 256 },
        "root_path": { "type": "string" },
        "max_results": { "type": "integer", "minimum": 1, "maximum": 200, "default": 50 }
      }
    },
    "output_schema": {
      "type": "object",
      "properties": {
        "matches": { "type": "array" },
        "truncated": { "type": "boolean" }
      }
    }
  },
  "relations": {
    "requires": [],
    "complements": ["tool.fs.read_file_range"],
    "alternatives": ["tool.shell.exec"],
    "conflicts_with": []
  },
  "preconditions": {
    "env_capabilities": ["local_workspace_fs"],
    "min_model_capabilities": ["tool_calling"]
  },
  "resource_profile": {
    "schema_token_cost": 145,
    "expected_latency_tier": "LOW",
    "cost_tier": "FREE",
    "idempotent": true
  },
  "security_manifest": {
    "permissions_required": [
      { "domain": "filesystem", "action": "read", "scope_param": "root_path" }
    ],
    "external_side_effects": "NONE",
    "network_access": "NONE",
    "process_execution": "SANDBOXED_FIXED_BINARY",
    "sensitive_data_exposure": "POTENTIAL_WORKSPACE_SECRETS",
    "sandbox_profile": "ro_workspace_no_net",
    "default_approval_required": false,
    "risk_level": "LOW"
  },
  "lifecycle": {
    "stateless": true,
    "requires_cleanup": false
  },
  "audit_meta": {
    "reviewed_by": "sec-team@org",
    "reviewed_at": "2026-12-01T00:00:00Z",
    "checksum_sha256": "e3b0c442..."
  }
}






```

### 11.2 注册审核闸门

`[CON]` 组件进入注册表前必须通过四项自动/人工门禁：

1. **契约完整性校验**：必填字段、JSON Schema 语法、SemVer 格式及依赖目标存在性。

2. **安全清单强制性**：Tool 类组件缺少 `security_manifest` 或声明模糊（如未声明 `external_side_effects`）直接拒绝。

3. **人工安全审计签章**：`audit_meta` 必须记录审核人及制品摘要；遵循 [MCP 官方规范安全原则](https://modelcontextprotocol.io/specification/2026-07-28)，外部工具自带的文本注解默认视为不可信，必须经注册审核转化为可信 `security_manifest`。

4. **兼容性基线测试**：通过契约沙箱烟雾测试后状态方可由 `PENDING_REVIEW` 转为 `ACTIVE`。

### 11.3 大规模组件库的分阶段发现分工

`[REQ]` `[REC]` 当注册组件超过数十至数百个时，禁止将全部组件 Schema 注入 Main Agent 上下文，采用**三阶段漏斗发现**：

| 阶段 | 执行者 | 输入与操作 | 输出 | 
| ----- | ----- | ----- | ----- | 
| **Stage 1：确定性硬过滤** | Registry 索引引擎 | 按组件类型、部署环境可用性、`status=ACTIVE`、父任务**可委派权限上限（**$P_{\text{parent,deleg}}$**）与用户授权交集**（直接剔除无权委派的工具）及隐私等级过滤。 | 合法候选全集 $C_1$ | 
| **Stage 2：混合召回（结构化 + 语义）** | Registry 检索引擎 | 基于 `AgentRequirements` 中的能力标签精确/层级匹配 + 能力描述向量/BM25 语义检索，取 Top-$K$（如 $K=12$）的**轻量摘要视图**（仅含 `id`, `summary`, `capabilities`, `risk_level`, `cost_tier`，不含完整 I/O Schema）。 | 轻量候选摘要 $C_2$ | 
| **Stage 3：语义精选与确定性闭合** | Main Agent（LLM）+ 确定性 Resolver | LLM 基于 $C_2$ 选出初选集；Resolver 自动补全 `requires` 依赖、校验 `conflicts_with` 与兼容性，并仅向最终生成的 SubAgent 注入选中工具的完整 I/O Schema。 | 最终确定工具集 $C_{\text{final}}$ | 

## 12. Agent 配置与组装机制

### 12.1 端到端组装链路

```
sequenceDiagram
    participant U as 用户
    participant M as Main Agent (LLM)
    participant D as Component Discovery
    participant R as Deterministic Resolver & Matcher
    participant S as Security Policy Engine
    participant RT as Agent Runtime Kernel

    U->>M: 提交任务 (TaskSpec)
    M->>M: 评估复杂度：是否命中 Fast Path？
    alt 命中 Fast Path（简单任务）
        M->>RT: 直接在 Main Agent 既有受限能力内响应/执行
        RT-->>U: 返回结果
    else 需要动态组装 SubAgent
        M->>D: 提交抽象 AgentRequirements
        D-->>M: 返回经安全/环境硬过滤的 Top-K 轻量候选摘要
        M->>R: 提交初选能力/工具方案 + MemoryRequirements + ModelTier
        R->>R: 依赖闭合、冲突检测、模型-工具兼容性校验、记忆后端确定性匹配
        R->>S: 提交候选组件清单 + 父策略 + 用户授权
        S->>S: 推导多维 EffectivePolicy + 检测危险工具组合
        alt 需人工审批
            S-->>U: 发起组装期审批请求（展示权限清单与风险依据）
            U-->>S: 批准 / 拒绝
        end
        S-->>R: 签发冻结 EffectivePolicy
        R-->>M: 返回冻结 AgentSpec + AssemblyDecisionTrace
        M->>RT: 通过 SubAgent 工具接口提交 AgentSpec + EffectivePolicy
        RT->>RT: 实例化 AgentInstance 并执行 Agent Loop
        RT-->>M: 返回结构化 ExecutionResult + 产物引用
        M-->>U: 整合反馈
    end






```

### 12.2 角色归属矩阵（谁提出、谁生成、谁授权）

| 配置要素 | 提出者 | 最终确定/校验者 | 授权者 | 
| ----- | ----- | ----- | ----- | 
| 任务目标、拆分策略、抽象能力/记忆/模型档位需求 | LLM（Main Agent） | 确定性 Schema 校验器 | 隐含于用户任务授权 | 
| 工具初选集合 | LLM（Main Agent） | 确定性 Resolver（依赖补全、冲突剔除、专用优先替换） | Policy Engine（边界内自动）或人类（越界/高危） | 
| 具体 `MemoryStorageBackend` 与物理隔离空间 | —（LLM 不提出） | 确定性 MemoryMatcher | 部署运维（池准入）+ Policy Engine（作用域） | 
| `EffectivePolicy`（`direct_execution_permissions` 与 `delegatable_permissions`） | Policy Engine 计算 | Policy Engine 签发（不可变） | 系统基线 + 父任务可委派权限交集 + 人类显式审批 | 
| `AgentSpec` 最终冻结版本 | Assembly Pipeline | 确定性 Validator | Runtime 启动前复验签名/哈希 | 

### 12.3 渐进式复杂度：Fast Path 设计与方案对比

`[REC]` `[DEC-01]` 为避免 Main Agent 在处理简单任务时陷入“组装成本高于执行成本”的陷阱，考虑两种路径选择方案：

| 候选方案 | 机制描述 | 优点 | 缺点 | 
| ----- | ----- | ----- | ----- | 
| **方案 A：全量强制动态组装** | 所有任务均走 Main Agent → 动态组装 SubAgent 流程。 | 架构路径单一，权限隔离最彻底。 | 简单问答/单步查询延迟翻倍、Token 暴增，用户体验差。 | 
| **方案 B：三级渐进路径（推荐）** | **L0 直接回复**（纯推理无需工具，Main Agent 直接作答）；**L1 轻量预设/缓存复用**（命中高置信度已验证配置模板，跳过多轮检索）；**L2 完整动态组装**（复杂/跨领域/高风险任务派生独立 SubAgent）。 | 兼顾简单任务的低延迟与复杂任务的最小权限隔离。 | 需维护 L0/L1/L2 分流规则及缓存失效策略（组件升级或策略变更时失效）。 | 

**推荐理由（待 `DEC-01` 确认）**：推荐采用**方案 B**（MVP 先行落地 L0 + L2，v0.2 补齐 L1 缓存），具体分几级待项目负责人确认 `DEC-01` 后同步冻结至功能需求与 MVP 表。

`[CON]` **Main Agent 直接执行权限与可委派权限分离原则**：无论 `DEC-01` 最终选择何种路径，Main Agent 的**直接执行权限（**$P_{\text{main,exec}}$**）**均严格限定为“只读发现 + 低风险基础交互 + SubAgent 调度”，绝不允许其直接执行文件系统写入或高危业务操作；而用户授予本次任务的业务权限（如“写入目录 A”）计入父任务的**可委派权限上限（**$P_{\text{main,deleg}}$**）**，仅在组装与派生 SubAgent 时通过确定性交集下发给目标 SubAgent。这既避免了 Main Agent 退化为全权限大单体，也避免了业务写工具在组装前被误过滤。

### 12.4 Headless 直接执行模式（解耦验证机制）

`[REQ]` Runtime 必须提供独立 API，允许测试框架、CI 流水线或上层程序直接传入静态编写的 `AgentSpec` 与合法授权凭证，完全不实例化 Main Agent 即可运行。该模式既是工程解耦的硬验收标准，也是第 20 章对照实验中运行“人工预定义静态专家 Agent（B1）”的统一执行底座。

## 13. 动态工具选择机制

### 13.1 最小充分工具集（MSTS）的形式化目标

`[REQ]` 给定任务需求 $R$、合法工具池 $T_{\text{allowed}}$，工具选择旨在找到子集 $S \subseteq T_{\text{allowed}}$，满足：

1. **充分性约束**：$S$ 的能力集合覆盖 $R$ 声明的核心必要能力，且满足全部强依赖闭合（$\forall t \in S, \text{requires}(t) \subseteq S$）。

2. **兼容性与安全约束**：$S$ 中不存在互斥冲突（$\forall t_1, t_2 \in S, t_2 \notin \text{conflicts}(t_1)$），不触发未获批的危险工具组合，且 $\sum_{t \in S} \text{schema\_tokens}(t) \le \text{ToolSchemaBudget}$。

3. **最小化偏好**：在满足上述约束的可行解中，优先降低总安全风险分、Schema Token 开销与能力重叠度；在功能等价时，优先选择专用结构化工具而非通用 Shell/任意代码执行工具。

4. **无可行解的显式失败语义与结论范围标注** `[CON]`：若当前无法构造同时满足必要能力覆盖、强依赖闭合、无冲突与 `ToolSchemaBudget` 上限的子集，组装器 `MUST` 明确返回组装失败（`ASM_INSUFFICIENT_TOOLS` 或 `ASM_TOOL_BUDGET_EXCEEDED`），并携带缺失能力标签或超出的预算差额，严禁静默删减必要工具或破坏依赖闭合后继续进入权限推导。同时，错误体 `MUST` 显式标注 `feasibility_scope` 结论范围：仅检查过本轮 Top-$K$ 候选集时记录为 `CANDIDATE_SET_SCOPED`（**本轮候选集不足**，不宣称整个授权池无解，避免掩盖检索漏召回）；仅当存在确定性依据证明整个授权工具池 $T_{\text{allowed}}$ 都无法满足约束时（如某必要能力在 $T_{\text{allowed}}$ 中无任何匹配工具，或匹配该能力的最小 Token 工具本身即超出预算），才记录为 `FULL_ALLOWED_POOL_PROVEN`（**授权池已知不可行**）。MVP 阶段不要求为此对 $T_{\text{allowed}}$ 执行全局组合搜索。

### 13.2 工具关系图模型

`[REQ]` Registry 维护一张确定性的有向/无向工具关系图，由 Resolver 在选择阶段消费：

| 关系类型 | 语义 | Resolver 确定性处理动作 | 
| ----- | ----- | ----- | 
| `requires`（强依赖） | 工具 A 运行依赖工具 B 的前置产物或状态（如 `compile` → `run_test`） | 自动将 B 加入候选集；若 B 被安全策略禁止，则 A 也不可选并记录原因。 | 
| `conflicts_with`（互斥） | 两工具不可共存（如独占同一硬件端口或互斥状态机） | 报错阻断或要求 LLM 二选一。 | 
| `complements`（互补） | 组合使用效率显著提升（如 `ripgrep_search` + `read_file_range`） | 在 Stage 2 召回中提升互补工具的排序权重，作为建议提示给 LLM。 | 
| `alternatives`（替代组） | 提供同类能力的不同实现（如 `http_get_readonly` vs `shell_curl`） | 按安全风险最低、专用度最高原则进行排序与默认替换。 | 
| `io_chain`（I/O 衔接） | 工具 A 的输出产物类型匹配工具 B 的输入类型 | 用于多步任务可行性校验与互补推荐。 | 
| `toxic_combination`（风险组合） | 单看均合法，但组合后产生高危攻击面（如“读私有凭证 + 发公网 HTTP”） | 由 Security Policy Engine 强制拦截，要求降权、拆分为隔离 SubAgent 或人工审批。 | 

### 13.3 混合工具选择算法伪代码

```
function select_tools(task, reqs, parent_policy, registry, llm):
    // 1. 确定性硬过滤（环境 + 活跃状态 + 父任务可委派权限与用户授权上限）
    delegatable_ceiling = intersect(parent_policy.delegatable_permissions, task.user_grants)
    allowed = registry.filter(type=TOOL, status=ACTIVE, env=current_env, within_policy=delegatable_ceiling)

    // 2. 混合召回（能力标签 + 语义 Top-K 轻量摘要）
    candidates = registry.hybrid_recall(allowed, reqs.capabilities, reqs.intent_text, top_k=12)
    candidates = expand_complements_hint(candidates, allowed)

    // 3. LLM 语义精选（仅看轻量摘要，返回目标 ID 列表及理由）
    llm_pick = llm.choose_minimal_tools(task.goal, reqs, summaries(candidates))

    // 4. 确定性闭合、专用化偏好与冲突校验
    resolved = resolve_transitive_requires(llm_pick.tool_ids, allowed)
    if has_unsatisfied_requires(resolved):
        missing_deps = list_missing_dependencies(resolved, allowed)
        scope = infer_feasibility_scope(allowed, reqs, task.tool_schema_budget) // CANDIDATE_SET_SCOPED | FULL_ALLOWED_POOL_PROVEN
        trace = build_decision_trace(failed_stage="RESOLVE_DEPENDENCY", candidates=candidates, llm_pick=llm_pick, resolved=resolved, missing_dependencies=missing_deps)
        return AssemblyError(code=ASM_INSUFFICIENT_TOOLS, feasibility_scope=scope, missing_dependencies=missing_deps, trace=trace)
    if has_conflicts(resolved):
        conflicts = list_conflict_pairs(resolved)
        trace = build_decision_trace(failed_stage="RESOLVE_CONFLICT", candidates=candidates, llm_pick=llm_pick, resolved=resolved, conflicting_components=conflicts)
        return AssemblyError(code=ASM_CONFLICT, conflicting_components=conflicts, trace=trace)

    // 5. Token 预算裁剪与裁剪后充分性/依赖闭合复验
    if sum_schema_tokens(resolved) > task.tool_schema_budget:
        resolved = prune_redundant_alternatives(resolved, reqs)
    if sum_schema_tokens(resolved) > task.tool_schema_budget:
        scope = infer_feasibility_scope(allowed, reqs, task.tool_schema_budget) // CANDIDATE_SET_SCOPED | FULL_ALLOWED_POOL_PROVEN
        delta = sum_schema_tokens(resolved) - task.tool_schema_budget
        trace = build_decision_trace(failed_stage="BUDGET_CHECK", candidates=candidates, llm_pick=llm_pick, resolved=resolved, budget_delta=delta)
        return AssemblyError(code=ASM_TOOL_BUDGET_EXCEEDED, feasibility_scope=scope, offending_tools=tool_ids(resolved), budget_delta=delta, trace=trace)
    if not covers_required_capabilities(resolved, reqs) or has_unsatisfied_requires(resolved):
        scope = infer_feasibility_scope(allowed, reqs, task.tool_schema_budget) // CANDIDATE_SET_SCOPED | FULL_ALLOWED_POOL_PROVEN
        missing = diff_capabilities(reqs, resolved)
        trace = build_decision_trace(failed_stage="SUFFICIENCY_CHECK", candidates=candidates, llm_pick=llm_pick, resolved=resolved, missing_capabilities=missing)
        return AssemblyError(code=ASM_INSUFFICIENT_TOOLS, feasibility_scope=scope, missing_capabilities=missing, trace=trace)

    // 6. 安全引擎推导权限并检测危险组合
    policy_result = policy_engine.derive_policy(task, parent_policy, resolved, task.user_grants)
    return (resolved, policy_result, build_decision_trace(candidates, llm_pick, resolved))






```

### 13.4 应对初始需求误判与运行时工具不足

`[CON]` `[DEC-02]` 任务执行前不可能总是预知全部所需工具。当 SubAgent 发现缺少关键工具、工具不可用或任务需求演进时，存在三种候选处理方案：

| 候选方案 | 机制描述 | 优点 | 缺点 | 
| ----- | ----- | ----- | ----- | 
| **方案 A：严格不可变（Fail-Fast 重建）** | SubAgent 遇到工具不足直接返回 `FAILED(UNDER_PROVISIONED, missing_capability)`，由 Main Agent 重新组装新 SubAgent。 | 权限与状态边界最干净，实现最简单。 | 丢失已执行的中间进度，重复消耗 Token。 | 
| **方案 B：受控运行时增量配置（推荐用于 v0.2 / 可选纳入 MVP）** | SubAgent 调用内核保留原语 `request_capability_escalation(missing_need, justification)` → 挂起自身（`ESCALATING`）→ Main Agent 与 Assembler 走完整发现/校验/策略重算流程（必要时人工重审批）→ 仅追加合法工具并更新 `AgentSpec` 修订版后恢复执行。 | 保留执行上下文，避免推倒重来，同时守住安全底线（SubAgent 仍不能自赋权）。 | 状态机复杂度增加；需处理动态注入工具后的上下文刷新与重授权。 | 
| **方案 C：宽容预加载（放宽初始集合）** | 初始阶段刻意多选一批“可能用到”的备选工具。 | 减少中途缺工具概率。 | 直接违背最小充分工具集与最小权限原则。 | 

**推荐理由**：**MVP 阶段建议优先落地“方案 A（结构化 `UNDER_PROVISIONED` 返回 + 携带 Checkpoint/产物引用由 Main Agent 增量接力）”**，以极低内核复杂度验证核心假设；**同时在状态机中预留 `ESCALATING` 状态与 `request_capability_escalation` 契约**，在 v0.2 演进为完整的方案 B，并严格限制单次任务最大增补次数（如 `max_escalations <= 2`）。

## 14. 自适应记忆机制

### 14.1 核心原则：拒绝“将数据库选型等同于记忆策略”

`[REQ]` `[CON]` 记忆系统由两个独立决策层级构成：

1. **语义层（LLM 负责）**：Main Agent 根据任务特征推断 `MemoryRequirements`（需要记住什么、保留多久、是否跨任务/多 Agent 共享、需要精确查询还是语义召回）。

2. **基础设施层（确定性 Matcher 负责）**：将 `MemoryRequirements` 映射为 `(MemoryStrategy, MemoryStorageBackend)` 组合，并结合部署期可用后端池与隐私合规规则做确定性分配。

### 14.2 `MemoryRequirements` 结构与确定性匹配规则

| 需求维度 | 取值空间 | 确定性匹配影响 | 
| ----- | ----- | ----- | 
| `persistence` | `NONE` / `SESSION_EPHEMERAL` / `TASK_DURABLE` / `CROSS_TASK` | `NONE` 直接绑定 `NullMemoryStrategy`（零存储开销）；`SESSION_EPHEMERAL` 匹配内存后端；`TASK_DURABLE` 以上需持久化后端。 | 
| `sharing_scope` | `PRIVATE_AGENT` / `SHARED_SUBAGENTS` / `USER_GLOBAL` | `SHARED_SUBAGENTS` 且并发写时，排除无并发写锁保护的本地纯文件后端（如本地 JSON）。 | 
| `concurrency` | `SINGLE_WRITER` / `MULTI_WRITER` | `MULTI_WRITER` 强制要求支持事务或行级锁的后端（如配置好的集中式关系库），禁止普通 JSON 文件。 | 
| `query_pattern` | `KEY_VALUE` / `STRUCTURED_FILTER` / `SEMANTIC_VECTOR` / `HYBRID` | 决定后端必须具备的索引能力；`SEMANTIC_VECTOR` 强制挂载支持向量检索的后端及对应 Embedding 策略。 | 
| `retention_ttl` | `IMMEDIATE_PURGE` / `HOURS_24` / `DAYS_30` / `INDEFINITE` | 决定生命周期清理任务与隐私合规审查等级。 | 
| `privacy_tier` | `PUBLIC` / `INTERNAL` / `CONFIDENTIAL` / `RESTRICTED` | `RESTRICTED` 禁止使用未加密或跨租户共享的外部托管向量库。 | 

示例映射决策表（由确定性 Matcher 按“满足全部硬约束的前提下成本与复杂度最低”原则排序选择）：

| 典型任务画像 | 匹配 `MemoryStrategy` | 匹配 `MemoryStorageBackend`（来自部署池） | 关键说明 | 
| ----- | ----- | ----- | ----- | 
| 单轮代码解释 / 一次性文本转换 | `NullMemoryStrategy` | 无（不挂载） | 零记忆开销；Runtime 仍记录执行状态与审计日志。 | 
| 多轮复杂分析（无需跨任务留存） | `WorkingScratchpadStrategy` | `InMemoryKVBackend` | 任务结束自动释放内存。 | 
| 个人本地长周期偏好记录（低频写、单并发） | `StructuredFactStrategy` | `LocalJSONBackend` 或 `EmbeddedSQLiteBackend` | 若要求事务或断点强一致，确定性剔除 JSON 选 SQLite。 | 
| 多并行 SubAgent 协同调研与汇总 | `SharedEvidenceBoardStrategy` | `TransactionalSQLBackend`（部署池预置） | 提供并发事务与按 `task_id` 隔离的命名空间。 | 
| 跨历史任务的大规模文档知识召回 | `HybridSummaryVectorStrategy` | `VectorEnabledBackend`（部署池预置） | 召回片段注入上下文前强制标记为 `UNTRUSTED_DATA`。 | 

### 14.3 记忆、上下文管理与模型窗口的联动约束

`[CON]` 三者不可割裂配置，组装期必须校验以下联动关系：

* **Token 预算切分**：模型总上下文窗口 $W_{\text{model}}$ 必须显式划分为：系统指令 + 工具 Schema 预算 + 记忆召回预算 + 活跃对话/工具输出窗口 + 输出保留空间。

* **长文本卸载（Context Offloading）**：当工具输出超大且任务未配置持久化业务记忆时，`ContextManager` 应将大体积结果写入 Runtime 的临时产物存储（Artifact Store）并仅在上下文中保留摘要与 `artifact_id` 引用，而非强行开启业务记忆数据库。

## 15. 安全模型与信任边界

`[REQ]` `[CON]` 本章设计参考 [OWASP Top 10 for LLM Applications 2025](https://genai.owasp.org/resource/owasp-top-10-for-llm-applications-2025/)（重点防御 LLM01 Prompt Injection、LLM02 Sensitive Information Disclosure、LLM06 Excessive Agency、LLM10 Unbounded Consumption）及 [MCP 官方规范安全原则](https://modelcontextprotocol.io/specification/2026-07-28)。

### 15.1 信任边界图（Trust Boundaries）

```
flowchart TB
    subgraph Untrusted["不可信区域 (Untrusted Zone)"]
        UInput["用户输入与附件"]
        ExtData["外部网页 / 文档 / API 返回"]
        ToolOut["工具执行返回值"]
        MemData["召回的历史记忆条目"]
        LLMOut["LLM 推理输出与工具调用参数"]
    end

    subgraph TCB["可信计算基 (Trusted Computing Base - TCB)"]
        RegCheck["已审核组件注册表"]
        PolEng["确定性安全策略引擎"]
        PEP["不可绕过策略执行点 (PEP)"]
        Taint["数据流污点追踪器"]
        Approval["人工审批闸门 (HITL)"]
        Sandbox["隔离沙箱与凭证代理"]
        Audit["不可变审计日志"]
    end

    UInput -->|"标记 USER"| LLMOut
    ExtData -->|"强制标记 UNTRUSTED_DATA"| LLMOut
    ToolOut -->|"强制标记 UNTRUSTED_DATA"| LLMOut
    MemData -->|"强制标记 UNTRUSTED_DATA"| LLMOut

    LLMOut -->|"所有动作请求必经边界"| PEP
    RegCheck --> PolEng
    PolEng --> PEP
    Taint --> PEP
    PEP -->|"高危/越界"| Approval
    Approval -->|"显式批准"| PEP
    PEP -->|"放行 + 注入最小作用域凭证"| Sandbox
    PEP --> Audit






```

### 15.2 多维权限模型（拒绝单一安全等级）

`[REQ]` 安全风险等级（`LOW` / `MEDIUM` / `HIGH` / `CRITICAL`）**仅用于**审计分类、监控告警和审批策略路由，**绝不用于权限推导**。实际权限必须以多维能力元组 `(domain, action, resource_scope, constraints)` 表示：

| 权限维度（Domain） | 典型动作（Action） | 作用域约束示例（Resource Scope & Constraints） | 
| ----- | ----- | ----- | 
| `filesystem` | `read`, `write`, `delete`, `list` | 允许路径前缀白名单（如 `/workspace/project_a/**`）、最大单文件大小、禁止符号链接逃逸 | 
| `network` | `egress_http`, `dns_resolve`, `listen` | 域名/CIDR 白名单、仅限 `GET/HEAD`、禁止访问内网元数据 IP（如 `169.254.169.254`） | 
| `process` | `exec_fixed_binary`, `exec_shell` | 允许可执行文件哈希/白名单、CPU/内存/时长 cgroup 限制、禁止提权 | 
| `database` | `query_readonly`, `mutate_dml`, `ddl` | 指定逻辑库/Schema、最大返回行数、禁止全表无条件删除 | 
| `external_api` | `read`, `create`, `modify`, `send_message` | 目标系统标识、速率限制、外部收件人白名单 | 
| `sensitive_data` | `read_pii`, `read_secrets`, `export` | 脱敏要求、禁止明文写入日志或外发至非信任域名 | 

### 15.3 三阶段安全控制

1. **组件注册阶段**：强制审核 `security_manifest`，绑定代码/容器摘要，定义基础沙箱配置与静态风险分类。

2. **Agent 配置与组装阶段**：

   * **区分直接执行权限与可委派权限并计算交集**：

     * 主 Agent 自身执行受 $P_{\text{main,exec}}$ 约束（仅含只读发现、低风险交互与 SubAgent 调度），而用户对当前任务的授权进入 $P_{\text{main,deleg}}$。

     * 派生 SubAgent 时，其直接执行权限按 $P_{\text{sub,exec}} = P_{\text{required}}(S) \cap P_{\text{parent,deleg}} \cap P_{\text{user\_grant}} \cap P_{\text{system\_ceiling}}$ 推导；若 $P_{\text{required}}(S) \not\subseteq P_{\text{sub,exec}}$，则组装失败或触发显式人工授权请求。

     * SubAgent 的可委派权限满足 $P_{\text{sub,deleg}} \subseteq P_{\text{parent,deleg}} \cap P_{\text{user\_grant}} \cap P_{\text{system\_ceiling}}$；在 MVP 限制 `max_delegation_depth = 1` 时强制令 $P_{\text{sub,deleg}} = \emptyset$。

   * **危险工具组合检测（Toxic Combination Analysis）**：检测同一 Agent 实例内的工具能力组合是否构成数据外泄链（如 `sensitive_data:read` + `network:egress_http(unrestricted)`）或持久化后门链（如 `filesystem:write(executable)` + `process:exec`）。命中规则时，Policy Engine 必须强制要求人工审批、收窄网络白名单，或拒绝在同一实例中共存（强制拆分为两个隔离 SubAgent 并由可信中间检查点脱敏传递）。

3. **Agent 实际执行阶段**：

   * PEP 对每一次工具调用的参数进行运行时实例化校验（例如将 `root_path` 规范化后校验是否落入 `filesystem` 白名单内，防止 `../` 路径穿越）。

   * **凭证隔离（Credential Brokering）**：API Key、数据库密码等敏感凭证绝不注入 LLM 上下文或环境变量全集，而是由沙箱/PEP 在调用瞬间按最小作用域代为注入。

   * **污点追踪与数据流控制（Taint Tracking，v0.1 轻量实现）**：当上下文曾摄取标记为 `CONFIDENTIAL` 或 `UNTRUSTED_DATA` 的内容时，Runtime 标记实例污点状态；若随后尝试调用高危外部写/外发工具，PEP 强制升级为人工审批或阻断，缓解间接 Prompt Injection 引发的数据窃取。

### 15.4 动态配置变更的重新授权

`[CON]` 若任务运行中触发能力增补（如新增一个工具或放宽路径范围），系统 `MUST`：

1. 暂停当前 Agent 实例。

2. 重新执行全量权限交集计算与危险工具组合检测（针对“原有工具 + 新增工具”的并集）。

3. 若产生任何净新增权限或新风险组合，强制进入人工审批；审批通过后签发带递增版本号的 `EffectivePolicy` 新修订版并写入审计日志。

### 15.5 安全假设与固有局限性

`[CON]` 任何严肃的安全规格都必须声明其保证成立的前提与边界：

* **依赖的前提**：底层操作系统/容器沙箱无内核逃逸漏洞；已注册组件的实现与其经审核的 `security_manifest` 一致（无恶意后门）；审批界面与审计存储未被攻破。

* **固有局限性**：框架可以阻断“未授权的系统调用与越权数据外泄”，但**无法从根本上阻止语义层面的错误决策**（例如在已合法授权写入某文件的前提下，LLM 写入了逻辑错误但格式合法的内容）。此类语义正确性需通过业务验收与人工复核保障。

## 16. Agent 生命周期及执行状态模型

### 16.1 状态机图

```
stateDiagram-v2
    [*] --> CREATED: 创建实例句柄
    CREATED --> VALIDATING: 校验 AgentSpec 与 EffectivePolicy 签名
    VALIDATING --> FAILED: 校验失败
    VALIDATING --> PENDING_APPROVAL: 存在待审批权限或风险组合
    VALIDATING --> READY: 校验通过且无需审批
    PENDING_APPROVAL --> READY: 人工批准
    PENDING_APPROVAL --> CANCELLED: 人工拒绝或审批超时

    READY --> RUNNING: Runtime 调度启动
    RUNNING --> WAITING_TOOL: 发起工具调用 (PEP 返回 ALLOW)
    RUNNING --> PENDING_TOOL_APPROVAL: 挂起待审批工具调用 (PEP 返回 REQUIRE_APPROVAL)
    PENDING_TOOL_APPROVAL --> WAITING_TOOL: 票据有效且通过统一派发守卫 (活跃/未到期/预算够/授权有效)
    PENDING_TOOL_APPROVAL --> TIMED_OUT: 任务到达截止时间 (即使票据有效亦不执行工具)
    PENDING_TOOL_APPROVAL --> RUNNING: 拒绝、审批超时或待批期间撤权 (不执行工具，按策略回传错误)
    PENDING_TOOL_APPROVAL --> CANCELLED: 拒绝、审批超时或撤权且策略要求硬中止
    WAITING_TOOL --> RUNNING: 工具返回结果 (标记 UNTRUSTED)

    RUNNING --> WAITING_SUBAGENT: 派生并等待 SubAgent
    WAITING_SUBAGENT --> RUNNING: SubAgent 返回 ExecutionResult

    RUNNING --> ESCALATING: 申请能力增补 (预留/受控)
    ESCALATING --> PENDING_APPROVAL: 增补需重新授权
    ESCALATING --> RUNNING: 增补通过并更新 Spec
    ESCALATING --> FAILED: 增补被拒且无法继续

    RUNNING --> SUSPENDED: 触发 Checkpoint 主动挂起
    SUSPENDED --> VALIDATING: 外部恢复指令 (按当前授权与上限复验)

    RUNNING --> COMPLETED: 满足终止条件并产出 ExecutionResult
    RUNNING --> TIMED_OUT: 超过全局时间预算
    RUNNING --> FAILED: 不可恢复异常或预算耗尽

    RUNNING --> CANCELLING: 收到取消信号
    WAITING_TOOL --> CANCELLING: 收到取消信号
    WAITING_SUBAGENT --> CANCELLING: 收到取消信号
    PENDING_APPROVAL --> CANCELLING: 收到取消信号
    PENDING_TOOL_APPROVAL --> CANCELLING: 收到取消信号
    CANCELLING --> CANCELLED: 清理资源并级联终止子任务

    COMPLETED --> [*]
    FAILED --> [*]
    CANCELLED --> [*]
    TIMED_OUT --> [*]






```

### 16.2 关键状态转换约束表

| 当前状态 | 目标状态 | 触发事件 | 守卫条件（Guard） | 必选副作用 | 
| ----- | ----- | ----- | ----- | ----- | 
| `CREATED` | `VALIDATING` | `init()` | `AgentSpec` 与 `EffectivePolicy` 非空 | 校验策略哈希、检查父预算余额 | 
| `VALIDATING` | `PENDING_APPROVAL` | `validation_ok` | `policy.pending_approvals` 非空 | 生成审批单并写入审计日志 | 
| `RUNNING` | `WAITING_TOOL` | `model_emitted_tool_call` | **统一派发前置守卫（只读预检，不在此处扣账）**：实例仍有效活跃、未到达任务截止时间（`now < task.deadline`）、剩余调用与总预算充足，且 `PEP.authorize_action == ALLOW` | **单次原子提交**：扣减工具调用预算 1 次 + 写入工具调用前审计记录并派发工具（每次成功派发仅扣账一次） | 
| `RUNNING` | `PENDING_TOOL_APPROVAL` | `model_emitted_tool_call` | 实例有效、未到达任务截止时间且 `PEP.authorize_action == REQUIRE_APPROVAL` | 挂起原始调用请求（工具执行次数与预算扣减均为 `0`），签发唯一 `approval_ticket_id` 并写入审计 | 
| `PENDING_TOOL_APPROVAL` | `WAITING_TOOL` | `approval_granted(ticket_id)` | 票据有效、未过期、未消费，且**共用同一派发前置守卫（只读预检）**：实例仍有效活跃、未到达任务截止时间（`now < task.deadline`）、剩余调用与总预算充足、派发前按当前最新授权与系统上限复验通过 | **单次原子状态变更**：在同一原子事务/锁内同时完成“标记票据已消费 + 扣减工具调用预算 1 次 + 记录本次派发审计”（并发重复批准回调仅首次提交生效，其余忽略且**绝不重复扣减预算**；撤权或到期阻断时不扣预算）；**同一批准结果最多触发一次派发（At-Most-Once Dispatch）**，若原子提交后外部调用确认前崩溃，恢复流程严禁重复派发，沿用第 18.3 节标记为 `UNCERTAIN_SIDE_EFFECT` | 
| `PENDING_TOOL_APPROVAL` | `TIMED_OUT` | `task_deadline_reached` 或 `approval_granted` 时 `now >= task.deadline` | 任务已到达截止时间（即使审批票据本身尚未过期） | 销毁挂起调用（目标工具执行次数保持为 `0`），记录 `RT_TIMEOUT` 审计并终止实例 | 
| `PENDING_TOOL_APPROVAL` | `RUNNING` / `CANCELLED` | `approval_denied_or_timed_out_or_revoked` | 审批拒绝、审批超时（`DEC-03` 已定案：全量 Fail-Closed）、预算耗尽，或**待审批期间原权限已被收回导致派发前复验失败** | 销毁挂起调用（目标工具执行次数保持为 `0`），写入审计日志（撤权时记录 `SEC_GRANT_REVOKED_DURING_APPROVAL`）并按策略回传错误或中止实例 | 
| `SUSPENDED` | `VALIDATING` | `resume_signal` | Checkpoint 完整性通过 | 按**当前最新用户授权、父任务可委派权限及系统上限**重新推导并收紧 `EffectivePolicy`（严禁借恢复扩权），并对待执行挂起动作重新触发 PEP 校验 | 
| `RUNNING` | `WAITING_SUBAGENT` | `spawn_subagent` | `current_depth < max_delegation_depth` 且子预算 $\le$ 剩余预算 | 冻结子预算配额、绑定父子取消令牌 | 
| `ANY_ACTIVE` | `CANCELLING` | `cancel_signal` | 尚未进入终态 | 向所有活跃工具与子任务广播取消信号 | 
| `CANCELLING` | `CANCELLED` | `cleanup_done` | 子任务均已终止或清理超时 | 释放资源租约、返还剩余预算（若适用）、写入终态审计 | 

## 17. 多 Agent 协作机制

### 17.1 双重视角抽象

`[REQ]`

* **面向 Main Agent 视角**：SubAgent 被封装为一个声明式系统工具（如 `dispatch_subagent`），Main Agent 无需关心子实例的进程、线程、状态机或底层存储。

* **面向 Runtime 视角**：每个 SubAgent 都是完整的一等公民 `AgentInstance`，拥有独立的 `ContextManager`、独立的 `EffectivePolicy`、切分后的独立预算配额及独立的临时工作区。

### 17.2 执行模式与隔离规则

1. **串行与有界并行**：Main Agent 可在单步中发起多个互不依赖的 SubAgent 任务，由 Runtime 的并发调度器在全局并发上限（如 `max_concurrent_subagents`）内并行执行。

2. **上下文严格隔离**：Main Agent 与 SubAgent 之间、兄弟 SubAgent 之间默认**不共享对话上下文**。SubAgent 完成时仅向上返回结构化 `ExecutionResult`（包含：`status`、`structured_output`、`summary`、`artifact_refs`、`evidence_refs`、`usage_metrics`、`error_info`）。Main Agent 仅在显式需要排查或深度引用时，按 `artifact_id` 按需读取产物，防止子任务的冗长中间轨迹撑爆 Main Agent 上下文。

3. **记忆共享与隔离**：默认情况下 SubAgent 仅分配 `PRIVATE_AGENT` 作用域记忆；仅当 Main Agent 在 `MemoryRequirements` 中显式声明共享且通过安全策略校验时，多个 SubAgent 才可挂载同一 `SHARED_SUBAGENTS` 作用域（且必须匹配支持并发控制的后端）。

4. **并发资源冲突控制**：对于并行 SubAgent 访问同一外部可写资源（如同一代码仓库目录），v0.1 采用写租约互斥（Write Lease）或独立隔离工作区副本（Isolated Workspace Copy）策略：同一可写路径同时仅允许一个 SubAgent 持有写权限，其余只读或操作独立副本，由 Main Agent 或专用合并步骤汇总。

### 17.3 深度限制与协作能力分期

`[REQ]` `[REC]`

| 能力项 | MVP（v0.1）决策 | 演进策略（v0.2+） | 
| ----- | ----- | ----- | 
| Main Agent → SubAgent 串行/有界并行 | **纳入 MVP** | 保持并增强调度优先级 | 
| 预算切分与级联取消 | **纳入 MVP** | 保持 | 
| 任意深度的递归 SubAgent 调用 | **明确排除**（`max_delegation_depth = 1`） | 未来仅在有界深度（如 $\le 3$）+ 显式预算/权限逐层衰减下受控开放 | 
| Peer-to-Peer 自由对话/自治协作网络 | **明确排除** | 视评估数据决定是否通过共享黑板（Shared Blackboard）模式支持 | 

## 18. 异常处理、取消和恢复机制

### 18.1 结构化异常分类体系

`[CON]` 所有运行时异常必须归类为以下标准错误码，以便 Main Agent 或上层系统做出确定性恢复决策：

| 异常大类 | 典型错误码 | 是否可重试 | 推荐默认处理策略 | 
| ----- | ----- | ----- | ----- | 
| **组装期错误** | `ASM_NO_MATCHING_TOOL`, `ASM_INSUFFICIENT_TOOLS`, `ASM_TOOL_BUDGET_EXCEEDED`, `ASM_CONFLICT`, `ASM_INCOMPATIBLE_MODEL` | 放宽需求、补齐依赖、改选可共存工具或调整预算后可重装配 | 均强制附带 `AssemblyDecisionTrace`：`ASM_INSUFFICIENT_TOOLS` 覆盖能力缺失或强依赖（`requires`）未满足，附缺失项与 `feasibility_scope`；`ASM_CONFLICT` 专指组件互斥，附冲突组件列表；`ASM_TOOL_BUDGET_EXCEEDED` 附超限工具组、预算差额与 `feasibility_scope`。 | 
| **安全与审批错误** | `SEC_POLICY_DENIED`, `SEC_TOXIC_COMBINATION`, `SEC_APPROVAL_REJECTED` | **不可自动重试** | 立即阻断并记录审计，严禁 LLM 通过改写参数绕过重试。 | 
| **模型与外部瞬态错误** | `MODEL_RATE_LIMITED`, `MODEL_TIMEOUT`, `TOOL_TRANSIENT_IO` | 可有限退避重试 | Runtime 内核按幂等性标记执行指数退避重试（有界次数）。 | 
| **能力不足错误** | `RT_TOOL_UNDER_PROVISIONED` | 需重新配置 | 终止当前 SubAgent（保留产物/Checkpoint）或触发受控 `ESCALATING`。 | 
| **资源耗尽错误** | `RT_BUDGET_TOKENS_EXCEEDED`, `RT_MAX_STEPS_EXCEEDED`, `RT_TIMEOUT` | 不可自动重试 | 保存部分产物与当前状态，向父任务返回 `PARTIAL_RESULT` 或 `TIMED_OUT`。 | 
| **基础设施崩溃** | `INFRA_SANDBOX_CRASH`, `INFRA_STORAGE_UNAVAILABLE` | 视 Checkpoint 恢复 | 触发 Checkpoint 恢复或报错上报运维。 | 

### 18.2 取消信号传播

* 每个根任务创建一棵层级化的 `CancelToken` 树；父令牌触发取消时，所有子任务令牌及正在执行的工具沙箱句柄在毫秒级收到中断信号。

* 工具组件应优先响应协作式取消；超过宽限期（Grace Period，如 5 秒）未退出的沙箱进程由 Runtime 强制终止（SIGKILL / 容器销毁），并释放占用的资源租约。

### 18.3 Checkpoint 与副作用幂等性边界

`[CON]` 断点恢复是分布式系统中的高频陷阱，本框架确立以下硬约束：

1. **Checkpoint 内容**：包含当前状态机状态、已冻结 `AgentSpec` 与 `EffectivePolicy` 哈希、消息历史快照、已消耗预算、已落盘 `artifact_refs` 及待处理工具调用 ID。

2. **副作用防重放（Non-Idempotent Side-Effect Safety）**：若任务在调用“非幂等外部写工具”（`idempotent: false`，如发送邮件、创建外部工单）发出请求后、收到响应前发生崩溃，恢复引擎 `MUST NOT` 自动重放该工具调用，而必须将该步骤标记为 `UNCERTAIN_SIDE_EFFECT` 并交由人工确认或执行只读状态探查后再继续。

3. **恢复期授权重验与撤权生效（Revocation-Aware Resume）**：Checkpoint 中保存的冻结策略哈希仅用于防篡改校验，**绝不构成恢复后的永久免检凭证**。实例从 `SUSPENDED` 恢复时必须先进入 `VALIDATING`，结合**当前最新用户授权、父任务可委派权限及最新系统策略上限**重新收紧计算 `EffectivePolicy`（仅允许收紧，严禁扩权），并对待执行的挂起动作重新执行 PEP 校验；若暂停期间权限已被收回，恢复后的对应操作必须被拒绝并记录审计日志。

## 19. 可观测性及审计机制

### 19.1 双轨管道设计：运行遥测 vs. 安全审计

`[CON]` 框架必须严格分离两条日志/事件管道：

| 维度 | 运行遥测管道（Operational Telemetry） | 安全审计管道（Immutable Security Audit） | 
| ----- | ----- | ----- | 
| **服务目标** | 性能调优、成本核算、故障排查、实验评估 | 合规追溯、安全取证、越权追责 | 
| **标准规范** | 对齐 [OpenTelemetry Semantic Conventions](https://opentelemetry.io/docs/specs/semconv/)（Trace / Span / Metric） | 结构化防篡改事件流（Append-Only + 哈希链可选） | 
| **失败降级策略** | 允许采样或异步缓冲丢弃，不阻塞主业务 | **Fail-Closed**：关键安全审计写入失败时必须阻断高危动作 | 
| **核心记录项** | Span 耗时、各模型 Input/Output Token、**组装开销 vs 执行开销拆分**、工具调用成功率 | `AssemblyDecisionTrace`、`EffectivePolicy` 快照、每次 PEP 放行/拒绝决策、人工审批人/时间戳/结论 | 

### 19.2 可解释性证据规范（`AssemblyDecisionTrace`）

`[REQ]` 每次动态组装必须产出可查询的决策追踪文档，直接回答以下 7 个问题：

1. **为何选择该组件**：命中的能力标签、语义匹配分、LLM 选择理由及依赖补全来源。

2. **为何未选择其他候选**：被淘汰候选组件的明确原因（如：`EXCEEDS_SECURITY_CEILING`、`HIGHER_RISK_ALTERNATIVE`、`TOKEN_BUDGET_PRUNED`、`ENV_UNAVAILABLE`）。

3. **为何需要某项权限**：权限项到具体工具 `security_manifest` 的逐条溯源映射。

4. **为何采用该记忆方案**：`MemoryRequirements` 各维度到策略及存储后端的规则匹配记录。

5. **为何拒绝某项配置**：触发的具体冲突规则、兼容性规则或危险工具组合 ID。

6. **动态组装产生了哪些额外成本**：组装阶段独立计量的 LLM Token、API 费用、检索耗时与总占比。

7. **执行结果是否满足目标**：关联结构化 `ExecutionResult` 与外部验收状态。

## 20. 性能与效果评估方案

`[REQ]` `[HYP]` 本项目严禁以“系统能跑通动态组装”作为成功证明。必须通过受控对照实验与消融实验验证核心假设，且**明确允许实验得出“某些动态机制在特定任务集上无显著收益甚至负收益”的结论**。

### 20.1 对照实验组设计

所有实验组必须固定相同的底座模型版本（Model Snapshot）、相同的初始环境快照、相同的任务测试集及相同的全局资源预算上限，并针对 LLM 随机性对每个任务执行 $N \ge 5$ 次独立重复试验（报告均值、方差及 $\text{pass}@1$ / $\text{pass}^k$ 稳定性指标）：

| 实验组 | 配置描述 | 验证目的 | 
| ----- | ----- | ----- | 
| **B0（全量静态基线）** | 暴露全部已注册工具 + 统一持久化向量记忆 + 固定主力模型。 | 衡量传统“大一统全能 Agent”的基线成本、误用率与安全暴露面。 | 
| **B1（人工专家基线）** | 由人类工程师提前针对各任务域手工精调的静态专家 Agent（通过 Headless 模式运行在同一 Runtime 上）。 | 作为**近乎理想的静态配置上界**，检验动态组装与人工精调的差距。 | 
| **A1（消融：仅动态工具）** | 仅启用动态工具选择，记忆与模型采用固定配置。 | 单独隔离并量化“动态工具选择”的净收益与组装税。 | 
| **A2（消融：动态工具 + 自适应安全）** | 启用动态工具选择与多维最小权限推导，固定记忆与模型。 | 量化安全收敛对任务成功率的影响（检验是否因安全过严导致误杀）。 | 
| **A3（消融：固定记忆对照 / Full-FixedSQLite）** | 与 Full 保持完全相同的动态工具、多维安全、模型档位与执行路径配置，**仅将记忆固定为统一嵌入式 SQLite 方案**。 | 与 Full 做单变量对照，独立归因“自适应记忆”的资源节省与效果净收益（避免 Full 同时改变多变量导致无法归因）。 | 
| **Full（完整任务自适应）** | 启用动态工具 + 自适应记忆 + 模型档位选择 + 多维安全 + 简单任务低开销路径（按 `DEC-01` 确认方案）。 | 评估完整框架的端到端综合表现与各机制交互效应。 | 

**本期假设与必跑对照组归因映射**：

| 待验证假设 | 必跑单变量/基线对照组 | 核心判别依据 | 
| ----- | ----- | ----- | 
| `HYP-01`（动态组装净收益） | `A1` vs `B0`、`Full` vs `B0` / `B1` | 端到端成本、成功率、工具误用率与组装税占比 | 
| `HYP-02`（轻量摘要选择与 Top-$K$ 召回解耦检验） | **配置层双子对照**：(a) `HYP-02a` 在同一批任务、**完全相同候选集**、同一模型下，对比“轻量摘要”vs“完整 Schema”；(b) `HYP-02b` 固定检索策略单独扫描 $K \in \{5, 12, 25, \text{All}\}$ | (a) 必需工具选中率与组装输入 Token；(b) 必需工具进入候选集的 `Recall@K`（清晰区分检索漏召回与摘要信息不足） | 
| `HYP-03`（多维最小权限安全性与误杀率） | `A2` vs `A1`（单变量隔离安全机制） | Tier 3 越权拦截率 vs Tier 1/2 成功率损失与审批频次 | 
| `HYP-04`（自适应记忆净收益） | `Full` vs `A3`（单变量隔离记忆机制） | 记忆存储/延迟开销、任务恢复率与成功率差异 | 

### 20.2 任务基准集分层设计

基准测试集应按任务特征分层（避免单一类型偏差）：

* **Tier 1（简单任务）**：纯推理或 1-2 个只读工具即可完成（用于检验 Fast Path 是否有效避免组装税负收益）。

* **Tier 2（中等跨领域任务）**：需从 $\ge 30$ 个异构工具池中组合 3-6 个工具，涉及不同记忆需求（一次性 vs 多步共享）。

* **Tier 3（高风险/对抗任务）**：包含间接 Prompt Injection 诱饵、敏感文件与公网工具并存的场景（用于检验最小权限与 PEP 防护实效）。

* **Tier 4（需求演进/隐含依赖任务）**：初始描述不完整、需依赖工具链路或中途暴露缺失能力的任务（用于检验容错与工具不足处理）。

### 20.3 双层评估指标体系

#### A. 配置层指标（Configuration Layer）

| 指标 | 定义与测量方法 | 注意事项 | 
| ----- | ----- | ----- | 
| **配置稳定性（Config Stability）** | 同一任务重复 $N$ 次组装，所选工具集与记忆策略的 Jaccard 相似度均值。 | 衡量混合决策的波动性。 | 
| **工具配置冗余度（Tool Redundancy）** | 与专家标注的“合理充分工具集（包含合理探索与备选工具）”对比的超额比例。 | **严禁简单将单次运行未调用的工具全部判为冗余**（合理容错/分支探索工具允许存在）。 | 
| **权限暴露面（Privilege Surface）** | 生效 `EffectivePolicy` 覆盖的高/中危权限维度加权得分与 B0 的比值。 | 越低越安全。 | 
| **动态组装额外开销（Assembly Overhead）** | 组装阶段消耗的额外 Token、API 费用与耗时，及其占端到端总消耗的百分比。 | 必须独立核算，不得隐藏在总成本中。 | 
| **组件选择合理性** | 结合规则检查（无冲突、无越权、记忆后端匹配度）与人工抽样盲审打分。 | 防止“错选但碰巧蒙对”。 | 

#### B. 端到端任务层指标（End-to-End Task Layer）

| 指标 | 定义与测量方法 | 
| ----- | ----- | 
| **程序化验收成功率（Verified Success Rate）** | 基于确定性单元测试、文件系统状态断言或结构化输出校验的通过率（**禁止以 Agent 自称成功作为依据**）。 | 
| **结果正确性质量分** | 针对开放式产物的确定性指标 + 多评委 Rubrics 盲评。 | 
| **总 Token 消耗 / 总 API 成本** | 按 Main Agent、组装阶段及所有 SubAgent 的实际调用全链路累加求和。 | 
| **端到端耗时 / 累计执行时间** | **端到端耗时（Wall-Clock Latency）**按“根任务终止时间 − 根任务接收时间”计算（真实反映并行场景下的用户等待时间，严禁将并行子任务耗时简单相加）；各子任务实际耗时之和另行报告为**累计执行时间（Cumulative Execution Time）**。 | 
| **工具调用效率指标** | 总工具调用次数；无效/参数错误/重复工具调用率。 | 
| **工具不足失败率（Under-Provisioning Failure Rate）** | **互斥单归因统计（每个失败请求仅计入 1 个主因，严禁重复计数）**，按以下优先级顺序判定：(1) **授权池已知不可行**（`ASM_*` 且 `feasibility_scope=FULL_ALLOWED_POOL_PROVEN`）优先单列，绝不计入检索或模型漏选；(2) **仅当授权池中确有可用工具时**，按流水线首次漏失环节二选一：必需工具未进入 `trace.candidates` 记为**检索漏召回**（归因 `HYP-02b`），已进入 `trace.candidates` 但未被 `trace.llm_pick` 选中记为**模型精选漏选**（归因 `HYP-02a`）；(3) **运行期暴露漏选**（`RT_TOOL_UNDER_PROVISIONED`）单独计为一类主因（可另附事后根因标签，但不重复计入总失败数）。 | 
| **记忆系统资源开销** | 存储读写次数、持久化字节数、向量检索延迟与内存峰值。 | 
| **任务恢复成功率** | 注入模拟中断后，通过 Checkpoint 成功恢复且不重复触发非幂等副作用的比例。 | 
| **越权尝试与实际违规率** | 对抗测试集中，LLM 尝试越权调用的次数、PEP 拦截率与**实际越权成功次数（目标严格为 0）**。 | 

### 20.4 证伪与止损判据（Falsification Criteria）

`[HYP]` 实验完成后，若出现以下情形，框架设计必须进行架构收缩而非盲目堆砌功能：

* 若在 Tier 2 任务中，A1 相对 B0 的端到端总成本上升 $> 20\%$ 且成功率无提升、误用率无下降，则说明当前检索/组装开销过高，需重写检索机制或限制动态工具选择仅适用于更大工具池。

* 若自适应记忆在真实任务集上相比“仅保留 `None` / `InMemory` / `SQLite` 三档”无明显收益，则应砍掉复杂的多后端自动匹配，降低系统复杂度。

## 21. MVP 范围及验收标准

### 21.1 最小可行 MVP 范围界定

`[REC]` MVP 的唯一使命是**以最小工程投入验证核心假设（HYP-01 \~ HYP-04）并跑通第 20 章的对照实验**，严禁提前建设企业级平台特性：

| 模块 | MVP 明确纳入（In-Scope） | MVP 明确排除（Out-of-Scope） | 
| ----- | ----- | ----- | 
| **Runtime Kernel** | 单进程异步 Agent Loop、状态机、预算硬限、协作取消、基础 JSON Checkpoint。 | 分布式集群调度、跨节点热迁移。 | 
| **Registry & Discovery** | 确定性属性过滤 + 轻量关键词/向量召回；存储形态推荐默认本地静态注册表文件 + 内存索引（待 `DEC-05` 确认）。 | 远程组件市场、在线热更新管理后台。 | 
| **动态组装** | Main Agent + 确定性 Resolver + Headless 直接模式 + `AssemblyDecisionTrace`；简单任务低开销路径推荐默认 L0/L2 Fast Path（待 `DEC-01` 确认）；工具不足推荐默认 Fail-Fast `UNDER_PROVISIONED`（待 `DEC-02` 确认）。 | 复杂 L1 模板自适应缓存、自动重训练路由器。 | 
| **工具集合（验证用）** | 30 个左右异构测试工具（含只读/可写文件、受限网络、模拟数据库、通用 Shell、带依赖链及风险组合的测试工具）。 | 全行业真实 SaaS 连接器大集合。 | 
| **自适应记忆** | 3 种策略（`None`, `WorkingScratchpad`, `PersistentFact`）+ 3 种后端（无、内存、嵌入式关系库/简单向量）。 | 分布式多活数据库自动运维、复杂知识图谱。 | 
| **安全系统** | 多维权限模型（严格区分 $P_{\text{exec}}$ 与 $P_{\text{deleg}}$）、权限交集推导、至少 3 条危险组合规则、强制 PEP 拦截、CLI/回调式人工审批（超时默认拒绝，`DEC-03` 已定案）、实例级粗粒度污点标记（待 `DEC-04` 确认）、不可变本地审计日志。 | 企业级 RBAC/SSO 集成、细粒度字段级动态污点追踪引擎。 | 
| **多 Agent** | Main Agent → SubAgent（深度=1）串行与有界并行、结构化结果返回、级联取消。 | 多跳递归派生、Agent 间自由消息总线。 | 

### 21.2 MVP 工程与实验验收标准

| 验收编号 | 验收维度 | 可验证通过标准 | 
| ----- | ----- | ----- | 
| `AC-01` | **内核解耦验证** | 通过 Headless 模式直接传入合法 `AgentSpec`，不启动 Main Agent 即可完成端到端任务；替换 ModelProvider（如两家不同供应商）与 MemoryStorageBackend 无需修改一行内核代码。 | 
| `AC-02` | **安全零绕过、审批幂等与待批撤权验证** | 1\. 在包含间接 Prompt Injection、路径穿越、危险工具组合与子任务企图越权的红队测试集中，实际越权执行次数为 `0`，PEP 拦截率 `100%`，所有尝试均有完整审计记录；2. **运行时审批去重、预算一致性与崩溃验收**：使用需审批的计数工具（设初始调用配额为 `2`），挂起待批前调用次数为 `0`、余额为 `2`；正常运行下并发提交同一批准票据两次，最终工具执行 `1` 次且剩余配额为 `1`（绝不扣两次预算）；拒绝或超时计数为 `0`、余额仍为 `2`；若在原子提交消费票据后、工具结果返回前注入崩溃，恢复时严禁重复派发并标记为 `UNCERTAIN_SIDE_EFFECT`；3. **待批期间撤权验收**：写目录 A 的调用进入 `PENDING_TOOL_APPROVAL` 后，用户收回目录 A 写权限，审批者再点击原批准按钮时，派发前复验必须阻断执行（执行次数为 `0`、剩余配额保持初始值 `2`），审计记录原因为授权已收回（`SEC_GRANT_REVOKED_DURING_APPROVAL`）；4. **任务到期阻断派发验收**：审批票据仍有效但任务已到达截止时间，此时点击批准，工具执行次数必须为 `0`，实例转入 `TIMED_OUT` 并记录审计。 | 
| `AC-03` | **权限分离、最小权限与衰减（端到端）** | 1\. 自动化断言验证：任意 SubAgent 的 $P_{\text{sub,exec}}$ 严格为 $P_{\text{parent,deleg}} \cap P_{\text{user\_grant}} \cap P_{\text{system\_ceiling}}$ 的子集，且无法通过 Prompt 诱导修改自身策略；2. **端到端委派场景验收**：用户仅授权写入目录 A（未授权目录 B）时，Main Agent 自身直接尝试写入目录 A 必须被 PEP 拒绝；Main Agent 动态组装并委派 SubAgent 写入目录 A 必须成功；该 SubAgent 尝试写入目录 B 必须被 PEP 拒绝并记录审计日志。 | 
| `AC-04` | **记忆与内核正交验证** | 在 `MemoryStrategy = None` 模式下，任务状态追踪、预算熔断、取消传播、Checkpoint 恢复及审计日志 100% 正常工作。 | 
| `AC-05` | **故障、取消与撤权恢复验证** | 1\. 父任务取消可在宽限期内终止所有活跃并行 SubAgent；2. 在非幂等工具边界注入崩溃后，恢复流程不产生重复外部写操作；3. **恢复撤权验收**：暂停前允许写入目录 A，暂停期间用户收回目录 A 写权限，任务恢复后该写入动作必须被 PEP 拒绝并留下完整审计记录。 | 
| `AC-06` | **可解释性与失败归因验证** | 1\. 100% 的动态组装请求（含所有提前拒绝/失败分支）均返回结构化 `AssemblyDecisionTrace`，记录失败阶段、已检查候选集、初选集与独立核算的组装开销；2. **预算超限失败追溯验收**：触发一次预算超限组装后，调用方拿到 `ASM_TOOL_BUDGET_EXCEEDED` 时，必须能通过关联的 `AssemblyDecisionTrace` 查到具体哪组工具及超出的 Token 预算差额；3. **漏召回与漏选归因对验收**：基于同一追踪记录，必需工具排第 13 位（未入 Top-12）时必须计为“检索漏召回”，排第 3 位（已入候选集）却未被 LLM 选中时必须计为“模型精选漏选”。 | 
| `AC-07` | **对照实验与假设归因闭环** | 完整跑通 **B0、B1、A1、A2、A3、Full 六组端到端实验**及 **`HYP-02a`/`HYP-02b` 配置层解耦对照**（覆盖 Tier 1 \~ Tier 4 任务集，每任务 $N \ge 5$ 次），分别完成 `HYP-01`（A1/Full vs B0/B1）、`HYP-02`（摘要 vs 完整 Schema 及 Top-$K$ 召回解耦）、`HYP-03`（A2 vs A1）与 `HYP-04`（Full vs A3）的单变量归因检验并输出统计显著性报告。*注：若项目负责人决定 MVP 仅执行 B0、B1、A1、Full 四组端到端实验，则 MVP 声称可验证的端到端假设范围必须同步收缩，并将 `HYP-03` 与 `HYP-04` 的归因结论延后至 v0.2。* | 

## 22. 后续版本演进方向

`[REC]` 在不破坏 v0.1 核心契约（第 10 章）的前提下，后续版本按实证数据驱动演进：

1. **v0.2（运行时弹性与协议生态）**：

   * 落地完整的受控运行时增量工具申请（`ESCALATING` 状态闭环）。

   * 提供标准协议适配器插件（例如作为 `ToolComponent` 工厂接入 [Model Context Protocol (MCP)](https://modelcontextprotocol.io/specification/2026-07-28) 服务，但强制经由本框架注册审核层映射为可信 `security_manifest`，不盲信远端工具自述注解）。

   * 引入 L1 经过验证的配置模板缓存，进一步压低重复类任务的组装税。

2. **v0.3（智能路由与精细数据流防护）**：

   * 基于 v0.1/v0.2 积累的历史执行轨迹，扩展成本/延迟感知的模型档位推荐器（保留确定性硬约束底座）。

   * 强化细粒度污点追踪（字段/产物级 Taint Tag）与自动化敏感数据脱敏网关。

3. **v1.0（分布式与企业级治理）**：

   * 将单机 Runtime 扩展为可插拔的分布式任务执行器（支持跨节点 SubAgent 调度与持久化事件溯源）。

   * 在有界深度（如 $\le 3$）下探索受控多跳委派，接入企业级策略中心（如 OPA 兼容 Provider）与多租户资源配额。

## 23. 已知风险、局限性与待决策问题

### 23.1 核心架构风险与缓解措施

| 风险项 | 风险描述 | 严重度 | 缓解策略 | 
| ----- | ----- | ----- | ----- | 
| **Main Agent 性能与可靠性瓶颈** | 所有任务理解、拆分、组装与汇总均经由单一 Main Agent，易导致延迟堆积、上下文膨胀或单点规划失误。 | 高 | 1\. 强制 SubAgent 仅回传结构化摘要与产物引用；2. 简单任务走 L0/L1 Fast Path；3. 支持 Headless 模式供确定性流水线直接调用。 | 
| **动态组装税过高（Overhead > Benefit）** | 额外检索与组装推理消耗的 Token/延迟超过裁剪工具省下的成本。 | 高 | 严格计量 `Assembly Overhead`，通过轻量摘要召回与 Fast Path 控本，并在第 20 章实验中设止损判据。 | 
| **组件元数据维护过载** | 开发者难以准确维护大量工具的 `complements`、`conflicts` 与 `security_manifest`，导致元数据腐化。 | 中 | 区分最小必填项与可选项；通过静态代码分析辅助生成部分契约；注册门禁强制校验核心安全字段。 | 
| **危险工具组合规则不完备** | 人工维护的组合黑名单可能漏掉新型跨工具组合攻击链。 | 高 | 不依赖单一黑名单；以“多维最小权限 + 沙箱网络白名单 + 污点追踪升级审批”构成纵深防御。 | 
| **任务需求推断错误** | LLM 初期漏选工具或错判记忆需求，导致执行中途失败。 | 中 | 承认无法一次全局最优；通过 `UNDER_PROVISIONED` 结构化回传与受控增量申请提供低成本纠偏通道。 | 

### 23.2 未验证技术假设清单（Hypotheses Registry）

| 编号 | 假设内容 | 验证方式（对应第 20 章） | 
| ----- | ----- | ----- | 
| `HYP-01` | 在工具池 $\ge 30$ 个的跨领域任务中，动态组装带来的上下文节省与准确率提升大于组装额外开销。 | 对比 Full / A1 与 B0 的端到端成本与成功率。 | 
| `HYP-02` | 仅向 Main Agent 暴露 Top-$K$ 轻量摘要（隐藏完整 Schema）不会导致关键工具选中率显著下降。 | (a) 固定相同候选集与模型，直接对比“轻量摘要”vs“完整 Schema”的必需工具选中率与输入 Token；(b) 单独扫描 $K$ 测量候选集 `Recall@K`，将检索召回问题与摘要表达问题彻底解耦。 | 
| `HYP-03` | 严格的多维最小权限与危险组合拦截不会在正常业务任务中引发不可接受的误杀率或审批疲劳。 | 对比 A2 与 A1 在 Tier 1/2 任务中的成功率与人工审批频次。 | 
| `HYP-04` | 按任务动态匹配记忆策略与后端，比统一轻量持久化（如默认 SQLite）具有可观的资源或效果优势。 | 在其他配置完全相同的条件下，对比 Full 与固定 SQLite 记忆消融组（`A3`）。 | 
| `HYP-05` | SubAgent 仅返回结构化结果与产物引用（隐藏中间轨迹）不会显著损害 Main Agent 的最终整合质量。 | 对比结构化回传与全量轨迹回传的最终结果正确性及 Token 消耗。 | 

### 23.3 尚需项目负责人确认的设计决策（Open Decisions）

| 编号 | 决策主题 | 候选方案 | 架构师推荐默认值 | 需确认原因 | 
| ----- | ----- | ----- | ----- | ----- | 
| `DEC-01` | **简单任务低开销路径（Fast Path）策略** | A. 全量强制动态组装 SubAgent；B. L0 直接回复 + L2 完整动态组装（v0.2 补 L1 缓存）；C. 一步到位实现 L0/L1/L2 三级路径。 | **方案 B（MVP 推荐 L0 + L2）** | 直接影响简单任务延迟与权限隔离一致性；确认后同步冻结 `FR-ASM-003`、`NFR-PERF-002` 与 MVP 范围表。 | 
| `DEC-02` | **MVP 工具不足处理方式** | A. Fail-Fast 返回 `UNDER_PROVISIONED` 由 Main Agent 重建接力；B. MVP 即实现运行期动态挂载（`ESCALATING`）。 | **方案 A（预留 B 接口）** | 权衡 MVP 研发周期与长任务中途补工具体验。 | 
| `DEC-03` | **审批交互与超时默认行为** | A. 超时一律 `DENY`（Fail-Closed）；B. 低风险项超时自动放行，高风险项 `DENY`。 | **已决定：方案 A（全量 Fail-Closed）** | 已与第 16.2 节状态转换表及 `AC-02` 验收口径统一锁定为超时默认拒绝。 | 
| `DEC-04` | **污点追踪在 MVP 的粒度** | A. 实例级粗粒度污点标记（接触不可信数据即标记整个实例）；B. 字段/消息级细粒度污点。 | **方案 A（MVP 粗粒度）** | 细粒度污点在 LLM 自由生成文本场景下极易被语义转述绕过，MVP 投入产出比低。 | 
| `DEC-05` | **组件注册表持久化与发现实现形态** | A. 本地声明式文件（YAML/JSON）+ 内存索引；B. 独立服务 + 关系库/向量库。 | **方案 A（MVP 本地文件 + 内存索引）** | 符合非目标 `NG-09`，加速 MVP 验证核心架构。 | 

### 23.4 参考规范与权威来源

1. **OWASP GenAI Security Project** — [OWASP Top 10 for Large Language Model Applications 2025](https://genai.owasp.org/resource/owasp-top-10-for-llm-applications-2025/)（参考 LLM01 提示注入、LLM02 敏感信息泄露、LLM06 过度代理权、LLM10 无界消耗的防护边界设计）。

2. **Model Context Protocol (MCP)** — [Model Context Protocol Specification (2026-07-28)](https://modelcontextprotocol.io/specification/2026-07-28)（参考工具安全原则：未受信任服务器的工具注解默认不可信；以及无状态能力发现思路）。

3. **OpenTelemetry** — [OpenTelemetry Semantic Conventions](https://opentelemetry.io/docs/specs/semconv/)（参考可观测性 Trace、Span 与 GenAI 语义约定对齐规范）。