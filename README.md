# Task-Adaptive Agent Framework (TAAF) · Gate 1

本仓库包括 `SMOKE-01` 冒烟和 Gate 1 正式对照的 Go 实现。执行与准入口径见 [v0.1.6 规格](docs/v0.1.6/spec.md) 和 [验收清单](docs/v0.1.6/checklist.md)。

## 目录结构

- `registry/`：版本化 `ComponentDescriptor`、环境与可委派授权过滤、Top-K 召回（分别保留原始 Top-K 与补全 `complements` 后的展示列表）。
- `runtime/`：通用 Headless Runtime、默认拒绝 PEP（路径规范化防 `../`、单次扣账与到期守卫、Gate 1 审批项硬拒绝）、`FakeModelProvider`、`OpenAICompatProvider`（兼容 DeepSeek / OpenAI / Qwen / OpenRouter 等）与 `GeminiProvider`，以及零依赖本地 `api.yaml` 配置加载器。
- `assembly/`：A1 动态选择流水线、严格在 `allowed` 快照内执行的确定性依赖补全/冲突/预算校验器，以及全路径（含拒绝）`AssemblyDecisionTrace`。
- `bench/`：`SMOKE-01` 可执行工具夹具（`component_id@version → handler`）、初始工作区与客观产物断言、配对配置一致比对器（`T3.2`）及端到端集成测试。
- `cmd/smoke/`：命令行冒烟入口，支持离线 `fake` 模式与基于 `api.yaml` 的真实模型（如 DeepSeek / Gemini / OpenAI）模式。
- `api.example.yaml` / `api.yaml`：本地多模型 API 配置模板与实际配置（`api.yaml` 已在 `.gitignore` 中忽略）。

## 快速开始

### 1. 运行全部单元测试与里程碑 A 端到端集成测试（离线可跑）

```bash
go test -v ./...
```

### 2. 使用 FakeModelProvider 跑通 `SMOKE-01` 三组（B0 / B1 / A1）冒烟

```bash
go run ./cmd/smoke --mode=fake
```

### 3. 通过本地 `api.yaml` 运行真实模型（例如 DeepSeek）冒烟

先在仓库根目录的 `api.yaml`（已被 `.gitignore` 忽略，模板见 `api.example.yaml`）中填入你的 `api_key`（或留空并设置环境变量 `DEEPSEEK_API_KEY`），然后执行：

```bash
# 使用 api.yaml 中配置的 deepseek（deepseek-flash）
go run ./cmd/smoke --provider=deepseek

# 或切换为配置中已定义的 deepseek-v4-pro / gemini / openai
go run ./cmd/smoke --provider=deepseek-v4-pro

# 或直接按 api.yaml 的 default_provider 运行
go run ./cmd/smoke --mode=api --config=api.yaml
```

### 4. Gate 1 配对实验

```bash
go run ./cmd/gate1 -preflight
go run ./cmd/gate1 -mode fake
go run ./cmd/gate1 -mode deepseek -max-usd 1
```

预检会检查 8 道正式题的 B0 和 B1 配置。离线实验使用可重放模型响应，真实调用使用 `api.yaml` 中的 DeepSeek 凭证或 `DEEPSEEK_API_KEY`。真实批次按官方高峰费率为每次请求预留费用，取得用量后释放差额，费用判断采用实验清单中的统一单价。

默认将运行结果写入 `tmp/gate1-*`。批次目录包含预检和计价清单、逐运行记录、配置层实验记录和汇总报告。指定 `-out` 可选择新的输出目录。

使用 `go run ./cmd/gate1 -report-from <批次目录>` 可从已归档的逐次记录重算报告。
