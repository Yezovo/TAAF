# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this repository is

TAAF (Task-Adaptive Agent Framework) is a Go framework that assembles a per-task agent instance from human-reviewed components. LLMs propose capability needs, tool picks, and delegation intent; deterministic Go code adjudicates dependencies, permissions, budgets, and dispatch. It is validated gate-by-gate with paired experiments against frozen baselines.

- **Gate 1 (dynamic tool selection)** is complete and signed off: fake-provider regression batches plus real-model paired experiments (B0/B1/A1) documented in `docs/v0.1.6/`.
- **Gate 2 (full MVP)** — `G2-Sec` (security kernel), `G2-Orch` (main-agent orchestration), and `G2-Mem` (adaptive memory) are implemented and signed off.
- **`G2-Eval`** (SQLite persistence backend + HYP-03/HYP-04 ablation harness) and **Gate 2 (v0.1 full MVP)** passed final sign-off on 2026-12-12. Both online ablation hypotheses achieved 5a `SUPPORT_CONTINUE` under independent sealed replay on official DeepSeek Flash (`HYP-03` R1: 10/12 valid pairs, -82.35% weighted exposure, 0 false denials/approval delta; `HYP-04` R3: 42/42 pass, -71.43% non-persistent storage ops, -100% disk delta, main-control cost -8.46%, latency -10.22%). Archived sign-off evidence lives under `docs/gate2/g2-eval/evidence/`. See `docs/project-progress.md`, `docs/gate2/g2-eval/checklist.md`, and `online-run-plan.md`.

`docs/project-progress.md` is the authoritative status/decision log. Each gate/subsystem has `spec.md` (requirements + acceptance criteria), `plan.md`, `task.md`, and `checklist.md` under `docs/`. Read the relevant spec and checklist before changing subsystem behavior, and update the checklist when completing acceptance work. Docs are in Chinese; code and comments are in English.

Module `taaf` is **Go 1.22, standard library only, zero third-party Go dependencies**. Persistence and cross-process coordination use local files and OS file locks.

## Commands

```bash
go build ./...
go vet ./...
go test -count=1 ./...              # full repository
go test -race -count=1 ./...        # required for concurrency/suspension/recovery changes

# Single package / single acceptance test (test names embed spec AC IDs)
go test ./runtime -run TestG2Sec_AC5 -v
go test ./orchestrator -run TestG2Orch_AC9 -count=1
go test ./memory -run TestFactStore -v

# Root module must compile CGO-free on all four targets (no third-party deps)
CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build ./...
CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 go build ./...
CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build ./...

# Nested eval module (own go.mod; root `go test ./...` does not traverse it)
cd eval
go vet ./...
go test -race -count=1 ./...
go run ./cmd/g2eval --preflight
go run ./cmd/g2eval --mode fake --hyp all --repeats 3 --out ../tmp/g2-eval-offline-smoke
go run ./cmd/g2eval --report-from ../tmp/g2-eval-offline-smoke
```

Gate 1 smoke and experiment entrypoints:

```bash
go run ./cmd/smoke --mode=fake                 # SMOKE-01 B0/B1/A1 offline (FakeModelProvider)
go run ./cmd/smoke --provider=deepseek         # real model via api.yaml / DEEPSEEK_API_KEY

go run ./cmd/gate1 -preflight                  # validate all B0/B1 configs, zero API calls
go run ./cmd/gate1 -mode fake                  # 72-run paired batch, writes tmp/gate1-*
go run ./cmd/gate1 -mode fake -suite holdout -groups B0,B1,A1-single -repeats 3 -out tmp/my-batch
go run ./cmd/gate1 -report-from <batch-dir>    # recompute report offline, zero API calls
go run ./cmd/gate1 -recall-check               # offline recall@K coverage check, exits
```

- Real `gate1` runs require `api.yaml` (copy `api.example.yaml`; it is gitignored), the official DeepSeek endpoint, and `-max-usd` > 0 and ≤ 1.
- Batch outputs go to `tmp/` (gitignored). `-report-from` must reproduce the same metrics from recorded JSONL without any model calls.

## Architecture

### Layering (no import cycles)

```
cmd/ + bench/          experiment entrypoints, fixtures, evaluators, parity checks
   orchestrator/       Main Agent + deterministic orchestration kernel (G2-Orch)
      runtime/         agent loop, PEP, checkpoints, recovery, budget guard, providers
         assembly/     LLM tool pick + deterministic resolver
         security/     policy engine, taint, audit chain, metrics
         memory/       working/persistent business memory (G2-Mem)
            registry/  versioned component descriptors + immutable snapshot
```

`runtime` imports `memory`, `registry`, `security`; `assembly` imports `memory`, `registry`, `runtime`; `orchestrator` imports all of them.

### Gate 1 path (`cmd/smoke`, `cmd/gate1`, `bench/`)

- `bench/fixtures.BuildGate1Registry()` builds the frozen 30-tool registry; its snapshot ID is `reg-b8218308dfcd9b95`. `BuildSmoke01Registry()` is the smaller smoke set.
- Groups: **B0** = all environment/authorization-permitted tools; **B1** = frozen expert mapping in `bench/manifests/b1.json` (hash/mtime constants in `b1.go`); **A1** = dynamic assembly. A1 variants (`A1`, `A1-fix`, `A1-fix-low`, `A1-single`, `A1-single-low`) map to `assembly.AssemblerOptions` via `bench/experiment.VariantOptions`.
- Flow: `assembly.NewAssembler(reg, provider, envCaps, topK).Assemble(...)` returns `AgentSpec` + `EffectivePolicy` + `AssemblyDecisionTrace` (on success and rejection alike); then `runtime.NewHeadlessRuntime(...).ValidateSpec` and `RunWithTiming`.
- Production `registry/`, `assembly/`, `runtime/` must never reference test answers or the offline `feasibility_scope` attribution — that logic lives only in `bench/`.

### Gate 2 path (`orchestrator/`)

- Entry: `orchestrator.NewOrchestrator(businessReg, mainProvider, OrchestratorConfig)` → `RunTask` (`OrchestrationRequest`); continue with `ContinueSession(sessionID)`.
- The Main Agent runs on a separate orchestration-primitive registry (`sys.orch.dispatch_subagent`, `sys.orch.read_artifact`, `sys.runtime.report_under_provisioned`, `sys.mem.working_read/write`, `sys.mem.fact_read/write/delete`, `sys.mem.scope_purge`), physically isolated from the frozen business tool pool.
- Routing: `AUTO` (L0 direct reply or L2 dispatch), `FORCE_L0`, `FORCE_L2`. L0 must make zero assembly calls/tokens; forced-L2 direct answers are rejected as path violations, and assembly failures never silently degrade to L0.
- L2: each logical subtask goes through `assembly` → `security.PolicyEngine.DeriveInitial` → `runtime.NewManagedInstance`/`RunManaged` with a `SecurityKernelConfig`. Subtask states live in `orchestrator/types.go`.
- Suspension coordination: `SubmitSubtaskApproval`, `DriveExpiredApprovals` (unattended approval timeout), `ResumeSuspendedSubtask`, `ResumeSubtaskAfterSideEffectVerification`, `RecordSubtaskSideEffectVerificationOnly`, `CancelSession`. Suspended branches release execution slots but retain shared-write reservations and budget.
- Resources: bounded parallel slots (`SlotPool`), canonical write-target reservations (`WriteReservationTable`, queue vs reject), isolated-copy serial merge (`MergeSerial`, single-file atomic replace only), and the four-bucket `BudgetLedger` (main settled / main in-flight / settled subtasks / active subtask reservations).
- Subtasks return context-isolated `SubtaskStructuredResult` with taint propagation; reassembly on `UNDER_PROVISIONED` is capped at once per logical subtask and driven by kernel-recorded executed tools + verified artifacts, not model self-reports.

### Security and state (`security/`, `runtime/`)

- Every tool call passes through the PEP (`runtime/pep.go`) before dispatch: instance state/deadline → quota/budget → permissions and argument scope (filesystem path canonicalization blocks `../`, absolute paths, volume prefixes, null bytes; network/external allowlists) → approval and taint rules → atomic commit (deduct 1 quota + audit + dispatch). Default deny; any rejection executes 0 times and deducts 0.
- Authority is a three-way intersection: parent delegatable ∩ user grant ∩ system ceiling (`security.AuthorityChain`). Initial derivation rejects with provenance when selected tools need more (`SEC_INSUFFICIENT_AUTHORITY`) and never issues approval tickets to fill gaps; resume only tightens (`TightenOnResume`) and bumps `PolicyVersion`. `ContentDigest` is deterministic and excludes version/timestamps.
- Approvals: ticket issuance, single atomic consumption, latest-authority/deadline revalidation, timeout = deny by default, optional hard-abort rules. Gate 1 compatibility mode hard-denies all approval-required calls.
- Checkpoints (`runtime/checkpoint_store.go`): `FileCheckpointStore` uses an immutable per-sequence snapshot plus single authoritative `head.json`, monotonic sequence, recovery lease, and fencing tokens. Non-idempotent external writes persist a `PendingSideEffectIntent` before the handler is visible; recovery surfaces `UNCERTAIN_SIDE_EFFECT` and never auto-replays. Audit is append-only JSONL with a hash chain (`security/audit.go`).
- Budget: `runtime.ModelBudgetGuard` reserves a conservative pre-call upper bound (input + clamped output), fails closed when it cannot bound the call, and settles in three states (`NOT_INVOKED` / known usage / unknown usage charged conservatively). Tool quota is tied to the PEP dispatch commit point.
- Business memory (`memory/`): modes `NONE` / `WORKING` / `PERSISTENT` chosen by `memory.MatchMemoryMode` (policies `ADAPTIVE`, `EXPLICIT`, `FIXED_PERSISTENT` for the A3 control). Working memory is root-task-scoped and never checkpointed; persistent facts use `LocalFileFactStore` — per-(principal, canonical workspace) scope, immutable snapshot + `head.json`, two-phase pending mutations with execution tokens, TTL/revocation/purge barriers, and persistent-fact-sourced artifacts (`memart-*`).

### Invariants and conventions

- **Fail closed.** Missing authority, integrity/hash mismatch, audit-write failure, unknown tool, unsupported platform, or unreliable token estimate must block the action: 0 executions, 0 quota deduction, AUDIT on denial.
- **Determinism.** Same snapshot + scripted model output + authority + budget must replay identically. Hash canonical JSON with SHA-256; never put timestamps/random IDs in content digests. Use the injected `runtime.Clock` (`RealClock` / `FakeClock` with `Advance`) instead of `time.Now()` in runtime/orchestration logic.
- **Frozen baselines.** Do not change Gate 1 tool descriptors or `bench/manifests/b1.json` content: tests assert snapshot `reg-b8218308dfcd9b95` and B1 hash `38cfaa3ac4b0b82eff45953d07584936f87cb9c331a5e22bd2fa3f0ae1bbc4c1`. `ComponentDescriptor` changes alter the snapshot hash; execution metadata (`registry.HandlerBinding`, scoped-writer flags) is deliberately excluded from hashing. Adding fields to descriptors used by frozen fixtures requires updating hash expectations.
- **Lock ordering.** `ManagedInstance.mu → ApprovalCoordinator.mu → PEP.mu → CheckpointStore.mu → AuditSink.mu`. Persistent fact store: L3 scope lock → L4 authority → L5 checkpoint run/parent-cancel lock → L6 audit. Violations deadlock under `-race` concurrency tests.
- **Platform variants.** File locks (`filelock_*.go`) and scoped filesystem access (`scoped_fs_*.go`) are build-tagged per OS; unsupported platforms fail closed. Windows supports `LockFileEx`; Linux uses `Flock`/`openat`. Some symlink tests skip on unprivileged Windows.
- **Zero dependencies.** Do not add `require` entries to the root `go.mod`. All third-party code (currently only `modernc.org/sqlite` for G2-Eval) must live inside the nested `eval/` module (`module taaf/eval`, `replace taaf => ..`) so the default root path stays dependency-free and CGO-free. Verify with `go list -m all` (root prints only `taaf`) and the non-standard dependency filter.
- **Model providers** implement `runtime.ModelProvider` (`ModelID`, `Capabilities`, `PriceSheet`, `Invoke`). Providers used under a budget guard should also implement `ProviderTokenBounder`; otherwise calls fail closed when the guard cannot bound input. `api.yaml` is parsed by a zero-dependency local YAML subset loader (`runtime/config.go`).

### Tests

Tests are organized by subsystem and acceptance criterion, not by file under test: `runtime/g2_sec_test.go`, `runtime/g2_orch_runtime_test.go`, `orchestrator/g2_orch_test.go`, `orchestrator/g2_mem_test.go`, `orchestrator/g2_mem_recovery_test.go`, `memory/fact_store_test.go`, etc. Names embed IDs (`TestG2Sec_AC5_...`, `TestG2Orch_AC9_...`, `TestG2Mem_...`).

- Use `runtime.NewFakeModelProvider` with scripted `ModelResponse` sequences, `runtime.NewFakeClock`, `t.TempDir()`, and `runtime.RuntimeFaultHooks` for crash-window injection.
- Use in-memory stores for fast unit checks and `NewFileCheckpointStore` / `NewFileAuditSink` / `NewLocalFileFactStore` for durability, restart, lease/fencing, and cross-process tests (some tests re-exec the test binary as a helper process).
- When adding or changing behavior, map the test to the relevant spec AC in `docs/gate2/<subsys>/spec.md` and update that subsystem's `checklist.md`.
