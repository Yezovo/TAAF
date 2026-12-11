package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"taaf/memory"
	"taaf/registry"
	"taaf/runtime"
	"taaf/security"
)

type memoryRun struct {
	session   *memorySessionState
	auth      runtime.AuthorityProvider
	audit     security.AuditSink
	store     runtime.CheckpointStore
	deadline  time.Time
	logicalID string
}

type memoryPrimitive struct{ name, action, scopeParam string }

var memoryPrimitives = []memoryPrimitive{
	{"working_read", security.ActionMemoryWorkingRead, "key"},
	{"working_write", security.ActionMemoryWorkingWrite, "key"},
	{"fact_read", security.ActionMemoryPersistentRead, "key"},
	{"fact_query", security.ActionMemoryPersistentRead, ""},
	{"fact_write", security.ActionMemoryPersistentWrite, "key"},
	{"fact_delete", security.ActionMemoryPersistentDel, "key"},
	{"scope_purge", security.ActionMemoryPersistentPurge, ""},
}

func (run memoryRun) registry() (*registry.Registry, []registry.ComponentDescriptor, error) {
	if run.session == nil || run.session.work == nil {
		return nil, nil, nil
	}
	descs := []registry.ComponentDescriptor{}
	handlers := map[string]registry.ToolHandler{}
	for i, primitive := range memoryPrimitives {
		if i >= 2 && run.session.facts == nil {
			break
		}
		props := map[string]any{}
		required := []string{}
		if primitive.scopeParam != "" {
			props["key"] = map[string]any{"type": "string"}
			required = append(required, "key")
		}
		if primitive.name == "working_write" || primitive.name == "fact_write" {
			props["value"] = map[string]any{"type": "object"}
			required = append(required, "value")
		}
		switch primitive.name {
		case "fact_write":
			props["ttl_seconds"] = map[string]any{"type": "integer", "minimum": 1}
			fallthrough
		case "working_write", "fact_delete":
			props["expected_version"] = map[string]any{"type": "integer", "minimum": 0}
		case "fact_query":
			props["prefix"] = map[string]any{"type": "string"}
		}
		id := "sys.mem." + primitive.name
		desc := registry.ComponentDescriptor{
			SchemaVersion: "1.0", ComponentID: id, Version: "1.0.0", Type: registry.ComponentTypeTool, Status: registry.StatusActive,
			Summary: strings.ReplaceAll(primitive.name, "_", " ") + " in the authorized memory scope", Capabilities: []string{"memory." + primitive.name},
			IOContract:       registry.IOContract{InputSchema: map[string]any{"type": "object", "properties": props, "required": required}},
			ResourceProfile:  registry.ResourceProfile{Idempotent: true},
			SecurityManifest: registry.SecurityManifest{RiskLevel: "LOW", ExternalSideEffects: "NONE", PermissionsRequired: []registry.PermissionReq{{Domain: security.DomainMemory, Action: primitive.action, ScopeParam: primitive.scopeParam}}},
		}
		if i >= 4 {
			desc.ResourceProfile.Idempotent = false
			desc.SecurityManifest.ExternalSideEffects = "PERSISTENT_WRITE"
			desc.SecurityManifest.DefaultApprovalRequired = slices.Contains(run.session.cfg.RequireApprovalFor, primitive.action)
		}
		descs = append(descs, desc)
		handlers[desc.Ref()] = func(ctx context.Context, args map[string]any, exec registry.ToolExecutionContext) (registry.ToolOutput, error) {
			return run.invoke(ctx, primitive, args, exec)
		}
	}
	if run.logicalID != "" {
		desc := mainAgentPrimitiveDescriptors()[1]
		// The handler checks the source-specific memory grant. There is no route to task artifacts here.
		desc.SecurityManifest.PermissionsRequired = nil
		descs = append(descs, desc)
		handlers[desc.Ref()] = run.readArtifact(nil)
	}
	reg, err := registry.NewRegistry(descs, handlers)
	return reg, descs, err
}

func (run memoryRun) bind(ctx context.Context, runID string, call runtime.ToolCall, desc registry.ComponentDescriptor, sources []memory.WorkingMemorySourceRef) (*memory.MemoryMutationBinding, error) {
	s := run.session
	if err := run.rejectScopeOverride(ctx, runID, call.Args); err != nil {
		return nil, err
	}
	if s.facts == nil || len(desc.SecurityManifest.PermissionsRequired) != 1 {
		return nil, memory.ErrMemoryUnauthorized
	}
	action := desc.SecurityManifest.PermissionsRequired[0].Action
	key, err := memoryKey(call.Args, action)
	if err != nil {
		return nil, err
	}
	created := s.clock.Now().UTC()
	seq, epoch, _, _, err := s.facts.CurrentStateMeta(ctx, s.scope)
	if err != nil {
		return nil, err
	}
	binding := &memory.MemoryMutationBinding{
		ScopeKey: s.scope.ScopeKey, Action: action, Key: key, InitiatedAtSeq: seq, InitiatedAt: created,
		WorkingSources: sources, OperationID: "memop-" + memory.SHA256([]byte(s.scope.ScopeKey+"\x00"+runID+"\x00"+call.CallID)),
	}
	switch action {
	case security.ActionMemoryPersistentPurge:
		binding.PurgeCutoffSeq = &seq
	case security.ActionMemoryPersistentDel, security.ActionMemoryPersistentWrite:
		binding.ExpectedVersion, err = memoryInteger(call.Args, "expected_version", 0, math.MaxInt64)
		if err != nil {
			return nil, err
		}
	}
	if action == security.ActionMemoryPersistentWrite {
		value, err := memoryValue(call.Args)
		if err != nil {
			return nil, err
		}
		binding.ContentSHA256, err = memory.CanonicalJSONSHA256(value)
		if err != nil {
			return nil, err
		}
		binding.ExpectedEpoch = &epoch
		ttl, err := memoryInteger(call.Args, "ttl_seconds", 1, int64(math.MaxInt64/time.Second))
		if err != nil {
			return nil, err
		}
		if ttl != nil {
			expires := created.Add(time.Duration(*ttl) * time.Second)
			if expires.Year() > 9999 {
				return nil, memory.ErrTTLExpired
			}
			binding.ExpiresAt = &expires
		}
	}
	return binding, nil
}

func memoryKey(args map[string]any, action string) (string, error) {
	if action == security.ActionMemoryPersistentPurge {
		return "", nil
	}
	raw, _ := args["key"].(string)
	key, ok := security.NormalizeMemoryKey(raw)
	if !ok {
		return "", memory.ErrInvalidScope
	}
	return key, nil
}

func memoryInteger(args map[string]any, key string, lower, upper int64) (*int64, error) {
	raw, ok := args[key]
	if !ok {
		return nil, nil
	}
	data, err := json.Marshal(raw)
	if err != nil {
		return nil, err
	}
	var n int64
	if json.Unmarshal(data, &n) != nil || string(data) == "null" || n < lower || n > upper {
		return nil, fmt.Errorf("MEM_INVALID_INTEGER: %s", key)
	}
	return &n, nil
}

func memoryValue(args map[string]any) (map[string]any, error) {
	value, ok := args["value"].(map[string]any)
	if !ok || len(value) == 0 {
		return nil, fmt.Errorf("MEM_STRUCTURED_VALUE_REQUIRED")
	}
	for _, name := range []string{"messages", "conversation", "chat_history", "raw_tool_output"} {
		if _, exists := value[name]; exists {
			return nil, fmt.Errorf("MEM_UNSTRUCTURED_HISTORY_DENIED")
		}
	}
	return value, nil
}

func (run memoryRun) mutate(ctx context.Context, primitive memoryPrimitive, args map[string]any, exec registry.ToolExecutionContext) (registry.ToolOutput, error) {
	s := run.session
	binding := runtime.BoundMemoryMutationFromContext(ctx)
	if binding == nil || binding.ScopeKey != s.scope.ScopeKey || binding.Action != primitive.action {
		return registry.ToolOutput{}, memory.ErrBindingMismatch
	}
	key, err := memoryKey(args, primitive.action)
	if err != nil {
		return registry.ToolOutput{}, err
	}
	if key != binding.Key {
		return registry.ToolOutput{}, memory.ErrBindingMismatch
	}
	var value map[string]any
	if primitive.action == security.ActionMemoryPersistentWrite {
		value, err = memoryValue(args)
		if err != nil {
			return registry.ToolOutput{}, err
		}
		actual, err := memory.CanonicalJSONSHA256(value)
		if err != nil || actual != binding.ContentSHA256 {
			return registry.ToolOutput{}, memory.ErrBindingMismatch
		}
	}
	if !security.IsDurableAuditSink(run.audit) {
		return registry.ToolOutput{}, fmt.Errorf("MEM_DURABLE_AUDIT_REQUIRED")
	}
	digest := binding.BindingDigest()
	s.disk.Add(1)
	previous, pending, found, err := s.facts.InspectOperation(ctx, s.scope, binding.OperationID)
	if err != nil {
		return registry.ToolOutput{}, err
	}
	if found {
		switch {
		case pending != nil:
			if pending.BindingDigest != digest {
				return registry.ToolOutput{}, memory.ErrBindingMismatch
			}
			return registry.ToolOutput{}, memory.ErrMutationUncertain
		case previous.BindingDigest != digest:
			return registry.ToolOutput{}, memory.ErrBindingMismatch
		case previous.Committed:
			previous.Deduplicated = true
			return mutationOutput(previous), nil
		default:
			return registry.ToolOutput{}, memory.ErrOperationAborted
		}
	}
	guard := buildAtomicCommitGuard(run.auth, run.store, exec, primitive.action, key, run.deadline)
	eventID := "memintent-" + memory.SHA256([]byte(binding.OperationID+"\x00"+digest))
	if err := run.audit.Append(ctx, security.AuditEvent{EventID: eventID, RunID: exec.RunID, Timestamp: s.clock.Now(), Category: "MEMORY", Action: "MEM_MUTATION_INTENT", Decision: "PENDING", Details: map[string]any{"trace_id": s.trace, "operation_id": binding.OperationID, "binding_digest": digest, "memory_action": primitive.action}}); err != nil {
		return registry.ToolOutput{}, err
	}
	pendingRecord := memory.PendingMutationRecord{OperationID: binding.OperationID, BindingDigest: digest, PayloadDigest: binding.PayloadBinding().PayloadDigest(), Action: primitive.action, Key: key, RunID: exec.RunID, TraceID: s.trace, AuditEventID: eventID, InitiatedAtSeq: binding.InitiatedAtSeq, CreatedAt: binding.InitiatedAt, ExpiresAt: binding.ExpiresAt, FencingToken: exec.FencingToken}
	if binding.PurgeCutoffSeq != nil {
		pendingRecord.CutoffSeq = *binding.PurgeCutoffSeq
	}
	token, err := s.facts.BeginPendingMutation(ctx, s.scope, pendingRecord, guard)
	if err != nil {
		if errors.Is(err, memory.ErrOperationCommitted) {
			committed, _, _, inspectErr := s.facts.InspectOperation(ctx, s.scope, binding.OperationID)
			if inspectErr != nil {
				return registry.ToolOutput{}, inspectErr
			}
			if committed.Committed && committed.BindingDigest == digest {
				committed.Deduplicated = true
				return mutationOutput(committed), nil
			}
		}
		return registry.ToolOutput{}, err
	}
	var outcome memory.MutationOutcome
	switch primitive.action {
	case security.ActionMemoryPersistentWrite:
		trace, taint := runtime.ToolMemorySource(ctx)
		outcome, err = s.facts.WriteFact(ctx, memory.FactWriteRequest{Scope: s.scope, OperationID: token.OperationID, BindingDigest: digest, ExecutionToken: token.ExecutionToken, Key: key, Value: value, ExpectedVersion: binding.ExpectedVersion, ExpectedEpoch: binding.ExpectedEpoch, InitiatedAtSeq: binding.InitiatedAtSeq, EffectiveExpiresAt: binding.ExpiresAt, CommitGuard: guard, SourceTaskID: s.taskID, SourceRunID: exec.RunID, SourceTraceID: trace, SourceTaint: taint})
	case security.ActionMemoryPersistentDel:
		outcome, err = s.facts.DeleteFact(ctx, memory.FactDeleteRequest{Scope: s.scope, OperationID: token.OperationID, BindingDigest: digest, ExecutionToken: token.ExecutionToken, Key: key, ExpectedVersion: binding.ExpectedVersion, InitiatedAtSeq: binding.InitiatedAtSeq, CommitGuard: guard})
	case security.ActionMemoryPersistentPurge:
		outcome, err = s.facts.PurgeScope(ctx, memory.ScopePurgeRequest{Scope: s.scope, OperationID: token.OperationID, BindingDigest: digest, ExecutionToken: token.ExecutionToken, CutoffSeq: pendingRecord.CutoffSeq, CommitGuard: guard})
	}
	if err != nil && !outcome.Committed {
		auditErr := s.writeAudit(run.audit, exec.RunID)(ctx, "MEM_MUTATION_BLOCKED", "DENY", map[string]any{
			"operation_id": binding.OperationID, "intent_audit_event_id": eventID, "error": err.Error(),
		})
		return registry.ToolOutput{}, errors.Join(err, auditErr)
	}
	if outcome.Committed && !outcome.Deduplicated {
		s.writes.Add(1)
		s.persistedWrites.Add(1)
	}
	output := mutationOutput(outcome)
	if auditErr := s.writeAudit(run.audit, exec.RunID)(ctx, "MEM_MUTATION_COMMITTED", "ALLOW", map[string]any{
		"operation_id": binding.OperationID, "intent_audit_event_id": eventID, "memory_action": primitive.action,
	}); auditErr != nil {
		output.Data["audit_status"] = "MEM_POST_COMMIT_AUDIT_UNAVAILABLE"
	}
	return output, nil
}

func mutationOutput(out memory.MutationOutcome) registry.ToolOutput {
	return registry.ToolOutput{Data: map[string]any{"operation_id": out.OperationID, "committed": out.Committed, "deduplicated": out.Deduplicated, "mutation_seq": out.MutationSeq, "affected_count": len(out.DeletedKeys)}}
}

func (run memoryRun) invoke(ctx context.Context, primitive memoryPrimitive, args map[string]any, exec registry.ToolExecutionContext) (registry.ToolOutput, error) {
	s := run.session
	if err := run.rejectScopeOverride(ctx, exec.RunID, args); err != nil {
		return registry.ToolOutput{}, err
	}
	switch primitive.name {
	case "fact_write", "fact_delete", "scope_purge":
		return run.mutate(ctx, primitive, args, exec)
	case "working_read", "working_write":
		key, err := memoryKey(args, primitive.action)
		if err != nil {
			return registry.ToolOutput{}, err
		}
		var out registry.ToolOutput
		err = withMemoryAuthority(ctx, run.auth, exec.RunID, func(chain security.AuthorityChain) error {
			if !allowMemory(chain, primitive.action, key) {
				if e := s.readAudit(run.audit, exec.RunID)(ctx, []string{key}, security.TaintState{}, false, "MEM_AUTHORIZATION_DENIED"); e != nil {
					return e
				}
				return memory.ErrMemoryUnauthorized
			}
			if primitive.name == "working_write" {
				value, e := memoryValue(args)
				if e != nil {
					return e
				}
				version, e := memoryInteger(args, "expected_version", 0, math.MaxInt64)
				if e != nil {
					return e
				}
				_, taint := runtime.ToolMemorySource(ctx)
				if e = s.writeAudit(run.audit, exec.RunID)(ctx, "MEM_WORKING_WRITE", "ALLOW", nil); e != nil {
					return e
				}
				entry, e := s.work.Write(s.root, key, value, version, taint)
				if e != nil {
					return e
				}
				s.writes.Add(1)
				out.Data = map[string]any{"key": entry.Key, "version": entry.Version}
				out.WorkingMemoryIngresses = []registry.WorkingMemoryIngressRef{asToolIngress(s.work.Ingress(entry, "working_write"))}
				return nil
			}
			entry, found, e := s.work.Read(s.root, key)
			if e != nil {
				return e
			}
			if e = s.readAudit(run.audit, exec.RunID)(ctx, []string{key}, entry.SourceTaint, true, "WORKING_READ"); e != nil {
				return e
			}
			out.Data = map[string]any{"found": found}
			if found {
				s.reads.Add(1)
				out.MemoryPayload = true
				out.Data = map[string]any{"found": true, "key": entry.Key, "value": entry.Value, "version": entry.Version}
				encoded, err := json.Marshal(entry.Value)
				if err != nil {
					return err
				}
				if len(encoded) > s.cfg.OffloadThresholdBytes {
					id, err := s.work.PutWorkingArtifact(s.root, entry, encoded)
					if err != nil {
						return err
					}
					delete(out.Data, "value")
					out.Data["artifact_id"] = id
				} else {
					out.WorkingMemoryIngresses = []registry.WorkingMemoryIngressRef{asToolIngress(s.work.Ingress(entry, "working_read"))}
				}
				runtime.RecordToolMemoryTaint(ctx, entry.SourceTaint)
			}
			return nil
		})
		if err != nil {
			return registry.ToolOutput{}, err
		}
		return out, nil
	case "fact_read", "fact_query":
		guard, audit := s.readGuard(run.auth, exec.RunID), s.readAudit(run.audit, exec.RunID)
		if primitive.name == "fact_read" {
			key, err := memoryKey(args, primitive.action)
			if err != nil {
				return registry.ToolOutput{}, err
			}
			s.disk.Add(1)
			snapshot, found, err := s.facts.ReadFactWithProof(ctx, memory.FactReadRequest{Scope: s.scope, Key: key, ReadGuard: guard, AuditRead: audit})
			if err != nil {
				return registry.ToolOutput{}, err
			}
			if !found {
				return registry.ToolOutput{Data: map[string]any{"found": false}}, nil
			}
			s.reads.Add(1)
			runtime.RecordToolMemoryTaint(ctx, snapshot.Fact.SourceTaint)
			payload, err := run.factPayload(ctx, exec.RunID, snapshot)
			if err != nil {
				return registry.ToolOutput{}, err
			}
			payload["found"] = true
			return registry.ToolOutput{MemoryPayload: true, Data: payload}, nil
		}
		prefix, _ := args["prefix"].(string)
		s.disk.Add(1)
		snapshots, _, err := s.facts.QueryFactsWithProof(ctx, memory.FactQueryRequest{Scope: s.scope, KeyPrefix: prefix, Limit: 64, ReadGuard: guard, AuditRead: audit})
		if err != nil {
			return registry.ToolOutput{}, err
		}
		s.reads.Add(int64(len(snapshots)))
		facts := make([]any, 0, len(snapshots))
		for _, snapshot := range snapshots {
			runtime.RecordToolMemoryTaint(ctx, snapshot.Fact.SourceTaint)
			payload, err := run.factPayload(ctx, exec.RunID, snapshot)
			if err != nil {
				return registry.ToolOutput{}, err
			}
			facts = append(facts, payload)
		}
		return registry.ToolOutput{MemoryPayload: true, Data: map[string]any{"facts": facts}}, nil
	default:
		return registry.ToolOutput{}, memory.ErrMemoryUnauthorized
	}
}

func (run memoryRun) factPayload(ctx context.Context, runID string, snapshot memory.FactReadSnapshot) (map[string]any, error) {
	fact := snapshot.Fact
	payload := map[string]any{"key": fact.Key, "version": fact.Version}
	encoded, err := json.Marshal(fact.Value)
	if err != nil {
		return nil, err
	}
	if len(encoded) <= run.session.cfg.OffloadThresholdBytes {
		payload["value"] = fact.Value
		return payload, nil
	}
	id, err := run.putFactArtifact(ctx, runID, snapshot, encoded)
	if err != nil {
		return nil, err
	}
	payload["artifact_id"] = id
	return payload, nil
}

func (run memoryRun) putFactArtifact(ctx context.Context, runID string, snapshot memory.FactReadSnapshot, content []byte) (string, error) {
	s := run.session
	if s.artifacts == nil {
		return "", memory.ErrArtifactStale
	}
	fact := snapshot.Fact
	s.disk.Add(1)
	record, err := s.artifacts.PutMemoryArtifact(ctx, memory.MemoryArtifactPutRequest{
		Scope: s.scope, LogicalSubtaskID: run.logicalID, RunID: runID, Content: content,
		ReadGuard: s.readGuard(run.auth, runID),
		Sources: []memory.MemoryArtifactSource{{Key: fact.Key, Version: fact.Version, ScopeEpoch: fact.ScopeEpoch,
			ContentSHA256: fact.ContentSHA256, BoundReadRevocationSeq: snapshot.ReadRevocationSeq}},
	})
	return record.ArtifactID, err
}

func (s *memorySessionState) writeAudit(audit security.AuditSink, runID string) func(context.Context, string, string, map[string]any) error {
	return func(ctx context.Context, action, decision string, details map[string]any) error {
		if audit == nil {
			return fmt.Errorf("MEM_AUDIT_UNAVAILABLE")
		}
		if details == nil {
			details = map[string]any{}
		}
		details["trace_id"] = s.trace
		return audit.Append(ctx, security.AuditEvent{RunID: runID, Timestamp: s.clock.Now(), Category: "MEMORY", Action: action, Decision: decision, Details: details})
	}
}

func asToolIngress(ingress memory.WorkingMemoryIngress) registry.WorkingMemoryIngressRef {
	return registry.WorkingMemoryIngressRef{Channel: ingress.Channel, WorkingKey: ingress.WorkingKey, WorkingVersion: ingress.WorkingVersion, ContentSHA256: ingress.ContentSHA256, ProcessNonce: ingress.ProcessNonce, PlaintextLiterals: ingress.PlaintextLiterals}
}

func (run memoryRun) readArtifact(fallback registry.ToolHandler) registry.ToolHandler {
	return func(ctx context.Context, args map[string]any, exec registry.ToolExecutionContext) (registry.ToolOutput, error) {
		s := run.session
		id, _ := args["artifact_id"].(string)
		if s == nil || (!strings.HasPrefix(id, "wmart-") && !strings.HasPrefix(id, "memart-")) {
			if fallback == nil {
				return registry.ToolOutput{}, memory.ErrMemoryUnauthorized
			}
			return fallback(ctx, args, exec)
		}
		if err := run.rejectScopeOverride(ctx, exec.RunID, args); err != nil {
			return registry.ToolOutput{}, err
		}
		var data []byte
		var taint security.TaintState
		var refs []registry.WorkingMemoryIngressRef
		var err error
		if strings.HasPrefix(id, "wmart-") && s.work != nil {
			err = withMemoryAuthority(ctx, run.auth, exec.RunID, func(chain security.AuthorityChain) error {
				var ingress memory.WorkingMemoryIngress
				var readErr error
				data, ingress, taint, readErr = s.work.ReadWorkingArtifact(s.root, id, func(key string) bool { return allowMemory(chain, security.ActionMemoryWorkingRead, key) })
				if readErr != nil {
					return readErr
				}
				if e := s.readAudit(run.audit, exec.RunID)(ctx, []string{ingress.WorkingKey}, taint, true, "WORKING_ARTIFACT_READ"); e != nil {
					return e
				}
				refs = []registry.WorkingMemoryIngressRef{asToolIngress(ingress)}
				return nil
			})
		} else if strings.HasPrefix(id, "memart-") && s.artifacts != nil {
			var rec memory.MemoryArtifactRecord
			s.disk.Add(1)
			data, rec, err = s.artifacts.ReadMemoryArtifact(ctx, memory.MemoryArtifactReadRequest{Scope: s.scope, ArtifactID: id, ReadGuard: s.readGuard(run.auth, exec.RunID), AuditRead: s.readAudit(run.audit, exec.RunID)})
			taint = rec.SourceTaint
		} else {
			err = memory.ErrMemoryUnauthorized
		}
		if err != nil {
			return registry.ToolOutput{}, err
		}
		if err := ctx.Err(); err != nil {
			return registry.ToolOutput{}, err
		}
		s.reads.Add(1)
		runtime.RecordToolMemoryTaint(ctx, taint)
		return registry.ToolOutput{MemoryPayload: true, Data: map[string]any{"artifact_id": id, "content": string(data), "sha256": memory.SHA256(data), "trust_level": runtime.TrustUntrustedData}, WorkingMemoryIngresses: refs}, nil
	}
}

func (run memoryRun) rejectScopeOverride(ctx context.Context, runID string, args map[string]any) error {
	for _, field := range []string{"scope", "scope_key", "principal_id", "workspace", "workspace_dir", "root_run_id"} {
		if _, supplied := args[field]; supplied {
			auditErr := run.session.writeAudit(run.audit, runID)(ctx, "MEM_SCOPE_OVERRIDE_REJECTED", "DENY", nil)
			return errors.Join(memory.ErrInvalidScope, auditErr)
		}
	}
	return nil
}

func (run memoryRun) verifyResolution(ctx context.Context, verification runtime.MemorySideEffectVerification) error {
	s := run.session
	binding := verification.Intent.MemoryBinding
	if s.facts == nil || binding == nil || binding.ScopeKey != s.scope.ScopeKey {
		return memory.ErrMemoryUnauthorized
	}
	outcome := verification.Resolution.Outcome
	aborting := outcome == runtime.SideEffectAborted || outcome == runtime.SideEffectConfirmedNotExecutedFenced
	digest := binding.BindingDigest()
	operation, _, found, err := s.facts.InspectOperation(ctx, s.scope, binding.OperationID)
	if err != nil {
		return err
	}
	if found {
		if operation.BindingDigest == digest && ((operation.Committed && outcome == runtime.SideEffectConfirmedExecuted) || (operation.Aborted && aborting)) {
			return nil
		}
		return memory.ErrConfirmUnverified
	}
	if !aborting || verification.Intent.FencingToken <= 0 || verification.RecoveryToken <= verification.Intent.FencingToken {
		return memory.ErrConfirmUnverified
	}
	if run.store == nil || !security.IsDurableAuditSink(run.audit) {
		return memory.ErrMemoryUnauthorized
	}
	// The new monotonic checkpoint token permanently fences the original. The
	// fact store checks absence again under the same lock used for registration.
	_, err = s.facts.ResolvePendingMutation(ctx, s.scope, memory.PendingMutationResolution{
		Kind: memory.ResolutionAbortUnregistered, OperationID: binding.OperationID,
		BindingDigest: digest, PayloadDigest: binding.PayloadBinding().PayloadDigest(),
		VerifiedBy: "checkpoint-fence",
		VerifyFenceDeadFn: func(ctx context.Context) error {
			latest, exists, err := run.store.LoadLatest(ctx, verification.RunID)
			if err != nil {
				return err
			}
			if !exists || latest.Lease == nil || latest.Lease.FencingToken != verification.RecoveryToken ||
				latest.PendingIntent == nil || latest.PendingIntent.IntentID != verification.Intent.IntentID ||
				latest.PendingIntent.FencingToken != verification.Intent.FencingToken ||
				latest.PendingIntent.MemoryBinding == nil || latest.PendingIntent.MemoryBinding.BindingDigest() != digest {
				return memory.ErrConfirmUnverified
			}
			return nil
		},
		AuditResolveFn: func(ctx context.Context, _ memory.MutationOutcome) error {
			return s.writeAudit(run.audit, verification.RunID)(ctx, "MEM_MUTATION_RESOLVED", "ALLOW", map[string]any{
				"operation_id": binding.OperationID, "resolution": memory.ResolutionAbortUnregistered,
				"verified_by": verification.Resolution.VerifiedBy, "intent_id": verification.Intent.IntentID,
				"original_token": verification.Intent.FencingToken, "recovery_token": verification.RecoveryToken,
			})
		},
	})
	return err
}
