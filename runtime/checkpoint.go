package runtime

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"taaf/security"
)

// Sentinel errors for checkpoint persistence, integrity, lease ownership, and fencing (G2-Sec F7, G2-Orch F6/F8).
var (
	ErrCheckpointNotFound      = errors.New("CKPT_NOT_FOUND")
	ErrCheckpointIntegrity     = errors.New("CKPT_INTEGRITY_FAILED")
	ErrCheckpointSuperseded    = errors.New("CKPT_SUPERSEDED")
	ErrLeaseConflict           = errors.New("CKPT_LEASE_CONFLICT")
	ErrStaleFenceToken         = errors.New("CKPT_STALE_FENCE")
	ErrParentCancelled         = errors.New("CKPT_PARENT_CANCELLED")
	ErrResumeForbidden         = errors.New("CKPT_RESUME_FORBIDDEN")
	ErrAuditOnlyWriteViolation = errors.New("CKPT_AUDIT_ONLY_WRITE_VIOLATION")
)

// ComputeCheckpointEnvelopeDigest deterministically computes SHA-256 over the canonical checkpoint
// payload, excluding the volatile Superseded view flag and EnvelopeDigest itself.
func ComputeCheckpointEnvelopeDigest(ckpt Checkpoint) (string, error) {
	copyCkpt := cloneCheckpoint(ckpt)
	copyCkpt.EnvelopeDigest = ""
	copyCkpt.Superseded = false
	b, err := json.Marshal(copyCkpt)
	if err != nil {
		return "", fmt.Errorf("marshal checkpoint envelope: %w", err)
	}
	sum := sha256.Sum256(b)
	return "ckpt-" + hex.EncodeToString(sum[:16]), nil
}

// VerifyCheckpointIntegrity validates both the full envelope digest and the embedded policy content digest.
func VerifyCheckpointIntegrity(ckpt Checkpoint) error {
	if ckpt.EnvelopeDigest == "" {
		return fmt.Errorf("%w: missing envelope_digest", ErrCheckpointIntegrity)
	}
	expectedEnv, err := ComputeCheckpointEnvelopeDigest(ckpt)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrCheckpointIntegrity, err)
	}
	if ckpt.EnvelopeDigest != expectedEnv {
		return fmt.Errorf("%w: envelope digest mismatch", ErrCheckpointIntegrity)
	}
	expectedPolicy := security.ComputePolicyContentDigest(ckpt.Policy)
	if ckpt.PolicyDigest == "" || ckpt.PolicyDigest != expectedPolicy {
		return fmt.Errorf("%w: policy digest mismatch", ErrCheckpointIntegrity)
	}
	if ckpt.Policy.ContentDigest != "" && ckpt.Policy.ContentDigest != expectedPolicy {
		return fmt.Errorf("%w: embedded policy content_digest mismatch", ErrCheckpointIntegrity)
	}
	return nil
}

func prepareCheckpointForSave(ckpt Checkpoint) (Checkpoint, error) {
	out := cloneCheckpoint(ckpt)
	if out.SchemaVersion == "" {
		out.SchemaVersion = "0.2"
	}
	out.Superseded = false
	polDigest := security.ComputePolicyContentDigest(out.Policy)
	out.Policy.ContentDigest = polDigest
	out.PolicyDigest = polDigest
	if out.Policy.PolicyVersion > 0 {
		out.PolicyVersion = out.Policy.PolicyVersion
	}
	envDigest, err := ComputeCheckpointEnvelopeDigest(out)
	if err != nil {
		return Checkpoint{}, err
	}
	out.EnvelopeDigest = envDigest
	return out, nil
}

func cloneCheckpoint(in Checkpoint) Checkpoint {
	b, err := json.Marshal(in)
	if err != nil {
		return in
	}
	var out Checkpoint
	if err := json.Unmarshal(b, &out); err != nil {
		return in
	}
	return out
}
