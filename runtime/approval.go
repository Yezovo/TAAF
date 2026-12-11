package runtime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"taaf/registry"
	"taaf/security"
	"time"

	"taaf/memory"
)

// ErrTicketNotFound is returned when an approval decision references an unknown ticket ID.
var ErrTicketNotFound = errors.New("SEC_APPROVAL_TICKET_NOT_FOUND")

// ApprovalHandler handles synchronous in-process approval callbacks (G2-Sec F4).
type ApprovalHandler interface {
	RequestApproval(ctx context.Context, ticket ApprovalTicket) (ApprovalDecision, error)
}

// ApprovalHandlerFunc adapts a function to the ApprovalHandler interface.
type ApprovalHandlerFunc func(ctx context.Context, ticket ApprovalTicket) (ApprovalDecision, error)

func (f ApprovalHandlerFunc) RequestApproval(ctx context.Context, ticket ApprovalTicket) (ApprovalDecision, error) {
	return f(ctx, ticket)
}

var globalTicketSeq uint64

// ApprovalCoordinator manages globally unique approval tickets and enforces atomic single-consumption
// across concurrent submissions and checkpoint restarts (G2-Sec F4, F5).
type ApprovalCoordinator struct {
	mu       sync.Mutex
	clock    Clock
	audit    security.AuditSink
	tickets  map[string]ApprovalTicket
	consumed map[string]bool
}

// NewApprovalCoordinator constructs an ApprovalCoordinator.
func NewApprovalCoordinator(clock Clock, audit security.AuditSink) *ApprovalCoordinator {
	return &ApprovalCoordinator{
		clock:    clockOrDefault(clock),
		audit:    audit,
		tickets:  make(map[string]ApprovalTicket),
		consumed: make(map[string]bool),
	}
}

// IssueTicket mints a globally unique approval ticket, records a fail-closed TICKET_ISSUED audit event,
// and registers the ticket in PENDING state.
func (c *ApprovalCoordinator) IssueTicket(
	ctx context.Context,
	runID string,
	tc ToolCall,
	desc registry.ComponentDescriptor,
	triggers []string,
	taints []security.TaintRecord,
	hardAbort bool,
	ttl time.Duration,
	bindings ...*memory.MemoryMutationBinding,
) (ApprovalTicket, error) {
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	now := c.clock.Now().UTC()
	seq := atomic.AddUint64(&globalTicketSeq, 1)
	ticketID := fmt.Sprintf("tkt-%s-%06d", runID, seq)

	ticket := ApprovalTicket{
		TicketID:        ticketID,
		RunID:           runID,
		CallID:          tc.CallID,
		ToolID:          desc.ComponentID,
		ToolVersion:     desc.Version,
		Args:            cloneArgs(tc.Args),
		ArgsDigest:      computeArgsDigest(tc.Args),
		TriggerReasons:  append([]string(nil), triggers...),
		TaintSources:    append([]security.TaintRecord(nil), taints...),
		HardAbortOnDeny: hardAbort,
		Status:          ApprovalPending,
		CreatedAt:       now,
		ExpiresAt:       now.Add(ttl),
	}

	if len(bindings) > 0 && bindings[0] != nil {
		ticket.MemoryBinding = cloneMemoryBinding(bindings[0])
		ticket.MemoryBindingDigest = ticket.MemoryBinding.BindingDigest()
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	if err := c.recordAudit(ctx, security.AuditEvent{
		Timestamp:    now,
		RunID:        runID,
		Category:     "APPROVAL",
		Action:       "TICKET_ISSUED",
		Decision:     "PENDING",
		Reason:       "APPROVAL_REQUIRED",
		ToolID:       desc.ComponentID,
		CallID:       tc.CallID,
		TicketID:     ticketID,
		TaintSources: ticket.TaintSources,
		Details: map[string]any{
			"trigger_reasons":       ticket.TriggerReasons,
			"args_digest":           ticket.ArgsDigest,
			"memory_binding_digest": ticket.MemoryBindingDigest,
			"expires_at":            ticket.ExpiresAt.Format(time.RFC3339Nano),
			"hard_abort":            ticket.HardAbortOnDeny,
		},
	}); err != nil {
		return ApprovalTicket{}, fmt.Errorf("fail-closed audit failed issuing approval ticket: %w", err)
	}

	c.tickets[ticketID] = cloneApprovalTicket(ticket)
	return ticket, nil
}

// LoadFromCheckpoint restores any pending ticket and all previously consumed ticket IDs from a checkpoint.
func (c *ApprovalCoordinator) LoadFromCheckpoint(pending *ApprovalTicket, consumedIDs []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, id := range consumedIDs {
		if id != "" {
			c.consumed[id] = true
		}
	}
	if pending != nil && pending.TicketID != "" {
		cp := cloneApprovalTicket(*pending)
		if c.consumed[cp.TicketID] && cp.Status == ApprovalPending {
			cp.Status = ApprovalApproved
		}
		c.tickets[cp.TicketID] = cp
	}
}

// ConsumedIDs returns a deterministically sorted slice of all consumed ticket IDs.
func (c *ApprovalCoordinator) ConsumedIDs() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.consumed) == 0 {
		return nil
	}
	out := make([]string, 0, len(c.consumed))
	for id := range c.consumed {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// GetTicket returns a copy of a tracked ticket if present.
func (c *ApprovalCoordinator) GetTicket(ticketID string) (ApprovalTicket, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	t, ok := c.tickets[ticketID]
	if !ok {
		return ApprovalTicket{}, false
	}
	return cloneApprovalTicket(t), true
}

// MarkCancelled transitions a pending ticket to CANCELLED (e.g., on task cancellation).
func (c *ApprovalCoordinator) MarkCancelled(ctx context.Context, ticketID, reason string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	t, ok := c.tickets[ticketID]
	if !ok || t.Status != ApprovalPending {
		return
	}
	now := c.clock.Now().UTC()
	t.Status = ApprovalCancelled
	t.DecidedAt = &now
	t.DecisionNote = reason
	c.tickets[ticketID] = t
	_ = c.recordAudit(ctx, security.AuditEvent{
		Timestamp: now,
		RunID:     t.RunID,
		Category:  "APPROVAL",
		Action:    "TICKET_CANCELLED",
		Decision:  "DENY",
		Reason:    reason,
		ToolID:    t.ToolID,
		CallID:    t.CallID,
		TicketID:  t.TicketID,
	})
}

// TryConsumeForDispatch atomically validates and consumes a pending approval ticket under c.mu.
// Concurrent or restarted duplicate submissions for an already consumed/non-pending ticket are
// idempotently ignored without invoking checkAndCommit.
func (c *ApprovalCoordinator) TryConsumeForDispatch(
	ctx context.Context,
	decision ApprovalDecision,
	checkAndCommit func(ticket ApprovalTicket) (statusAfter ApprovalStatus, blockedReason string, commitErr error),
) (ApprovalConsumeResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.clock.Now().UTC()
	if c.consumed[decision.TicketID] {
		t := c.tickets[decision.TicketID]
		if t.TicketID == "" {
			t = ApprovalTicket{TicketID: decision.TicketID, Status: ApprovalApproved}
		}
		_ = c.recordAudit(ctx, security.AuditEvent{
			Timestamp: now,
			RunID:     t.RunID,
			Category:  "APPROVAL",
			Action:    "TICKET_DUPLICATE_IGNORED",
			Decision:  "INFO",
			Reason:    "APPROVAL_ALREADY_CONSUMED",
			ToolID:    t.ToolID,
			CallID:    t.CallID,
			TicketID:  decision.TicketID,
		})
		return ApprovalConsumeResult{
			Ticket:           cloneApprovalTicket(t),
			Consumed:         false,
			DuplicateIgnored: true,
			BlockedReason:    "APPROVAL_ALREADY_CONSUMED",
		}, nil
	}

	ticket, ok := c.tickets[decision.TicketID]
	if !ok {
		return ApprovalConsumeResult{}, fmt.Errorf("%w: %s", ErrTicketNotFound, decision.TicketID)
	}
	if ticket.Status != ApprovalPending {
		_ = c.recordAudit(ctx, security.AuditEvent{
			Timestamp: now,
			RunID:     ticket.RunID,
			Category:  "APPROVAL",
			Action:    "TICKET_DUPLICATE_IGNORED",
			Decision:  "INFO",
			Reason:    fmt.Sprintf("APPROVAL_NOT_PENDING:%s", ticket.Status),
			ToolID:    ticket.ToolID,
			CallID:    ticket.CallID,
			TicketID:  ticket.TicketID,
		})
		return ApprovalConsumeResult{
			Ticket:           cloneApprovalTicket(ticket),
			Consumed:         false,
			DuplicateIgnored: true,
			BlockedReason:    fmt.Sprintf("APPROVAL_NOT_PENDING:%s", ticket.Status),
		}, nil
	}

	decidedAt := decision.DecidedAt
	if decidedAt.IsZero() {
		decidedAt = now
	}

	// Ticket expiration check (fail-closed default deny).
	if !now.Before(ticket.ExpiresAt) {
		ticket.Status = ApprovalExpired
		ticket.DecidedAt = &now
		ticket.DecidedBy = decision.DecidedBy
		ticket.DecisionNote = "ticket expired"
		c.tickets[ticket.TicketID] = ticket
		_ = c.recordAudit(ctx, security.AuditEvent{
			Timestamp: now,
			RunID:     ticket.RunID,
			Category:  "APPROVAL",
			Action:    "TICKET_EXPIRED",
			Decision:  "DENY",
			Reason:    "SEC_APPROVAL_EXPIRED",
			ToolID:    ticket.ToolID,
			CallID:    ticket.CallID,
			TicketID:  ticket.TicketID,
		})
		return ApprovalConsumeResult{
			Ticket:        cloneApprovalTicket(ticket),
			Consumed:      false,
			BlockedReason: "SEC_APPROVAL_EXPIRED",
		}, nil
	}

	// Explicit rejection.
	if !decision.Approved {
		ticket.Status = ApprovalDenied
		ticket.DecidedAt = &decidedAt
		ticket.DecidedBy = decision.DecidedBy
		ticket.DecisionNote = decision.Note
		c.tickets[ticket.TicketID] = ticket
		if err := c.recordAudit(ctx, security.AuditEvent{
			Timestamp: now,
			RunID:     ticket.RunID,
			Category:  "APPROVAL",
			Action:    "TICKET_DENIED",
			Decision:  "DENY",
			Reason:    "SEC_APPROVAL_REJECTED",
			ToolID:    ticket.ToolID,
			CallID:    ticket.CallID,
			TicketID:  ticket.TicketID,
			Details: map[string]any{
				"decided_by": decision.DecidedBy,
				"note":       decision.Note,
			},
		}); err != nil {
			return ApprovalConsumeResult{}, err
		}
		return ApprovalConsumeResult{
			Ticket:        cloneApprovalTicket(ticket),
			Consumed:      false,
			BlockedReason: "SEC_APPROVAL_REJECTED",
		}, nil
	}

	// Approved: run caller's unified guard + common commit point inside c.mu.
	statusAfter, blockedReason, commitErr := checkAndCommit(cloneApprovalTicket(ticket))
	if commitErr != nil {
		if statusAfter != "" && statusAfter != ApprovalPending {
			ticket.Status = statusAfter
			ticket.DecidedAt = &decidedAt
			ticket.DecidedBy = decision.DecidedBy
			ticket.DecisionNote = blockedReason
			c.tickets[ticket.TicketID] = ticket
		}
		return ApprovalConsumeResult{
			Ticket:        cloneApprovalTicket(ticket),
			Consumed:      false,
			BlockedReason: blockedReason,
		}, commitErr
	}
	if statusAfter != ApprovalApproved {
		if statusAfter == "" {
			statusAfter = ApprovalDenied
		}
		ticket.Status = statusAfter
		ticket.DecidedAt = &decidedAt
		ticket.DecidedBy = decision.DecidedBy
		ticket.DecisionNote = blockedReason
		c.tickets[ticket.TicketID] = ticket
		return ApprovalConsumeResult{
			Ticket:        cloneApprovalTicket(ticket),
			Consumed:      false,
			BlockedReason: blockedReason,
		}, nil
	}

	// Single atomic state transition: mark ticket approved & consumed.
	ticket.Status = ApprovalApproved
	ticket.DecidedAt = &decidedAt
	ticket.DecidedBy = decision.DecidedBy
	ticket.DecisionNote = decision.Note
	c.tickets[ticket.TicketID] = ticket
	c.consumed[ticket.TicketID] = true
	return ApprovalConsumeResult{
		Ticket:   cloneApprovalTicket(ticket),
		Consumed: true,
	}, nil
}

func (c *ApprovalCoordinator) recordAudit(ctx context.Context, ev security.AuditEvent) error {
	if c.audit == nil {
		return nil
	}
	return c.audit.Append(ctx, ev)
}

func computeArgsDigest(args map[string]any) string {
	b, _ := json.Marshal(args)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:16])
}

func cloneApprovalTicket(t ApprovalTicket) ApprovalTicket {
	out := t
	out.Args = cloneArgs(t.Args)
	out.MemoryBinding = cloneMemoryBinding(t.MemoryBinding)
	if len(t.TriggerReasons) > 0 {
		out.TriggerReasons = append([]string(nil), t.TriggerReasons...)
	}
	if len(t.TaintSources) > 0 {
		out.TaintSources = append([]security.TaintRecord(nil), t.TaintSources...)
	}
	if t.DecidedAt != nil {
		cp := *t.DecidedAt
		out.DecidedAt = &cp
	}
	return out
}
