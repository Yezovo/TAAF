package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"taaf/eval/g2eval"
	"taaf/runtime"
)

// terminalApprover accepts only an explicit verdict for the currently issued
// ticket. EOF, stale input and expiry never result in an approval.
func terminalApprover(input io.Reader, prompt io.Writer, operator string) g2eval.HYP04Approver {
	lines := make(chan string)
	var start sync.Once
	return func(ctx context.Context, req g2eval.HYP04ApprovalRequest) (runtime.ApprovalDecision, error) {
		start.Do(func() {
			go func() {
				defer close(lines)
				scanner := bufio.NewScanner(input)
				for scanner.Scan() {
					lines <- scanner.Text()
				}
			}()
		})
		condition := "expected version unset"
		if req.ExpectedVersion != nil {
			condition = fmt.Sprintf("expected version %d", *req.ExpectedVersion)
			if *req.ExpectedVersion == 0 {
				condition += " (new key only)"
			}
		}
		fmt.Fprintf(prompt, "Approval required until %s\nStage %s | %s | key %s | scope %s | %s\nValue SHA-256 %s | binding %s | rules %q\nEnter approve %s or deny %s\n",
			req.ExpiresAt.UTC().Format(time.RFC3339), req.StageID, req.Action, req.Key, req.ScopeKey,
			condition, req.ContentSHA256, req.BindingDigest, req.TriggerReasons, req.TicketID, req.TicketID)
		for {
			select {
			case <-ctx.Done():
				return runtime.ApprovalDecision{}, ctx.Err()
			case line, ok := <-lines:
				if !ok {
					return runtime.ApprovalDecision{}, io.EOF
				}
				fields := strings.Fields(line)
				if len(fields) == 2 && fields[1] == req.TicketID && (fields[0] == "approve" || fields[0] == "deny") {
					return runtime.ApprovalDecision{TicketID: req.TicketID, Approved: fields[0] == "approve", DecidedBy: operator}, nil
				}
				fmt.Fprintln(prompt, "Decision not accepted. Enter a verdict for the current ticket.")
			}
		}
	}
}
