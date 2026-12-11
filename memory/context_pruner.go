package memory

import (
	"context"
	"errors"
	"sort"
	"strings"

	"taaf/security"
)

type MemoryCandidateItem struct {
	Key            string
	Origin         MemoryMode
	Text           string
	Snapshot       *FactReadSnapshot
	Working        *WorkingEntry
	WorkingIngress *WorkingMemoryIngress
	Priority       int
}

type MemoryBudgetConstraint struct {
	ModelMaxContextTokens    int
	SingleCallMemoryTokenCap int
	RemainingTaskTokens      int
	HasTaskTokenLimit        bool
	FixedOverheadTokens      int
	OffloadThresholdBytes    int
}

type MemoryInjectionReport struct {
	AvailableMemoryTokens int      `json:"available_memory_tokens"`
	InjectedTokens        int      `json:"injected_tokens"`
	Truncated             bool     `json:"truncated"`
	SelectedCount         int      `json:"selected_count"`
	DroppedCount          int      `json:"dropped_count"`
	OffloadedArtifactIDs  []string `json:"offloaded_artifact_ids,omitempty"`
}

type Injection struct {
	Text             string
	Taint            security.TaintState
	WorkingIngresses []WorkingMemoryIngress
	Report           MemoryInjectionReport
}

type MemoryContextPruner struct {
	Measure func(text string) (tokens int, reliable bool)
	Offload func(ctx context.Context, item MemoryCandidateItem) (artifactID string, err error)
}

func (p MemoryContextPruner) PrepareInjection(ctx context.Context, constraint MemoryBudgetConstraint, items []MemoryCandidateItem) (Injection, bool, error) {
	var out Injection
	if p.Measure == nil || constraint.ModelMaxContextTokens <= 0 || constraint.FixedOverheadTokens < 0 ||
		constraint.SingleCallMemoryTokenCap < 0 || constraint.RemainingTaskTokens < 0 {
		return out, false, nil
	}
	available := min(constraint.ModelMaxContextTokens-constraint.FixedOverheadTokens, constraint.SingleCallMemoryTokenCap)
	if constraint.HasTaskTokenLimit {
		available = min(available, constraint.RemainingTaskTokens-constraint.FixedOverheadTokens)
	}
	available = max(available, 0)
	out.Report.AvailableMemoryTokens = available

	ranked := append([]MemoryCandidateItem(nil), items...)
	sort.SliceStable(ranked, func(i, j int) bool {
		a, b := ranked[i], ranked[j]
		if a.Priority != b.Priority {
			return a.Priority > b.Priority
		}
		if a.Working != nil && b.Working != nil && !a.Working.UpdatedAt.Equal(b.Working.UpdatedAt) {
			return a.Working.UpdatedAt.After(b.Working.UpdatedAt)
		}
		if a.Snapshot != nil && b.Snapshot != nil && !a.Snapshot.Fact.UpdatedAt.Equal(b.Snapshot.Fact.UpdatedAt) {
			return a.Snapshot.Fact.UpdatedAt.After(b.Snapshot.Fact.UpdatedAt)
		}
		if a.Origin != b.Origin {
			return a.Origin < b.Origin
		}
		return a.Key < b.Key
	})

	var lines []string
	for _, item := range ranked {
		if err := ctx.Err(); err != nil {
			return Injection{}, false, err
		}
		line := item.Key + ": " + item.Text
		shouldOffload := p.Offload != nil && constraint.OffloadThresholdBytes > 0 && len(item.Text) > constraint.OffloadThresholdBytes
		if shouldOffload {
			line = item.Key + ": artifact " + strings.Repeat("0", len("memart-")+32)
		}
		n, reliable := p.Measure(strings.Join(append(lines, line), "\n"))
		if !reliable || n < 0 {
			return Injection{}, false, nil
		}
		if n > available {
			out.Report.DroppedCount++
			continue
		}
		if shouldOffload {
			artifactID, err := p.Offload(ctx, item)
			if err != nil {
				return Injection{}, false, err
			}
			if artifactID == "" {
				return Injection{}, false, errors.New("empty memory artifact identifier")
			}
			line = item.Key + ": artifact " + artifactID
			n, reliable = p.Measure(strings.Join(append(lines, line), "\n"))
			if !reliable || n < 0 {
				return Injection{}, false, nil
			}
			if n > available {
				out.Report.DroppedCount++
				continue
			}
			out.Report.OffloadedArtifactIDs = append(out.Report.OffloadedArtifactIDs, artifactID)
		}
		lines = append(lines, line)
		out.Report.SelectedCount++
		out.Report.InjectedTokens = n
		if item.Snapshot != nil {
			mergeTaint(&out.Taint, item.Snapshot.Fact.SourceTaint)
		}
		if item.Working != nil {
			mergeTaint(&out.Taint, item.Working.SourceTaint)
		}
		if item.WorkingIngress != nil {
			out.WorkingIngresses = append(out.WorkingIngresses, *item.WorkingIngress)
		}
	}
	out.Report.Truncated = out.Report.DroppedCount > 0
	out.Text = strings.Join(lines, "\n")
	return out, true, nil
}
