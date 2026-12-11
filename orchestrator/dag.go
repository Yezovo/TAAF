package orchestrator

import (
	"fmt"
	"sort"
	"strings"
)

// ValidateDispatchDAG deterministically validates a batch of logical subtasks against existing subtasks:
// checks non-empty goals, duplicate logical_subtask_ids, unknown dependencies, and Kahn topological cycles.
func ValidateDispatchDAG(existing map[string]SubtaskState, batch []SubtaskDispatchSpec) error {
	if len(batch) == 0 {
		return &OrchestrationError{Code: ErrCodeDAGInvalid, Message: "dispatch batch must contain at least one subtask"}
	}

	batchSet := make(map[string]bool, len(batch))
	for i, spec := range batch {
		id := strings.TrimSpace(spec.LogicalSubtaskID)
		if id == "" {
			return &OrchestrationError{Code: ErrCodeDAGInvalid, Message: fmt.Sprintf("subtask[%d] has empty logical_subtask_id", i)}
		}
		if strings.TrimSpace(spec.Goal) == "" {
			return &OrchestrationError{Code: ErrCodeDAGInvalid, Message: fmt.Sprintf("subtask %q has empty goal", id)}
		}
		if batchSet[id] {
			return &OrchestrationError{Code: ErrCodeDAGInvalid, Message: fmt.Sprintf("duplicate logical_subtask_id %q in batch", id)}
		}
		if _, exists := existing[id]; exists {
			return &OrchestrationError{Code: ErrCodeDAGInvalid, Message: fmt.Sprintf("logical_subtask_id %q already exists in session", id)}
		}
		batchSet[id] = true
	}

	inDegree := make(map[string]int, len(batch))
	adj := make(map[string][]string, len(batch))
	for _, spec := range batch {
		id := strings.TrimSpace(spec.LogicalSubtaskID)
		inDegree[id] = 0
	}

	for _, spec := range batch {
		id := strings.TrimSpace(spec.LogicalSubtaskID)
		seenDep := make(map[string]bool, len(spec.DependsOn))
		for _, rawDep := range spec.DependsOn {
			dep := strings.TrimSpace(rawDep)
			if dep == "" {
				return &OrchestrationError{Code: ErrCodeDAGInvalid, Message: fmt.Sprintf("subtask %q has empty dependency entry", id)}
			}
			if dep == id {
				return &OrchestrationError{Code: ErrCodeDAGCycle, Message: fmt.Sprintf("subtask %q depends on itself", id)}
			}
			if seenDep[dep] {
				continue
			}
			seenDep[dep] = true
			if batchSet[dep] {
				adj[dep] = append(adj[dep], id)
				inDegree[id]++
				continue
			}
			if _, ok := existing[dep]; ok {
				continue
			}
			return &OrchestrationError{Code: ErrCodeDAGInvalid, Message: fmt.Sprintf("subtask %q references unknown dependency %q", id, dep)}
		}
	}

	// Deterministic Kahn topological sort for cycle detection.
	queue := make([]string, 0, len(batch))
	for id, deg := range inDegree {
		if deg == 0 {
			queue = append(queue, id)
		}
	}
	sort.Strings(queue)

	visited := 0
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		visited++
		nexts := adj[cur]
		sort.Strings(nexts)
		for _, nxt := range nexts {
			inDegree[nxt]--
			if inDegree[nxt] == 0 {
				queue = append(queue, nxt)
				sort.Strings(queue)
			}
		}
	}
	if visited != len(batch) {
		return &OrchestrationError{Code: ErrCodeDAGCycle, Message: "dependency graph contains a cycle"}
	}
	return nil
}

// CollectCascadeDependencyFailures computes the deterministic list of blocked/queued subtasks
// whose upstream dependency has reached a permanent non-success terminal state.
// Subtasks whose upstream is only temporarily suspended (PENDING_TOOL_APPROVAL / SUSPENDED / UNCERTAIN_SIDE_EFFECT)
// remain in SubtaskBlockedByDeps and are NOT cascaded.
func CollectCascadeDependencyFailures(states map[string]SubtaskState, deps map[string][]string) []string {
	sim := make(map[string]SubtaskState, len(states))
	for k, v := range states {
		sim[k] = v
	}
	var cascaded []string
	for {
		var newlyFailed []string
		for id, st := range sim {
			if st != SubtaskBlockedByDeps && st != SubtaskQueued {
				continue
			}
			for _, dep := range deps[id] {
				if sim[dep].IsPermanentNonSuccess() {
					newlyFailed = append(newlyFailed, id)
					break
				}
			}
		}
		if len(newlyFailed) == 0 {
			break
		}
		sort.Strings(newlyFailed)
		for _, id := range newlyFailed {
			sim[id] = SubtaskDependencyFailed
			cascaded = append(cascaded, id)
		}
	}
	return cascaded
}
