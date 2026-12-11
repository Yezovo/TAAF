package assembly

import (
	"fmt"
	"sort"
	"strings"
	"taaf/registry"
	"taaf/runtime"
)

// ResolveOptions controls deterministic capability matching and coverage repair behavior.
type ResolveOptions struct {
	UseEffectiveCapabilities bool
	AutoRepairInVocab        bool
	AllowOutOfVocabWarnings  bool
}

// ResolveAndValidate deterministically expands transitive requires STRICTLY inside the allowed snapshot,
// checks conflicts, capability coverage, model compatibility, and ToolSchemaBudget.
func ResolveAndValidate(
	allowed *registry.Registry,
	reqs AgentRequirements,
	pickedIDs []string,
	modelCaps runtime.ModelCapabilities,
	schemaBudget int,
	trace *AssemblyDecisionTrace,
) ([]registry.ComponentDescriptor, *AssemblyError) {
	return ResolveAndValidateWithOptions(allowed, reqs, pickedIDs, modelCaps, schemaBudget, trace, ResolveOptions{})
}

// ResolveAndValidateWithOptions executes deterministic dependency closure, optional in-vocabulary
// coverage repair, conflict check, model compatibility check, budget check, and sufficiency check.
func ResolveAndValidateWithOptions(
	allowed *registry.Registry,
	reqs AgentRequirements,
	pickedIDs []string,
	modelCaps runtime.ModelCapabilities,
	schemaBudget int,
	trace *AssemblyDecisionTrace,
	opts ResolveOptions,
) ([]registry.ComponentDescriptor, *AssemblyError) {
	resolved := make(map[string]registry.ComponentDescriptor)
	queue := make([]string, 0, len(pickedIDs))
	var missingDeps []string

	for _, id := range pickedIDs {
		d, ok := allowed.GetDescriptor(id)
		if !ok {
			missingDeps = append(missingDeps, id)
			continue
		}
		if _, exists := resolved[id]; !exists {
			resolved[id] = d
			queue = append(queue, id)
		}
	}

	// 1. Transitive requires closure strictly within the already-authorized `allowed` snapshot.
	var autoAdded []string
	for len(queue) > 0 {
		curr := queue[0]
		queue = queue[1:]
		desc := resolved[curr]
		for _, depID := range desc.Relations.Requires {
			if _, exists := resolved[depID]; exists {
				continue
			}
			depDesc, ok := allowed.GetDescriptor(depID)
			if !ok {
				missingDeps = append(missingDeps, fmt.Sprintf("%s->%s", curr, depID))
				continue
			}
			resolved[depID] = depDesc
			autoAdded = append(autoAdded, depID)
			queue = append(queue, depID)
		}
	}
	sort.Strings(autoAdded)
	trace.AutoAddedRequires = autoAdded

	// 1b. Optional deterministic coverage repair for in-vocabulary capabilities strictly inside `allowed`.
	inVocabReqs, outOfVocabReqs := partitionRequiredCapabilities(allowed, reqs.RequiredCapabilities, opts.UseEffectiveCapabilities)
	if opts.AllowOutOfVocabWarnings && len(outOfVocabReqs) > 0 {
		trace.UnmatchedCapabilityWarnings = outOfVocabReqs
	}
	if opts.AutoRepairInVocab && len(missingDeps) == 0 && len(inVocabReqs) > 0 {
		currentList := mapToSortedList(resolved)
		uncovered := findMissingCapabilities(inVocabReqs, currentList, opts.UseEffectiveCapabilities)
		if len(uncovered) > 0 {
			rankedOrder := trace.FullRankedIDs
			if len(rankedOrder) == 0 {
				rankedOrder = descriptorIDs(allowed.ListAll())
			}
			var autoCoverage []string
			for _, missingCap := range uncovered {
				if len(findMissingCapabilities([]string{missingCap}, mapToSortedList(resolved), opts.UseEffectiveCapabilities)) == 0 {
					continue
				}
				for _, candID := range rankedOrder {
					if _, exists := resolved[candID]; exists {
						continue
					}
					candDesc, ok := allowed.GetDescriptor(candID)
					if !ok || !descriptorCoversCapability(candDesc, missingCap, opts.UseEffectiveCapabilities) {
						continue
					}
					closure, closureOK := computeSafeClosure(allowed, resolved, candDesc, schemaBudget)
					if !closureOK {
						continue
					}
					for id, d := range closure {
						if _, existed := resolved[id]; !existed {
							resolved[id] = d
							if id == candID {
								autoCoverage = append(autoCoverage, id)
							} else {
								autoAdded = append(autoAdded, id)
							}
						}
					}
					break
				}
			}
			sort.Strings(autoCoverage)
			sort.Strings(autoAdded)
			trace.AutoAddedCoverage = autoCoverage
			trace.AutoAddedRequires = autoAdded
		}
	}

	finalList := mapToSortedList(resolved)
	trace.FinalToolIDs = descriptorIDs(finalList)
	trace.TotalSchemaTokens = sumSchemaTokens(finalList)

	if len(missingDeps) > 0 {
		sort.Strings(missingDeps)
		trace.FailedStage = "RESOLVE_DEPENDENCY"
		trace.RejectionReason = fmt.Sprintf("missing or unauthorized dependencies: %v", missingDeps)
		return nil, &AssemblyError{
			Code:                ErrInsufficientTools,
			Message:             trace.RejectionReason,
			MissingDependencies: missingDeps,
			Trace:               *trace,
		}
	}

	// 2. Conflict check
	var conflicts [][2]string
	seenPair := make(map[string]bool)
	for _, d := range finalList {
		for _, confID := range d.Relations.ConflictsWith {
			if _, exists := resolved[confID]; exists {
				a, b := d.ComponentID, confID
				if a > b {
					a, b = b, a
				}
				key := a + "|" + b
				if !seenPair[key] {
					seenPair[key] = true
					conflicts = append(conflicts, [2]string{a, b})
				}
			}
		}
	}
	if len(conflicts) > 0 {
		sort.Slice(conflicts, func(i, j int) bool {
			if conflicts[i][0] != conflicts[j][0] {
				return conflicts[i][0] < conflicts[j][0]
			}
			return conflicts[i][1] < conflicts[j][1]
		})
		trace.FailedStage = "RESOLVE_CONFLICT"
		trace.RejectionReason = fmt.Sprintf("mutually exclusive tools selected: %v", conflicts)
		return nil, &AssemblyError{
			Code:                  ErrConflict,
			Message:               trace.RejectionReason,
			ConflictingComponents: conflicts,
			Trace:                 *trace,
		}
	}

	// 3. Model compatibility check
	if len(finalList) > 0 && !modelCaps.ToolCalling {
		trace.FailedStage = "MODEL_COMPATIBILITY"
		trace.RejectionReason = "selected model does not support tool calling"
		return nil, &AssemblyError{
			Code:    ErrIncompatibleModel,
			Message: trace.RejectionReason,
			Trace:   *trace,
		}
	}
	for _, d := range finalList {
		if err := runtime.CheckModelCapabilities(d.Preconditions.MinModelCapabilities, modelCaps); err != nil {
			trace.FailedStage = "MODEL_COMPATIBILITY"
			trace.RejectionReason = fmt.Sprintf("tool %q incompatible with model: %v", d.ComponentID, err)
			return nil, &AssemblyError{
				Code:           ErrIncompatibleModel,
				Message:        trace.RejectionReason,
				OffendingTools: []string{d.ComponentID},
				Trace:          *trace,
			}
		}
	}

	// 4. Schema token budget check (no silent pruning of required tools)
	if schemaBudget > 0 && trace.TotalSchemaTokens > schemaBudget {
		delta := trace.TotalSchemaTokens - schemaBudget
		trace.FailedStage = "BUDGET_CHECK"
		trace.RejectionReason = fmt.Sprintf("schema tokens %d exceed budget %d by %d", trace.TotalSchemaTokens, schemaBudget, delta)
		return nil, &AssemblyError{
			Code:              ErrToolBudgetExceeded,
			Message:           trace.RejectionReason,
			OffendingTools:    trace.FinalToolIDs,
			BudgetDeltaTokens: delta,
			Trace:             *trace,
		}
	}

	// 5. Required capability coverage check
	capsToCheck := reqs.RequiredCapabilities
	if opts.AllowOutOfVocabWarnings {
		capsToCheck = inVocabReqs
	}
	missingCaps := findMissingCapabilities(capsToCheck, finalList, opts.UseEffectiveCapabilities)
	if len(missingCaps) > 0 {
		trace.FailedStage = "SUFFICIENCY_CHECK"
		trace.RejectionReason = fmt.Sprintf("selected tools do not cover required capabilities: %v", missingCaps)
		return nil, &AssemblyError{
			Code:                ErrInsufficientTools,
			Message:             trace.RejectionReason,
			MissingCapabilities: missingCaps,
			Trace:               *trace,
		}
	}

	return finalList, nil
}

func descriptorCapabilities(d registry.ComponentDescriptor, useEffective bool) []string {
	if useEffective {
		return d.EffectiveCapabilities()
	}
	return d.Capabilities
}

func descriptorCoversCapability(d registry.ComponentDescriptor, req string, useEffective bool) bool {
	rl := strings.ToLower(strings.TrimSpace(req))
	if rl == "" {
		return true
	}
	for _, c := range descriptorCapabilities(d, useEffective) {
		cl := strings.ToLower(strings.TrimSpace(c))
		if cl == rl || strings.Contains(cl, rl) || strings.Contains(rl, cl) {
			return true
		}
	}
	return false
}

func partitionRequiredCapabilities(allowed *registry.Registry, required []string, useEffective bool) (inVocab, outOfVocab []string) {
	if len(required) == 0 {
		return nil, nil
	}
	var vocab []string
	if useEffective {
		vocab = allowed.ListEffectiveCapabilities()
	} else {
		vocab = allowed.ListCapabilities()
	}
	vocabLower := make([]string, 0, len(vocab))
	vocabSet := make(map[string]bool, len(vocab))
	for _, v := range vocab {
		vl := strings.ToLower(strings.TrimSpace(v))
		if vl != "" {
			vocabSet[vl] = true
			vocabLower = append(vocabLower, vl)
		}
	}
	for _, req := range required {
		rl := strings.ToLower(strings.TrimSpace(req))
		if rl == "" {
			continue
		}
		if vocabSet[rl] {
			inVocab = append(inVocab, req)
			continue
		}
		matched := false
		for _, vl := range vocabLower {
			if strings.Contains(vl, rl) || strings.Contains(rl, vl) {
				matched = true
				break
			}
		}
		if matched {
			inVocab = append(inVocab, req)
		} else {
			outOfVocab = append(outOfVocab, req)
		}
	}
	sort.Strings(inVocab)
	sort.Strings(outOfVocab)
	return inVocab, outOfVocab
}

func computeSafeClosure(allowed *registry.Registry, existing map[string]registry.ComponentDescriptor, cand registry.ComponentDescriptor, schemaBudget int) (map[string]registry.ComponentDescriptor, bool) {
	merged := make(map[string]registry.ComponentDescriptor, len(existing)+4)
	for k, v := range existing {
		merged[k] = v
	}
	queue := []registry.ComponentDescriptor{cand}
	merged[cand.ComponentID] = cand
	for len(queue) > 0 {
		curr := queue[0]
		queue = queue[1:]
		for _, depID := range curr.Relations.Requires {
			if _, ok := merged[depID]; ok {
				continue
			}
			depDesc, ok := allowed.GetDescriptor(depID)
			if !ok {
				return nil, false
			}
			merged[depID] = depDesc
			queue = append(queue, depDesc)
		}
	}
	// Ensure no conflicts introduced.
	for _, d := range merged {
		for _, confID := range d.Relations.ConflictsWith {
			if _, exists := merged[confID]; exists {
				return nil, false
			}
		}
	}
	if schemaBudget > 0 && sumSchemaTokens(mapToSortedList(merged)) > schemaBudget {
		return nil, false
	}
	return merged, true
}

func findMissingCapabilities(required []string, tools []registry.ComponentDescriptor, useEffective bool) []string {
	if len(required) == 0 {
		return nil
	}
	avail := make(map[string]bool)
	for _, t := range tools {
		for _, c := range descriptorCapabilities(t, useEffective) {
			avail[strings.ToLower(strings.TrimSpace(c))] = true
		}
	}
	var missing []string
	for _, req := range required {
		rl := strings.ToLower(strings.TrimSpace(req))
		if rl == "" {
			continue
		}
		if avail[rl] {
			continue
		}
		matched := false
		for a := range avail {
			if strings.Contains(a, rl) || strings.Contains(rl, a) {
				matched = true
				break
			}
		}
		if !matched {
			missing = append(missing, req)
		}
	}
	sort.Strings(missing)
	return missing
}

func mapToSortedList(m map[string]registry.ComponentDescriptor) []registry.ComponentDescriptor {
	out := make([]registry.ComponentDescriptor, 0, len(m))
	for _, d := range m {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ComponentID < out[j].ComponentID })
	return out
}

func descriptorIDs(list []registry.ComponentDescriptor) []string {
	out := make([]string, len(list))
	for i, d := range list {
		out[i] = d.ComponentID
	}
	return out
}

func sumSchemaTokens(list []registry.ComponentDescriptor) int {
	total := 0
	for _, d := range list {
		total += d.ResourceProfile.SchemaTokenCost
	}
	return total
}
