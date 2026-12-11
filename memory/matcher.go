package memory

import "fmt"

func MatchMemoryMode(req MemoryMatchRequest) (MemoryMatchDecision, error) {
	none := MemoryMatchDecision{SelectedMode: ModeNone, BackendClass: "none", Reason: "no business memory needed"}
	working := MemoryMatchDecision{SelectedMode: ModeWorking, WorkingEnabled: true, BackendClass: "in_memory_working", Reason: "task-local memory needed"}
	persistent := MemoryMatchDecision{SelectedMode: ModePersistent, WorkingEnabled: true, PersistentEnabled: true, BackendClass: "local_file_transactional", Reason: "cross-task facts enabled"}
	switch req.Policy {
	case SelectExplicit, SelectFixedPersistent:
		mode := req.ExplicitMode
		if req.Policy == SelectFixedPersistent {
			mode = ModePersistent
		}
		switch mode {
		case ModeNone:
			none.Reason = "explicitly disabled"
			return none, nil
		case ModeWorking:
			working.Reason = "explicit working memory"
			return working, nil
		case ModePersistent:
			if !req.AllowPersistentMemory {
				return MemoryMatchDecision{}, ErrPersistentDisabled
			}
			return persistent, nil
		}
	case SelectAdaptive, "":
		if req.Requirements.NeedsCrossTaskFacts {
			if req.AllowPersistentMemory {
				return persistent, nil
			}
			working.DowngradedFromCross = true
			working.Reason = "cross-task persistence was not enabled"
			return working, nil
		}
		if req.Requirements.NeedsInTaskScratchpad || req.Requirements.NeedsSubtaskSharing {
			return working, nil
		}
		return none, nil
	}
	return MemoryMatchDecision{}, fmt.Errorf("invalid memory policy or mode: %q / %q", req.Policy, req.ExplicitMode)
}
