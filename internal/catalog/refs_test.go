package catalog

import (
	"testing"

	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

// Computed, not stored: the version-qualified availability shows linux-resources v1 (a design entry no agent implements) as not runnable
// and v2 as runnable.
func TestLinuxResourcesV1IsNotRunnableV2Is(t *testing.T) {
	t.Parallel()
	_, defs := builtinDefs(t)
	seen := 0
	for _, d := range defs {
		if d.Task.Metadata.ID != "linux-resources" {
			continue
		}
		seen++
		a := availability(task.SimulatorOff, task.ActionRefsOf(d.Canonical))
		switch d.Task.Metadata.Version {
		case 1:
			if a.Runnable || a.Reason != task.ReasonAdapterNotAccepted {
				t.Errorf("v1: %+v", a)
			}
		case 2:
			if !a.Runnable || a.Reason != "" {
				t.Errorf("v2: %+v", a)
			}
		}
	}
	if seen != 2 {
		t.Fatalf("saw %d versions", seen)
	}
}
