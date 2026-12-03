//go:build integration

package integration

import "github.com/MiyazakiTakara/sakura-ops/internal/task"

// sim is the simulator switch of the hub under test (issue #105). The harness opts in to the simulator (-simulator=lab) explicitly
// because nearly every integration test runs a simulator task; simulator_off_test.go sets simOff to test the real default.
func (o authOpts) sim() task.SimulatorMode {
	if o.simOff {
		return task.SimulatorOff
	}
	return task.SimulatorLab
}

// simOrLab is the optional mode argument of the catalog and profile helpers: lab (the harness opt-in) when none is given.
func simOrLab(m []task.SimulatorMode) task.SimulatorMode {
	if len(m) == 0 {
		return task.SimulatorLab
	}
	return m[0]
}
