package main

import "syscall"

// kernelClockSynced reports whether the kernel considers the system clock synchronised (adjtimex(2) in read-only
// mode, which needs no privilege): the state is TIME_ERROR (5) while the clock is unsynchronised. When the call
// is not permitted (some sandboxes), it answers false: an unverifiable clock blocks execution (docs/13).
func kernelClockSynced() bool {
	var tx syscall.Timex
	state, err := syscall.Adjtimex(&tx)
	return err == nil && state != 5
}
