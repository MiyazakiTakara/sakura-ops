//go:build lab

package lab

import (
	"bufio"
	"os"
	"strings"
	"testing"
)

// runnerStatus is what the machine the lab agents run on says about services, packages, reboot and apt lists, read here with code that
// shares nothing with the agent's parsers (NEXT-031, NEXT-032).
type runnerStatus struct {
	dpkg          bool
	packages      int64
	reboot        string // required | not_required
	cgroupV2      bool
	servicesDir   bool // /sys/fs/cgroup/system.slice readable
	aptListFiles  int
	aptCompressed bool
	aptListsDir   bool
}

func readRunnerStatus(t *testing.T) runnerStatus {
	t.Helper()
	var r runnerStatus
	if f, err := os.Open("/var/lib/dpkg/status"); err == nil {
		defer f.Close()
		r.dpkg = true
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
		for sc.Scan() {
			if rest, ok := strings.CutPrefix(sc.Text(), "Status:"); ok {
				if w := strings.Fields(rest); len(w) == 3 && w[2] == "installed" {
					r.packages++
				}
			}
		}
		if err := sc.Err(); err != nil {
			t.Fatal(err)
		}
	}
	r.reboot = "not_required"
	for _, p := range []string{"/run/reboot-required", "/var/run/reboot-required"} {
		if _, err := os.Stat(p); err == nil {
			r.reboot = "required"
		}
	}
	_, err := os.Stat("/sys/fs/cgroup/cgroup.controllers")
	r.cgroupV2 = err == nil
	_, err = os.ReadDir("/sys/fs/cgroup/system.slice")
	r.servicesDir = err == nil
	if ents, err := os.ReadDir("/var/lib/apt/lists"); err == nil {
		r.aptListsDir = true
		for _, e := range ents {
			switch n := e.Name(); {
			case e.IsDir():
			case strings.HasSuffix(n, "_Packages"):
				r.aptListFiles++
			case strings.Contains(n, "_Packages."):
				r.aptCompressed = true
			}
		}
	}
	return r
}
