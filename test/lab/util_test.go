//go:build lab

package lab

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

func fmtSscan(s string, v *int) (int, error) { return fmt.Sscan(s, v) }
func itoa(n int64) string                    { return strconv.FormatInt(n, 10) }
func trimFloat(f float64) string             { return strconv.FormatFloat(f, 'f', 0, 64) }

// runnerFacts reads, with its own simple code, what the lab's agents must report: the lab runs on this machine.
type machineFacts struct {
	osID, osVersion, kernel, arch, bootID string
	uptime                                float64
}

func runnerFacts(t *testing.T) machineFacts {
	t.Helper()
	var f machineFacts
	b, err := os.ReadFile("/etc/os-release")
	if err != nil {
		if b, err = os.ReadFile("/usr/lib/os-release"); err != nil {
			t.Fatal(err)
		}
	}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "ID":
			f.osID = v
		case "VERSION_ID":
			f.osVersion = v
		}
	}
	var u syscall.Utsname
	if err := syscall.Uname(&u); err != nil {
		t.Fatal(err)
	}
	f.kernel = cstring(u.Release[:])
	switch machine := cstring(u.Machine[:]); machine {
	case "x86_64":
		f.arch = "amd64"
	case "aarch64":
		f.arch = "arm64"
	default:
		t.Fatalf("machine %q has no expectation in this test", machine)
	}
	bid, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	f.bootID = strings.TrimSpace(string(bid))
	f.uptime = runnerUptime(t)
	return f
}

func runnerUptime(t *testing.T) float64 {
	t.Helper()
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		t.Fatal(err)
	}
	v, err := strconv.ParseFloat(strings.Fields(string(b))[0], 64)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// cstring converts a NUL-terminated C char array (int8 or uint8 by architecture).
func cstring[T ~int8 | ~uint8](a []T) string {
	var s []byte
	for _, c := range a {
		if c == 0 {
			break
		}
		s = append(s, byte(c))
	}
	return string(s)
}
