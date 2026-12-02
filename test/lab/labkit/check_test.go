package labkit

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestParseAddrIPv4AndIPv6(t *testing.T) {
	for in, want := range map[string]string{
		"0100007F:1F90":                         "127.0.0.1:8080",
		"00000000:0050":                         "0.0.0.0:80",
		"00000000000000000000000001000000:1F90": "[::1]:8080",
		"00000000000000000000000000000000:0000": "[::]:0",
	} {
		if got := parseAddr(in); got != want {
			t.Errorf("parseAddr(%s) = %s, want %s", in, got, want)
		}
	}
}

// The boundary checker must see what the kernel says: a loopback listener, a wildcard listener and a UDP socket of this very process.
func TestSocketsSeesListenersOfThisProcess(t *testing.T) {
	lo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback:", err)
	}
	defer lo.Close()
	wild, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Skip("no wildcard listener:", err)
	}
	defer wild.Close()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no udp:", err)
	}
	defer pc.Close()
	socks, err := Sockets(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	var sawLo, sawWild, sawUDP bool
	for _, s := range socks {
		switch {
		case s.State == "LISTEN" && s.Local == lo.Addr().String():
			sawLo = isLoopback(s.Local)
		case s.State == "LISTEN" && (s.Proto == "tcp" || s.Proto == "tcp6") && s.Local != "" && portOf(s.Local) == portOf(wild.Addr().String()):
			sawWild = !isLoopback(s.Local)
		case s.Proto == "udp" && s.Local == pc.LocalAddr().String():
			sawUDP = s.State == "BOUND"
		}
	}
	if !sawLo || !sawWild || !sawUDP {
		t.Fatalf("loopback listener %v, wildcard listener (not loopback) %v, udp %v; sockets: %v", sawLo, sawWild, sawUDP, socks)
	}
}

func portOf(addr string) string { _, p, _ := net.SplitHostPort(addr); return p }

func TestDescendantsIncludeTheProcessItself(t *testing.T) {
	for _, p := range Descendants(os.Getpid()) {
		if p == os.Getpid() {
			return
		}
	}
	t.Fatal("pid missing from its own tree")
}

func TestUIDsOfThisProcess(t *testing.T) {
	r, e, err := UIDs(os.Getpid())
	if err != nil || r != os.Getuid() || e != os.Geteuid() {
		t.Fatalf("%d %d %v", r, e, err)
	}
}

func TestLoadParsesLabEnvAndRejectsAnIncompleteOne(t *testing.T) {
	dir := t.TempDir()
	if _, err := Load(dir); err == nil {
		t.Fatal("a directory without lab.env must not load")
	}
	if err := os.WriteFile(filepath.Join(dir, "lab.env"), []byte("LAB_DIR=/x\nHUB_PORT=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil {
		t.Fatal("an incomplete lab.env must not load")
	}
	env := "LAB_DIR=" + dir + "\nHUB_PORT=18480\nGW_PORT=18443\nPG_SOCK=/s\nDB_NAME=sakuraops\nUID=" + strconv.Itoa(os.Getuid()) + "\nAGENTS=3\nPG_STAT=1\nADMIN_USER=a\nGW_NAME=g\nPG_BIN=/b\n"
	if err := os.WriteFile(filepath.Join(dir, "lab.env"), []byte(env), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := Load(dir)
	if err != nil || l.HubURL() != "http://127.0.0.1:18480" || l.GatewayAddr() != "127.0.0.1:18443" || l.Agents != 3 || !l.PGStat {
		t.Fatalf("%+v %v", l, err)
	}
}

func TestCheckFilesFlagsALooseKey(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"secrets", "run", "logs", "signer", "issuer", "gateway-tls", "pg", "pg/sock", "pg/data"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"signer/signer.key", "issuer/ca.key", "gateway-tls/server.key"} {
		if err := os.WriteFile(filepath.Join(dir, k), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	l := &Lab{Dir: dir}
	if rep := l.CheckFiles(); len(rep.Problems) != 0 {
		t.Fatalf("a correct layout was flagged: %v", rep.Problems)
	}
	if err := os.Chmod(filepath.Join(dir, "issuer/ca.key"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, "secrets"), 0o750); err != nil {
		t.Fatal(err)
	}
	if rep := l.CheckFiles(); len(rep.Problems) != 2 {
		t.Fatalf("want the loose key and the loose directory flagged, got %v", rep.Problems)
	}
}

// A process that exited between the /proc walk and the read of its entries (a PostgreSQL backend whose client just
// disconnected) must be recognised as gone, not reported as an error that aborts the boundary check.
func TestReadsOfAnExitedProcessAreRecognisedAsVanished(t *testing.T) {
	pid := 0
	for p := 4194303; p > 1; p-- {
		if _, err := os.Stat(fmt.Sprintf("/proc/%d", p)); errors.Is(err, fs.ErrNotExist) {
			pid = p
			break
		}
	}
	if pid == 0 {
		t.Fatal("no free pid found")
	}
	if _, _, err := UIDs(pid); !vanished(err) {
		t.Fatalf("UIDs of a missing pid: %v, want a vanished error", err)
	}
	if _, err := Sockets(pid); !vanished(err) {
		t.Fatalf("Sockets of a missing pid: %v, want a vanished error", err)
	}
	if vanished(errors.New("permission denied")) || vanished(nil) {
		t.Fatal("only a missing process counts as vanished")
	}
}
