package labkit

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/apitoken"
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
	env := "LAB_DIR=" + dir + "\nHUB_PORT=18480\nGW_PORT=18443\nENROLL_PORT=18444\nPG_SOCK=/s\nDB_NAME=sakuraops\nUID=" + strconv.Itoa(os.Getuid()) + "\nAGENTS=3\nPG_STAT=1\nADMIN_USER=a\nGW_NAME=g\nPG_BIN=/b\n"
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

// NEXT-021: the leak check must see a bearer token (the real prefix of internal/apitoken) and the body of every private key
// of the lab: signer, issuer CA, gateway TLS server and each agent. Each case writes one leak into a log and expects it flagged.
func TestNoSecretLeakFlagsTokensAndEveryPrivateKeyBody(t *testing.T) {
	token := apitoken.Prefix + strings.Repeat("Q", 43)
	// Where each key lives, and the leak that must be found for it.
	keys := map[string]string{
		"signer/signer.key":                 "MC4CAQAwBQYDK2VwBCIEISIGNERSIGNERSIGNERSIGNERSIGNERSIGNER",
		"issuer/ca.key":                     "MC4CAQAwBQYDK2VwBCIEIISSUERISSUERISSUERISSUERISSUERISSUER",
		"gateway-tls/server.key":            "MC4CAQAwBQYDK2VwBCIEIGATEWAYGATEWAYGATEWAYGATEWAYGATEWAY",
		"agents/lab-sim-01/state/agent.key": "MC4CAQAwBQYDK2VwBCIEIAGENTAAGENTAAGENTAAGENTAAGENTAAGENTA",
		"sim/lab-fleet-001/state/agent.key": "MC4CAQAwBQYDK2VwBCIEIFLEETFLEETFLEETFLEETFLEETFLEETFLEET",
	}
	setup := func(t *testing.T) *Lab {
		dir := t.TempDir()
		for _, d := range []string{"secrets", "run", "logs", "pg/data"} {
			if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		// The only process of this fake lab is the test itself.
		if err := os.WriteFile(filepath.Join(dir, "pg/data/postmaster.pid"), []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		for k, b := range keys {
			p := filepath.Join(dir, k)
			if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte("-----BEGIN PRIVATE KEY-----\n"+b+"\n-----END PRIVATE KEY-----\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		for _, n := range []string{"agents/lab-sim-01", "sim/lab-fleet-001"} {
			if err := os.WriteFile(filepath.Join(dir, n, "identity.json"), []byte(`{"alias":"x","host_id":"h","agent_id":"a"}`), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return &Lab{Dir: dir}
	}
	l := setup(t)
	if rep, err := l.CheckNoSecretLeak(); err != nil || len(rep.Problems) != 0 {
		t.Fatalf("a clean lab was flagged: %v %v", rep.Problems, err)
	}
	cases := map[string]string{"an API token": "request failed for " + token + " retry"}
	for k, b := range keys {
		cases["the body of "+k] = "debug dump " + b + " end"
	}
	for name, leak := range cases {
		l := setup(t)
		if err := os.WriteFile(filepath.Join(l.Dir, "logs", "x.log"), []byte(leak+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		rep, err := l.CheckNoSecretLeak()
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.Problems) == 0 {
			t.Errorf("%s in a log was not flagged", name)
		}
	}
}

// A killed process is "gone" only when /proc/<pid> is: until its parent reaps it (or its last thread ends) it can still hold files.
func TestWaitProcessGoneWaitsForTheReap(t *testing.T) {
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid := cmd.Process.Pid
	if err := WaitProcessGone(pid, 100*time.Millisecond); err == nil {
		t.Fatal("a live process is not gone")
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
	time.Sleep(50 * time.Millisecond) // dead, but a zombie: not reaped yet
	if _, err := os.Stat("/proc/" + strconv.Itoa(pid)); err != nil {
		t.Skip("the zombie was reaped already")
	}
	if err := WaitProcessGone(pid, 100*time.Millisecond); err == nil {
		t.Fatal("an unreaped process was reported gone")
	}
	go func() { time.Sleep(100 * time.Millisecond); _ = cmd.Wait() }()
	start := time.Now()
	if err := WaitProcessGone(pid, 5*time.Second); err != nil || time.Since(start) < 50*time.Millisecond {
		t.Fatalf("%v after %s", err, time.Since(start))
	}
}
