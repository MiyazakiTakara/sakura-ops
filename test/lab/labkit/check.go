package labkit

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/apitoken"
)

// Proc is one running lab process.
type Proc struct {
	Name string
	PID  int
}

// Procs lists the lab's processes from the pid files (and PostgreSQL's postmaster.pid). A stale pid file is an error.
func (l *Lab) Procs() ([]Proc, error) {
	var out []Proc
	pm, err := os.ReadFile(l.Path("pg", "data", "postmaster.pid"))
	if err != nil {
		return nil, fmt.Errorf("postgres: %w", err)
	}
	first, _, _ := strings.Cut(string(pm), "\n")
	pid, _ := strconv.Atoi(strings.TrimSpace(first))
	out = append(out, Proc{"postgres", pid})
	files, _ := filepath.Glob(l.Path("run", "*.pid"))
	sort.Strings(files)
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		if _, err := os.Stat(fmt.Sprintf("/proc/%d", pid)); err != nil {
			return nil, fmt.Errorf("%s: pid %d is not running", filepath.Base(f), pid)
		}
		out = append(out, Proc{strings.TrimSuffix(filepath.Base(f), ".pid"), pid})
	}
	return out, nil
}

// PIDFile reads one component's pid.
func (l *Lab) PIDFile(name string) (int, error) {
	b, err := os.ReadFile(l.Path("run", name+".pid"))
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(b)))
}

// vanished reports whether err means the process no longer exists (its /proc entry disappeared).
func vanished(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH)
}

// UIDs returns the real and effective uid of a process (/proc/<pid>/status).
func UIDs(pid int) (real, eff int, err error) {
	f, err := os.Open(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if rest, ok := strings.CutPrefix(sc.Text(), "Uid:"); ok {
			fs := strings.Fields(rest)
			if len(fs) < 2 {
				break
			}
			real, _ = strconv.Atoi(fs[0])
			eff, _ = strconv.Atoi(fs[1])
			return real, eff, nil
		}
	}
	return 0, 0, fmt.Errorf("pid %d: no Uid line", pid)
}

// Descendants returns the pid and all its child processes (PostgreSQL forks backends from the postmaster).
func Descendants(pid int) []int {
	parent := map[int][]int{}
	ents, _ := os.ReadDir("/proc")
	for _, e := range ents {
		p, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", p))
		if err != nil {
			continue
		}
		s := string(b)
		i := strings.LastIndex(s, ")")
		if i < 0 {
			continue
		}
		fs := strings.Fields(s[i+1:])
		if len(fs) < 2 {
			continue
		}
		pp, _ := strconv.Atoi(fs[1])
		parent[pp] = append(parent[pp], p)
	}
	out := []int{pid}
	for i := 0; i < len(out); i++ {
		out = append(out, parent[out[i]]...)
	}
	return out
}

// Sock is one socket of a process.
type Sock struct {
	Proto  string // tcp, tcp6, udp, udp6, unix
	State  string // LISTEN, ESTABLISHED, BOUND, ...
	Local  string
	Remote string
	Path   string // unix only
}

func (s Sock) String() string {
	if s.Proto == "unix" {
		return fmt.Sprintf("unix %s %s", s.State, s.Path)
	}
	return fmt.Sprintf("%s %s %s -> %s", s.Proto, s.State, s.Local, s.Remote)
}

func socketInodes(pid int) (map[string]bool, error) {
	dir := fmt.Sprintf("/proc/%d/fd", pid)
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	in := map[string]bool{}
	for _, e := range ents {
		t, err := os.Readlink(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		if rest, ok := strings.CutPrefix(t, "socket:["); ok {
			in[strings.TrimSuffix(rest, "]")] = true
		}
	}
	return in, nil
}

var tcpStates = map[string]string{"01": "ESTABLISHED", "02": "SYN_SENT", "06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT", "0A": "LISTEN"}

func parseAddr(s string) string {
	a, p, ok := strings.Cut(s, ":")
	if !ok {
		return s
	}
	b, err := hex.DecodeString(a)
	if err != nil {
		return s
	}
	port, _ := strconv.ParseUint(p, 16, 16)
	var ip net.IP
	switch len(b) {
	case 4:
		ip = net.IPv4(b[3], b[2], b[1], b[0])
	case 16:
		r := make([]byte, 16)
		for w := 0; w < 4; w++ { // four little-endian 32-bit words
			for i := 0; i < 4; i++ {
				r[w*4+i] = b[w*4+3-i]
			}
		}
		ip = r
	default:
		return s
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(int(port)))
}

func readNet(proto string, inodes map[string]bool) []Sock {
	f, err := os.Open("/proc/net/" + proto)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []Sock
	sc := bufio.NewScanner(f)
	sc.Scan() // header
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) < 10 || !inodes[fs[9]] {
			continue
		}
		st := tcpStates[fs[3]]
		if st == "" {
			st = "state-" + fs[3]
		}
		if strings.HasPrefix(proto, "udp") {
			st = "BOUND"
			if fs[3] == "01" {
				st = "CONNECTED"
			}
		}
		out = append(out, Sock{Proto: proto, State: st, Local: parseAddr(fs[1]), Remote: parseAddr(fs[2])})
	}
	return out
}

func readUnix(inodes map[string]bool) []Sock {
	f, err := os.Open("/proc/net/unix")
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []Sock
	sc := bufio.NewScanner(f)
	sc.Scan()
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) < 7 || !inodes[fs[6]] {
			continue
		}
		st := "CONNECTED"
		if fs[3] == "00010000" {
			st = "LISTEN"
		}
		p := ""
		if len(fs) >= 8 {
			p = fs[7]
		}
		out = append(out, Sock{Proto: "unix", State: st, Path: p})
	}
	return out
}

// Sockets lists the sockets a process holds open (TCP, UDP, Unix) from /proc, without privileges for the same user's processes.
func Sockets(pid int) ([]Sock, error) {
	in, err := socketInodes(pid)
	if err != nil {
		return nil, err
	}
	var out []Sock
	for _, p := range []string{"tcp", "tcp6", "udp", "udp6"} {
		out = append(out, readNet(p, in)...)
	}
	return append(out, readUnix(in)...), nil
}

// Report is the outcome of the boundary checks: Facts are what was verified (for the log), Problems what is wrong.
type Report struct {
	Facts    []string
	Problems []string
}

func (r *Report) fact(format string, a ...any) { r.Facts = append(r.Facts, fmt.Sprintf(format, a...)) }
func (r *Report) bad(format string, a ...any) {
	r.Problems = append(r.Problems, fmt.Sprintf(format, a...))
}

func isLoopback(addr string) bool {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// socketsOfTree is the sockets of the process and its descendants.
func socketsOfTree(pid int) ([]Sock, error) {
	var all []Sock
	for _, p := range Descendants(pid) {
		s, err := Sockets(p)
		if p != pid && vanished(err) {
			continue // a child that exited after it was listed holds no socket
		}
		if err != nil {
			return nil, err
		}
		all = append(all, s...)
	}
	return all, nil
}

// CheckProcesses verifies, for every lab process, that its uid and euid are not 0 and that it holds exactly the sockets the design
// allows (docs/dev/lab.md "Network boundary"). extra are additional PIDs (the test process with its simulated agents) that must
// hold no listening socket and connect only to the gateway.
func (l *Lab) CheckProcesses(extra map[string]int) (*Report, error) {
	rep := &Report{}
	procs, err := l.Procs()
	if err != nil {
		return rep, err
	}
	for n, p := range extra {
		procs = append(procs, Proc{n, p})
	}
	gw := "127.0.0.1:" + strconv.Itoa(l.GWPort)
	hub := "127.0.0.1:" + strconv.Itoa(l.HubPort)
	for _, p := range procs {
		tree := []int{p.PID}
		if p.Name == "postgres" {
			tree = Descendants(p.PID)
		}
		for _, pid := range tree {
			r, e, err := UIDs(pid)
			if pid != p.PID && vanished(err) {
				// A PostgreSQL backend can exit between the /proc walk and this read (a client just closed its
				// connection). A process that no longer exists runs as nobody; the root process itself must exist.
				continue
			}
			if err != nil {
				return rep, err
			}
			if r == 0 || e == 0 {
				rep.bad("%s (pid %d): uid %d euid %d: a lab process must not run as root", p.Name, pid, r, e)
			}
			if r != l.UID {
				rep.bad("%s (pid %d): uid %d is not the lab user %d", p.Name, pid, r, l.UID)
			}
		}
		rep.fact("%s pid %d (%d process(es)): uid and euid %d, not root", p.Name, p.PID, len(tree), l.UID)
		socks, err := socketsOfTree(p.PID)
		if err != nil {
			return rep, err
		}
		var listen, outbound, udp, unixListen []Sock
		for _, s := range socks {
			switch {
			case s.Proto == "unix" && s.State == "LISTEN":
				unixListen = append(unixListen, s)
			case strings.HasPrefix(s.Proto, "udp"):
				udp = append(udp, s)
			case strings.HasPrefix(s.Proto, "tcp") && s.State == "LISTEN":
				listen = append(listen, s)
			case strings.HasPrefix(s.Proto, "tcp") && s.State == "ESTABLISHED":
				outbound = append(outbound, s)
			}
		}
		for _, s := range append(append([]Sock{}, listen...), udp...) {
			if !isLoopback(s.Local) {
				rep.bad("%s: %s is not bound to loopback", p.Name, s)
			}
		}
		for _, s := range udp {
			rep.bad("%s: unexpected UDP socket %s", p.Name, s)
		}
		switch {
		case p.Name == "hub":
			// Since issue #99 the hub serves the browser API only; the agent-facing enrollment listener is its own process.
			if len(listen) != 1 || listen[0].Local != hub {
				rep.bad("hub: listening sockets %v, want exactly TCP %s (browser API) and nothing else", listen, hub)
			}
			rep.fact("hub listens on exactly TCP %s (browser API); it no longer serves the enrollment listener", hub)
		case p.Name == "enroll":
			enr := "127.0.0.1:" + strconv.Itoa(l.EnrollPort)
			if len(listen) != 1 || listen[0].Local != enr {
				rep.bad("enroll: listening sockets %v, want exactly TCP %s (enrollment, HTTPS)", listen, enr)
			}
			rep.fact("enroll (the separate enrollment process) listens on exactly TCP %s", enr)
		case p.Name == "gateway":
			if len(listen) != 1 || listen[0].Local != gw {
				rep.bad("gateway: listening sockets %v, want exactly TCP %s", listen, gw)
			}
			rep.fact("gateway listens on exactly TCP %s", gw)
		default:
			if len(listen) != 0 {
				rep.bad("%s: must not listen on TCP, has %v", p.Name, listen)
			}
			rep.fact("%s has no listening TCP or UDP socket", p.Name)
		}
		switch {
		case strings.HasPrefix(p.Name, "agent-"):
			for _, s := range outbound {
				if s.Remote != gw {
					rep.bad("%s: outbound connection to %s, only the gateway %s is allowed", p.Name, s.Remote, gw)
				}
			}
			rep.fact("%s: %d outbound TCP connection(s), all to the gateway %s", p.Name, len(outbound), gw)
		case extra[p.Name] != 0: // the test process: simulated agents (gateway) and its API client (hub)
			for _, s := range outbound {
				if s.Remote != gw && s.Remote != hub {
					rep.bad("%s: outbound connection to %s, only the gateway %s and the hub %s are allowed", p.Name, s.Remote, gw, hub)
				}
			}
			rep.fact("%s: %d outbound TCP connection(s), all to the gateway or the hub API", p.Name, len(outbound))
		case p.Name == "signer", p.Name == "issuer", p.Name == "worker", p.Name == "postgres":
			if len(outbound) != 0 {
				rep.bad("%s: unexpected TCP connections %v (this component uses Unix sockets only)", p.Name, outbound)
			}
			rep.fact("%s has no TCP connection at all", p.Name)
		}
		if p.Name == "signer" || p.Name == "issuer" {
			path := l.Path("run", p.Name+".sock")
			found := false
			for _, s := range unixListen {
				found = found || s.Path == path
			}
			if !found {
				rep.bad("%s: not listening on %s", p.Name, path)
			}
			if st, err := os.Stat(path); err != nil {
				rep.bad("%s: %v", p.Name, err)
			} else {
				if st.Mode().Perm() != 0o660 {
					rep.bad("%s socket mode %04o, want 0660", p.Name, st.Mode().Perm())
				}
				if sys, ok := st.Sys().(*syscall.Stat_t); ok && int(sys.Uid) != l.UID {
					rep.bad("%s socket owner uid %d, want the lab user %d", p.Name, sys.Uid, l.UID)
				}
				rep.fact("%s listens only on Unix socket %s (mode %04o, owner uid %d)", p.Name, path, st.Mode().Perm(), l.UID)
			}
		}
	}
	return rep, nil
}

// CheckFiles verifies the modes of keys, secrets, configuration and state directories.
func (l *Lab) CheckFiles() *Report {
	rep := &Report{}
	exact := func(path string, want os.FileMode, what string) {
		st, err := os.Lstat(path)
		if err != nil {
			rep.bad("%s: %v", what, err)
			return
		}
		if st.Mode().Perm() != want {
			rep.bad("%s %s: mode %04o, want %04o", what, path, st.Mode().Perm(), want)
			return
		}
		rep.fact("%s: %04o", what, want)
	}
	exact(l.Dir, 0o700, "lab dir")
	for _, d := range []string{"secrets", "run", "logs", "signer", "issuer", "gateway-tls", "pg", "pg/sock", "pg/data"} {
		exact(l.Path(d), 0o700, "dir "+d)
	}
	for _, k := range []string{"signer/signer.key", "issuer/ca.key", "gateway-tls/server.key"} {
		exact(l.Path(k), 0o600, "key "+k)
	}
	secrets, _ := filepath.Glob(l.Path("secrets", "*"))
	for _, s := range secrets {
		exact(s, 0o600, "secret "+filepath.Base(s))
	}
	for _, parent := range []string{"agents", "sim"} {
		nodes, _ := l.Nodes(parent)
		for _, n := range nodes {
			exact(n.Root, 0o700, "agent dir "+n.Alias)
			exact(n.State(), 0o700, "agent state dir "+n.Alias)
			exact(n.Key(), 0o600, "agent key "+n.Alias)
			exact(n.Config(), 0o600, "agent config "+n.Alias)
		}
	}
	return rep
}

// apiTokenShape is a bearer token as internal/apitoken issues it: its prefix and the base64url body.
var apiTokenShape = regexp.MustCompile(regexp.QuoteMeta(apitoken.Prefix) + `[A-Za-z0-9_-]{32,}`)

// CheckNoSecretLeak verifies that no generated password appears in any component log, command line or environment of a lab
// process, and that no log holds private key material. Only the verdict is reported, never a value.
func (l *Lab) CheckNoSecretLeak() (*Report, error) {
	rep := &Report{}
	files, _ := filepath.Glob(l.Path("secrets", "*_password"))
	var values []string
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return rep, err
		}
		if v := strings.TrimSpace(string(b)); len(v) >= 16 {
			values = append(values, v)
		}
	}
	// NEXT-021: also the session credentials handed out during the run, the database URLs (they embed role passwords),
	// and the body of every private key of the lab (signer, issuer CA, gateway TLS server, each agent; the PEM armour is checked separately below).
	sessions := sessionSecrets()
	dsns, _ := filepath.Glob(l.Path("secrets", "*_database_url"))
	for _, f := range dsns {
		if b, err := os.ReadFile(f); err == nil && len(strings.TrimSpace(string(b))) > 16 {
			values = append(values, strings.TrimSpace(string(b)))
		}
	}
	var keyBodies []string
	keyFiles := []string{l.Path("signer", "signer.key"), l.Path("issuer", "ca.key"), l.Path("gateway-tls", "server.key")}
	for _, parent := range []string{"agents", "sim"} {
		nodes, _ := l.Nodes(parent)
		for _, n := range nodes {
			keyFiles = append(keyFiles, n.Key())
		}
	}
	for _, f := range keyFiles {
		if b, err := os.ReadFile(f); err == nil {
			for _, ln := range strings.Split(string(b), "\n") {
				if ln = strings.TrimSpace(ln); len(ln) >= 32 && !strings.HasPrefix(ln, "-----") {
					keyBodies = append(keyBodies, ln)
				}
			}
		}
	}
	scan := func(what string, data []byte) {
		for _, v := range values {
			if strings.Contains(string(data), v) {
				rep.bad("%s contains a generated password or database URL", what)
			}
		}
		for _, v := range sessions {
			if strings.Contains(string(data), v) {
				rep.bad("%s contains a session cookie or CSRF token", what)
			}
		}
		for _, v := range keyBodies {
			if strings.Contains(string(data), v) {
				rep.bad("%s contains private key material (base64 body)", what)
			}
		}
		if apiTokenShape.Match(data) {
			rep.bad("%s contains an API token (prefix %s)", what, apitoken.Prefix)
		}
		if strings.Contains(string(data), "PRIVATE KEY") {
			rep.bad("%s contains private key material", what)
		}
	}
	logs, _ := filepath.Glob(l.Path("logs", "*.log"))
	for _, f := range logs {
		b, err := os.ReadFile(f)
		if err != nil {
			return rep, err
		}
		scan("log "+filepath.Base(f), b)
		// Signed envelopes and their members never belong in a log (docs/dev/signing.md); a bearer header neither.
		for _, marker := range []string{`"params_digest"`, `"approval_class"`, "Authorization: Bearer"} {
			if strings.Contains(string(b), marker) {
				rep.bad("log %s contains %s (envelope member or credential header)", filepath.Base(f), marker)
			}
		}
	}
	procs, err := l.Procs()
	if err != nil {
		return rep, err
	}
	for _, p := range procs {
		for _, pid := range Descendants(p.PID) {
			for _, name := range []string{"cmdline", "environ"} {
				if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/%s", pid, name)); err == nil {
					scan(fmt.Sprintf("%s pid %d %s", p.Name, pid, name), b)
				}
			}
		}
	}
	rep.fact("%d generated secrets (passwords, database URLs), %d session credentials and no private key material, envelope or credential header in %d logs and in the command line and environment of every lab process", len(values), len(sessions), len(logs))
	return rep, nil
}

// WaitProcessGone waits until /proc/<pid> no longer exists. After a SIGKILL the process is not gone at once: the thread group leader can
// already have released its address space (so /proc/<pid>/exe is unreadable and "is it running" says no) while another thread is still
// finishing a write or fsync with the journal's lock file open. A restart in that window finds the state directory locked.
func WaitProcessGone(pid int, bound time.Duration) error {
	deadline := time.Now().Add(bound)
	for {
		if _, err := os.Stat("/proc/" + strconv.Itoa(pid)); os.IsNotExist(err) {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("process %d still exists after %s", pid, bound)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
