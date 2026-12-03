// Package config loads and checks the agent's configuration file and its state directory. The format is JSON
// (strict: unknown members are refused), not TOML: the standard library parses it and no dependency enters a binary that
// runs on every host. docs/05-enrollment.md names /etc/sakuraops/agent.toml as a proposal; the file name and
// format are fixed by the distribution ADR, and P08 (enrollment) writes this file.
//
// The file holds no secret: pinned PUBLIC keys, host id, agent id, the local policy. The agent's own private key and
// certificate (P08) live in the state directory, never here.
package config

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"github.com/MiyazakiTakara/sakura-ops/internal/agent/core"
	"github.com/MiyazakiTakara/sakura-ops/internal/signing"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

// Defaults.
const (
	DefaultStateDir = "/var/lib/sakuraops-agent"
	maxConfigBytes  = 64 << 10
	maxAllow        = 16
)

// nilUUID is the placeholder host_id of the packaged skeleton configuration (deployment/package/agent/agent.json).
const nilUUID = "00000000-0000-0000-0000-000000000000"

var uuidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// TrustKey is one pinned public key.
type TrustKey struct {
	KeyID     string `json:"key_id"`
	PublicKey string `json:"public_key"` // hex of the 32 raw bytes
}

// Allowed is one entry of the local allow-list.
type Allowed struct {
	ActionID string `json:"action_id"`
	Version  int64  `json:"version"`
}

// File is the JSON document.
type File struct {
	StateDir  string     `json:"state_dir"`
	HostID    string     `json:"host_id"`
	AgentID   string     `json:"agent_id"` // empty until enrollment: the agent then refuses every command
	TrustKeys []TrustKey `json:"trust_keys"`
	Allow     *[]Allowed `json:"allow"` // absent: exactly agent.ping@1, agent.version@1 and linux.facts@1 (the D0 actions, as the installer writes them); present and empty: nothing
	// Simulator registers the test simulator adapter (sakura.simulator.echo@1). Default false (issue #105): the adapter is then not
	// compiled into the registry, is never reported in Hello and cannot be allow-listed (the configuration is refused).
	Simulator     bool `json:"simulator"`
	MaxConcurrent int  `json:"max_concurrent"`
	MaxSkewSecs   int  `json:"max_skew_seconds"`
	// CertFile and CABundle (both absolute paths, both optional until enrollment) name the agent's client certificate and the
	// pinned CA bundle that must have issued it (NEXT-017a). When CertFile is set, CABundle and AgentID are required and
	// LoadIdentity cross-checks the certificate with agent_id, host_id and the private key in the state directory.
	CertFile string `json:"cert_file"`
	CABundle string `json:"ca_bundle"`
	// Gateway is where the agent connects (NEXT-017b). Absent: the agent runs its core and does not connect (not enrolled yet).
	Gateway *Gateway `json:"gateway"`
}

// Gateway names the agent gateway. The server certificate must chain to ServerCA (a pinned file, a CA SEPARATE from the agent
// CA) and carry ServerName (a DNS name or an IP address); there is no insecure option and no default.
type Gateway struct {
	Address    string `json:"address"`     // host:port
	ServerName string `json:"server_name"` // verified against the server certificate
	ServerCA   string `json:"server_ca"`   // absolute path of the pinned server CA bundle
}

// Loaded is a validated configuration.
type Loaded struct {
	File
	Trust signing.TrustSet
	Allow []core.AllowedAction
}

// Load reads and validates the file at path. The file must be a regular file (not a symlink), at most 64 KiB, owned
// by root or the current user and not writable by group or others (a writable trust configuration lets another
// local user choose which keys the agent trusts).
func Load(path string) (*Loaded, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	sys, _ := st.Sys().(*syscall.Stat_t)
	if !st.Mode().IsRegular() || sys == nil {
		return nil, errors.New("config: not a regular file")
	}
	if st.Mode().Perm()&0o022 != 0 {
		return nil, errors.New("config: must not be writable by group or others")
	}
	if int(sys.Uid) != 0 && int(sys.Uid) != os.Geteuid() {
		return nil, errors.New("config: must be owned by root or by the agent user")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxConfigBytes {
		return nil, errors.New("config: file too large")
	}
	return Parse(b)
}

// Parse validates a configuration document (no file checks).
func Parse(b []byte) (*Loaded, error) {
	var fl File
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&fl); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if dec.More() {
		return nil, errors.New("config: trailing data")
	}
	if fl.StateDir == "" {
		fl.StateDir = DefaultStateDir
	}
	if fl.StateDir[0] != '/' {
		return nil, errors.New("config: state_dir must be an absolute path")
	}
	if !uuidRE.MatchString(fl.HostID) {
		return nil, errors.New("config: host_id must be a lower-case UUID")
	}
	if fl.HostID == nilUUID {
		return nil, errors.New("config: host_id is the all-zero placeholder UUID; the installer must write the host's real id")
	}
	if fl.AgentID != "" && !uuidRE.MatchString(fl.AgentID) {
		return nil, errors.New("config: agent_id must be empty or a lower-case UUID")
	}
	for name, p := range map[string]string{"cert_file": fl.CertFile, "ca_bundle": fl.CABundle} {
		if p != "" && p[0] != '/' {
			return nil, fmt.Errorf("config: %s must be an absolute path", name)
		}
	}
	if fl.CertFile != "" && (fl.CABundle == "" || fl.AgentID == "") {
		return nil, errors.New("config: cert_file needs ca_bundle and agent_id")
	}
	if fl.CertFile == "" && fl.CABundle != "" {
		return nil, errors.New("config: ca_bundle without cert_file")
	}
	if g := fl.Gateway; g != nil {
		if fl.CertFile == "" {
			return nil, errors.New("config: gateway needs cert_file (an enrolled agent)")
		}
		// host:port, split by hand: the configuration package imports no network package.
		i := strings.LastIndex(g.Address, ":")
		host, port := "", ""
		if i > 0 {
			host, port = strings.Trim(g.Address[:i], "[]"), g.Address[i+1:]
		}
		pn, perr := strconv.Atoi(port)
		if host == "" || strings.ContainsAny(host, " /\\") || perr != nil || pn < 1 || pn > 65535 {
			return nil, errors.New("config: gateway.address must be host:port")
		}
		if g.ServerName == "" || len(g.ServerName) > 253 || strings.ContainsAny(g.ServerName, " /\\*") {
			return nil, errors.New("config: gateway.server_name must be a DNS name or IP address without wildcards")
		}
		if g.ServerCA == "" || g.ServerCA[0] != '/' {
			return nil, errors.New("config: gateway.server_ca must be an absolute path")
		}
	}
	if fl.MaxConcurrent == 0 {
		fl.MaxConcurrent = 1
	}
	if fl.MaxConcurrent != 1 {
		return nil, errors.New("config: max_concurrent must be 1 in this release")
	}
	if fl.MaxSkewSecs == 0 {
		fl.MaxSkewSecs = signing.MaxSkew
	}
	if fl.MaxSkewSecs < 1 || fl.MaxSkewSecs > signing.MaxSkew {
		return nil, fmt.Errorf("config: max_skew_seconds must be 1..%d", signing.MaxSkew)
	}
	if n := len(fl.TrustKeys); n < 1 || n > signing.MaxTrustedKeys {
		return nil, errors.New("config: trust_keys needs 1 to 8 entries")
	}
	var pubs []ed25519.PublicKey
	for _, k := range fl.TrustKeys {
		raw, err := hex.DecodeString(k.PublicKey)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, errors.New("config: trust key is not 32 bytes of hex")
		}
		if got := signing.KeyID(raw); got != k.KeyID {
			return nil, fmt.Errorf("config: key_id %q does not match its public key", k.KeyID)
		}
		pubs = append(pubs, raw)
	}
	ts, err := signing.NewTrustSet(pubs...)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	allowed := []Allowed{{ActionID: "agent.ping", Version: 1}, {ActionID: "agent.version", Version: 1}, {ActionID: "linux.facts", Version: 1}}
	if fl.Allow != nil {
		allowed = *fl.Allow
	}
	if len(allowed) > maxAllow {
		return nil, errors.New("config: allow has too many entries")
	}
	out := &Loaded{File: fl, Trust: ts}
	seen := map[Allowed]bool{}
	for _, a := range allowed {
		if strings.HasPrefix(a.ActionID, task.SimulatorPrefix) && !fl.Simulator {
			return nil, errors.New(`config: allow names a simulator action but "simulator" is not true (the simulator is disabled by default; it is for dev and lab only)`)
		}
		if a.ActionID == "" || a.Version < 1 || seen[a] {
			return nil, errors.New("config: invalid or duplicate allow entry")
		}
		seen[a] = true
		out.Allow = append(out.Allow, core.AllowedAction{ID: a.ActionID, Version: a.Version})
	}
	return out, nil
}

// CheckStateDir verifies the state directory: absolute, a real directory (not a symlink, also not through the last
// element), owned by euid, mode exactly 0700. It does not create or repair anything.
func CheckStateDir(path string, euid int) error {
	st, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("state dir: %w", err)
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return errors.New("state dir: is a symlink")
	}
	if !st.IsDir() {
		return errors.New("state dir: not a directory")
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || int(sys.Uid) != euid {
		return errors.New("state dir: not owned by the agent user")
	}
	if st.Mode().Perm() != 0o700 {
		return fmt.Errorf("state dir: mode is %04o, must be 0700", st.Mode().Perm())
	}
	return nil
}

// RefuseRoot returns an error when the process runs with uid or effective uid 0. There is no override: the agent
// is a non-root service (docs/05-enrollment.md), and the lab has unprivileged users.
func RefuseRoot(euid, uid func() int) error {
	if euid() == 0 || uid() == 0 {
		return errors.New("refusing to run as root: use the unprivileged sakuraops-agent user")
	}
	return nil
}
