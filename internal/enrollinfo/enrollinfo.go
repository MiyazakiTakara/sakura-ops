// Package enrollinfo is the PUBLIC enrollment information the hub shows an administrator who adds a server (NEXT-026): where the host
// reaches the enrollment listener and the gateway, the fingerprints of the CAs and the command-signing keys it must pin, and the release
// key and verifier the installer checks. It is read once from a file named by the operator (-enrollment-info-file) and holds no secret:
// no token, no key, no password, no private path. Every value is validated against the same pattern the installer script
// (deployment/enroll/sakuraops-enroll.sh) applies to the matching option, so a value that is interpolated into a command line cannot carry
// a quote, a space or a shell metacharacter. A missing file is not an error: the answer says which values are not configured and the
// panel then refuses to invent them.
package enrollinfo

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
)

// MaxFileBytes bounds the file: a public description of a handful of values.
const MaxFileBytes = 16 << 10

// MaxTrustKeys is the number of command-signing keys the installer accepts.
const MaxTrustKeys = 8

// TrustKey is a pinned command-signing public key: its id and the 32 raw bytes as lower-case hex.
type TrustKey struct {
	KeyID     string `json:"key_id"`
	PublicKey string `json:"public_key"`
}

// Info is the document. Every member is optional; Missing says what the install command lacks.
type Info struct {
	ControllerURL     string     `json:"controller_url,omitempty"`
	ControllerCASHA   string     `json:"controller_ca_sha256,omitempty"`
	GatewayAddress    string     `json:"gateway_address,omitempty"`
	GatewayServerName string     `json:"gateway_server_name,omitempty"`
	GatewayCASHA      string     `json:"gateway_ca_sha256,omitempty"`
	TrustKeys         []TrustKey `json:"trust_keys,omitempty"`
	ReleaseKeyID      string     `json:"release_key_id,omitempty"`
	VerifierSHA       string     `json:"verifier_sha256,omitempty"`
	MinVersion        string     `json:"min_version,omitempty"`
}

var (
	controllerRE = regexp.MustCompile(`^https://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(:[0-9]{1,5})?$`)
	addressRE    = regexp.MustCompile(`^([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\]):[0-9]{1,5}$`)
	serverNameRE = regexp.MustCompile(`^[A-Za-z0-9.:-]{1,253}$`)
	hex64RE      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	releaseKeyRE = regexp.MustCompile(`^rel-ed25519:[0-9a-f]{32}$`)
	versionRE    = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$`)
	keyIDRE      = regexp.MustCompile(`^ed25519:[0-9a-f]{32}$`)
)

// Values the install command of the installer needs, by name (the contract's `missing` vocabulary).
const (
	MissingController = "controller_url"
	MissingGateway    = "gateway_address"
	MissingServerName = "gateway_server_name"
	MissingTrustKeys  = "trust_keys"
	MissingMinVersion = "min_version"
)

// portOK reports whether the digits after the last colon are a port from 1 to 65535.
func portOK(s string) bool {
	i := strings.LastIndexByte(s, ':')
	if i < 0 {
		return false
	}
	n := 0
	for _, c := range s[i+1:] {
		n = n*10 + int(c-'0')
		if n > 65535 {
			return false
		}
	}
	return n >= 1
}

// Validate checks every present value; the first problem is returned with the member's name, never with the value.
func (i Info) Validate() error {
	for _, c := range []struct {
		name, v string
		re      *regexp.Regexp
	}{
		{"controller_url", i.ControllerURL, controllerRE},
		{"controller_ca_sha256", i.ControllerCASHA, hex64RE},
		{"gateway_address", i.GatewayAddress, addressRE},
		{"gateway_server_name", i.GatewayServerName, serverNameRE},
		{"gateway_ca_sha256", i.GatewayCASHA, hex64RE},
		{"release_key_id", i.ReleaseKeyID, releaseKeyRE},
		{"verifier_sha256", i.VerifierSHA, hex64RE},
		{"min_version", i.MinVersion, versionRE},
	} {
		if c.v != "" && !c.re.MatchString(c.v) {
			return fmt.Errorf("enrollment info: %s has the wrong shape", c.name)
		}
	}
	if rest := strings.TrimPrefix(i.ControllerURL, "https://"); i.ControllerURL != "" {
		// A bracketed IPv6 host has colons of its own: only what follows the closing bracket is a port.
		hostPort := rest
		if strings.HasPrefix(rest, "[") {
			hostPort = rest[strings.IndexByte(rest, ']')+1:]
		}
		if strings.Contains(hostPort, ":") && !portOK(hostPort) {
			return errors.New("enrollment info: controller_url has a port out of range")
		}
	}
	if i.GatewayAddress != "" && !portOK(i.GatewayAddress) {
		return errors.New("enrollment info: gateway_address has a port out of range")
	}
	if len(i.TrustKeys) > MaxTrustKeys {
		return fmt.Errorf("enrollment info: at most %d trust_keys", MaxTrustKeys)
	}
	seen := map[string]bool{}
	for n, k := range i.TrustKeys {
		raw, err := hex.DecodeString(k.PublicKey)
		if !hex64RE.MatchString(k.PublicKey) || err != nil || len(raw) != 32 {
			return fmt.Errorf("enrollment info: trust_keys[%d].public_key must be 64 lower-case hex digits", n)
		}
		if !keyIDRE.MatchString(k.KeyID) {
			return fmt.Errorf("enrollment info: trust_keys[%d].key_id has the wrong shape", n)
		}
		// The id is derived from the key (docs/dev/signing.md): a pair that does not match is a typing mistake that the agent would refuse later.
		sum := sha256.Sum256(raw)
		if want := "ed25519:" + hex.EncodeToString(sum[:])[:32]; k.KeyID != want {
			return fmt.Errorf("enrollment info: trust_keys[%d].key_id does not belong to its public_key", n)
		}
		if seen[k.KeyID] {
			return fmt.Errorf("enrollment info: trust_keys[%d] repeats a key", n)
		}
		seen[k.KeyID] = true
	}
	return nil
}

// Missing lists what the install command of the installer needs and this document does not have, in a stable order.
func (i Info) Missing() []string {
	out := []string{}
	if i.ControllerURL == "" {
		out = append(out, MissingController)
	}
	if i.GatewayAddress == "" {
		out = append(out, MissingGateway)
	}
	if i.GatewayServerName == "" {
		out = append(out, MissingServerName)
	}
	if len(i.TrustKeys) == 0 {
		out = append(out, MissingTrustKeys)
	}
	if i.MinVersion == "" {
		out = append(out, MissingMinVersion)
	}
	return out
}

// Parse reads the JSON document strictly: unknown members, trailing data and invalid values are errors.
func Parse(r io.Reader) (Info, error) {
	raw, err := io.ReadAll(io.LimitReader(r, MaxFileBytes+1))
	if err != nil {
		return Info{}, fmt.Errorf("enrollment info: %w", err)
	}
	if len(raw) > MaxFileBytes {
		return Info{}, errors.New("enrollment info: file is too large")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var i Info
	if err := dec.Decode(&i); err != nil {
		return Info{}, errors.New("enrollment info: not a valid document")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Info{}, errors.New("enrollment info: trailing data after the document")
	}
	if err := i.Validate(); err != nil {
		return Info{}, err
	}
	return i, nil
}

// Load reads the file: a regular file, not a link.
func Load(path string) (Info, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return Info{}, fmt.Errorf("enrollment info: %w", err)
	}
	if !st.Mode().IsRegular() {
		return Info{}, errors.New("enrollment info: the path is not a regular file")
	}
	f, err := os.Open(path) // #nosec G304 -- the operator's own flag
	if err != nil {
		return Info{}, fmt.Errorf("enrollment info: %w", err)
	}
	defer f.Close()
	return Parse(f)
}
