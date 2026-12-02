package release

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
)

// Manifest limits. Everything read from a release directory is bounded before it is parsed or hashed.
const (
	SchemaV1            = "sakuraops.release-manifest/v1"
	ProductAgent        = "sakuraops-agent"
	ManifestName        = "manifest.json"
	SignatureName       = "manifest.json.sig"
	MaxManifestBytes    = 64 << 10
	MaxArtefacts        = 16
	MaxArtefactBytes    = 256 << 20
	maxSourceDateEpoch  = 4102444800 // 2100-01-01
	MaturityLab         = "lab"
	MaturityUntested    = "build-only-untested"
	FormatDeb           = "deb"
	FormatRPM           = "rpm"
	FamilyDebian        = "debian"
	FamilyRHEL          = "rhel"
	ArchAMD64           = "amd64"
	ArchARM64           = "arm64"
	SignatureLen        = 64
	maxProtocolMajorMin = 1 << 16
)

// Protocol is an agent protocol version (docs/13-agent-protocol.md).
type Protocol struct {
	Major uint32 `json:"major"`
	Minor uint32 `json:"minor"`
}

// Artefact is one installable file of a release.
type Artefact struct {
	File        string   `json:"file"`
	Format      string   `json:"format"`
	OSFamily    string   `json:"os_family"`
	Arch        string   `json:"arch"`
	Size        int64    `json:"size"`
	SHA256      string   `json:"sha256"`
	MinProtocol Protocol `json:"min_protocol"` // the lowest hub protocol this build can talk to
	Maturity    string   `json:"maturity"`     // lab: built for the lab matrix, no support claim; build-only-untested: compiled, never run
}

// Manifest is the signed document. The signature covers its exact bytes (Canonical). Member order here IS the canonical order.
type Manifest struct {
	Schema          string     `json:"schema"`
	Product         string     `json:"product"`
	Version         string     `json:"version"`
	SourceDateEpoch int64      `json:"source_date_epoch"`
	Commit          string     `json:"commit"`
	GoVersion       string     `json:"go_version"`
	KeyID           string     `json:"key_id"`
	Artefacts       []Artefact `json:"artefacts"`
}

var (
	commitRE    = regexp.MustCompile(`^[0-9a-f]{7,40}$`)
	goVersionRE = regexp.MustCompile(`^go1\.[0-9]{1,3}(\.[0-9]{1,3})?$`)
	keyIDRE     = regexp.MustCompile(`^rel-ed25519:[0-9a-f]{32}$`)
	fileRE      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$`)
	sha256RE    = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Canonical returns the exact bytes that are signed: compact JSON, members in declaration order, no HTML escaping, no trailing
// newline. It validates first, so an invalid manifest never gets canonical bytes.
func (m *Manifest) Canonical() ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return encode(m)
}

func encode(m *Manifest) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(m); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// ParseManifest decodes and validates manifest bytes. It is strict: unknown members, a second JSON value, a missing member, a
// duplicate or differently cased key, whitespace or any other deviation from Canonical are refused, because the bytes that were
// signed must be the bytes that are interpreted. Call it only on bytes whose signature has been verified.
func ParseManifest(b []byte) (*Manifest, error) {
	if len(b) > MaxManifestBytes {
		return nil, fmt.Errorf("manifest: larger than %d bytes", MaxManifestBytes)
	}
	if err := rejectDuplicateKeys(b); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	if dec.More() {
		return nil, errors.New("manifest: trailing data")
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	canon, err := encode(&m)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(canon, b) {
		return nil, errors.New("manifest: not in canonical form (member order, case, whitespace, escaping or a missing member)")
	}
	return &m, nil
}

// Validate checks every member. It does not look at any file.
func (m *Manifest) Validate() error {
	if m.Schema != SchemaV1 {
		return fmt.Errorf("manifest: schema %q is not %q", m.Schema, SchemaV1)
	}
	if m.Product != ProductAgent {
		return fmt.Errorf("manifest: product %q is not %q", m.Product, ProductAgent)
	}
	if _, err := ParseVersion(m.Version); err != nil {
		return fmt.Errorf("manifest: %w", err)
	}
	if m.SourceDateEpoch < 1 || m.SourceDateEpoch > maxSourceDateEpoch {
		return errors.New("manifest: source_date_epoch out of range")
	}
	if !commitRE.MatchString(m.Commit) {
		return errors.New("manifest: commit must be 7..40 lower-case hex digits")
	}
	if !goVersionRE.MatchString(m.GoVersion) {
		return errors.New("manifest: go_version must look like go1.27.4")
	}
	if !keyIDRE.MatchString(m.KeyID) {
		return errors.New("manifest: key_id must look like rel-ed25519:<32 hex>")
	}
	if n := len(m.Artefacts); n < 1 || n > MaxArtefacts {
		return fmt.Errorf("manifest: needs 1..%d artefacts", MaxArtefacts)
	}
	seenFile, seenKind := map[string]bool{}, map[string]bool{}
	if !sort.SliceIsSorted(m.Artefacts, func(i, j int) bool { return m.Artefacts[i].File < m.Artefacts[j].File }) {
		return errors.New("manifest: artefacts must be sorted by file name")
	}
	for i, a := range m.Artefacts {
		if err := a.validate(); err != nil {
			return fmt.Errorf("manifest: artefact %d: %w", i, err)
		}
		kind := a.Format + "/" + a.Arch
		if seenFile[a.File] || seenKind[kind] {
			return fmt.Errorf("manifest: artefact %d duplicates a file or a format/arch pair", i)
		}
		seenFile[a.File], seenKind[kind] = true, true
	}
	return nil
}

func (a Artefact) validate() error {
	if !fileRE.MatchString(a.File) || strings.Contains(a.File, "..") {
		return errors.New("file is not a plain file name")
	}
	switch a.Format {
	case FormatDeb:
		if a.OSFamily != FamilyDebian || !strings.HasSuffix(a.File, ".deb") {
			return errors.New("deb needs os_family debian and a .deb name")
		}
	case FormatRPM:
		if a.OSFamily != FamilyRHEL || !strings.HasSuffix(a.File, ".rpm") {
			return errors.New("rpm needs os_family rhel and a .rpm name")
		}
	default:
		return fmt.Errorf("format %q is not deb or rpm", a.Format)
	}
	switch a.Arch {
	case ArchAMD64:
		if a.Maturity != MaturityLab && a.Maturity != MaturityUntested {
			return errors.New("maturity must be lab or build-only-untested")
		}
	case ArchARM64:
		// arm64 is compiled only; no manifest may claim more until the compatibility matrix has a tested arm64 row (docs/16).
		if a.Maturity != MaturityUntested {
			return errors.New("arm64 must be build-only-untested")
		}
	default:
		return fmt.Errorf("arch %q is not amd64 or arm64", a.Arch)
	}
	if a.Size < 1 || a.Size > MaxArtefactBytes {
		return fmt.Errorf("size must be 1..%d", MaxArtefactBytes)
	}
	if !sha256RE.MatchString(a.SHA256) {
		return errors.New("sha256 must be 64 lower-case hex digits")
	}
	if a.MinProtocol.Major < 1 || a.MinProtocol.Major >= maxProtocolMajorMin || a.MinProtocol.Minor >= maxProtocolMajorMin {
		return errors.New("min_protocol out of range")
	}
	return nil
}

// rejectDuplicateKeys walks the JSON tokens and refuses an object that repeats a member name (encoding/json would keep the last
// one silently, so two parsers could read two different documents out of the same signed bytes).
func rejectDuplicateKeys(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	type frame struct {
		obj  bool
		keys map[string]bool
		want bool // next token is a key
	}
	var stack []frame
	for {
		tok, err := dec.Token()
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return fmt.Errorf("manifest: %w", err)
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{':
				stack = append(stack, frame{obj: true, keys: map[string]bool{}, want: true})
			case '[':
				stack = append(stack, frame{})
			default:
				stack = stack[:len(stack)-1]
				if n := len(stack); n > 0 && stack[n-1].obj {
					stack[n-1].want = true
				}
			}
			continue
		}
		n := len(stack)
		if n == 0 || !stack[n-1].obj {
			continue
		}
		f := &stack[n-1]
		if f.want {
			k, _ := tok.(string)
			if f.keys[k] {
				return fmt.Errorf("manifest: duplicate member %q", k)
			}
			f.keys[k] = true
			f.want = false
		} else {
			f.want = true
		}
	}
}
