package profiles

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

// Closed vocabulary of the typed, non-secret defaults (MVP). Ranges are mirrored by the insert
// trigger of profile_versions (migration 00009).
const (
	KeyDiskWarnPercent       = "disk_warn_percent"
	KeyDiskCritPercent       = "disk_crit_percent"
	KeyLoadWarnPerCPU        = "load_warn_per_cpu"
	KeyObservationTTLMinutes = "observation_ttl_minutes"
	MaxRiskD0                = "D0"
	APIVersion               = "sakuraops/v1"
	KindProfile              = "Profile"
	maxTasks                 = 32
	maxDescription           = 500
	maxNameRunes             = 120
	maxDocumentBytes         = 65536
)

// ReservedPrefixes is the namespace of the builtin profiles: a custom profile slug may not start
// with one (CHECK on profiles). Every embedded builtin slug must start with one (unit test).
var ReservedPrefixes = []string{"linux-", "sakura-", "builtin-"}

var slugForm = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,62}$`)
var digestForm = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// Defaults are the typed settings a profile may set. nil means "not set by this profile".
type Defaults struct {
	DiskWarnPercent       *int
	DiskCritPercent       *int
	LoadWarnPerCPU        *int
	ObservationTTLMinutes *int
}

// TaskRef pins one published task version.
type TaskRef struct {
	Slug    string
	Version int
	Digest  string
}

// Definition is a compiled profile document with its canonical bytes and digest.
type Definition struct {
	Slug        string
	Version     int
	Name        string
	Description string
	Defaults    Defaults
	MaxRisk     string
	Tasks       []TaskRef
	Canonical   []byte
	Digest      string
}

// ReservedSlug reports whether slug is inside the builtin namespace.
func ReservedSlug(slug string) bool {
	for _, p := range ReservedPrefixes {
		if strings.HasPrefix(slug, p) {
			return true
		}
	}
	return false
}

type rawDoc struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Metadata   struct {
		ID          string `json:"id"`
		Version     int    `json:"version"`
		Name        string `json:"name"`
		Description string `json:"description"`
	} `json:"metadata"`
	Defaults struct {
		DiskWarnPercent       *int `json:"disk_warn_percent"`
		DiskCritPercent       *int `json:"disk_crit_percent"`
		LoadWarnPerCPU        *int `json:"load_warn_per_cpu"`
		ObservationTTLMinutes *int `json:"observation_ttl_minutes"`
	} `json:"defaults"`
	Policy struct {
		MaxRisk string `json:"max_risk"`
	} `json:"policy"`
	Tasks []struct {
		ID      string `json:"id"`
		Version int    `json:"version"`
		Digest  string `json:"digest"`
	} `json:"tasks"`
}

// Resolver returns the digest of a published task version (false when it is not known).
type Resolver func(slug string, version int) (digest string, ok bool)

// Compile parses a profile document (strict JSON: unknown fields refused), validates it and
// freezes it as canonical RFC 8785 bytes. Task references are pinned by the digest resolve
// returns; a document that carries its own digest must agree with it. Nothing is stored.
func Compile(src []byte, resolve Resolver) (*Definition, error) {
	if len(src) == 0 || len(src) > maxDocumentBytes {
		return nil, errors.New("profile: document size out of range")
	}
	dec := json.NewDecoder(bytes.NewReader(src))
	dec.DisallowUnknownFields()
	var raw rawDoc
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("profile: %w", err)
	}
	if dec.More() {
		return nil, errors.New("profile: trailing data")
	}
	bad := func(msg string) (*Definition, error) { return nil, errors.New("profile: " + msg) }
	if raw.APIVersion != APIVersion || raw.Kind != KindProfile {
		return bad("apiVersion must be sakuraops/v1 and kind Profile")
	}
	m := raw.Metadata
	if !slugForm.MatchString(m.ID) {
		return bad("metadata.id is not a valid slug")
	}
	if m.Version < 1 {
		return bad("metadata.version must be at least 1")
	}
	if n := utf8.RuneCountInString(m.Name); !utf8.ValidString(m.Name) || n < 1 || n > maxNameRunes {
		return bad("metadata.name must be 1 to 120 characters")
	}
	if !utf8.ValidString(m.Description) || utf8.RuneCountInString(m.Description) > maxDescription {
		return bad("metadata.description is too long")
	}
	for _, r := range m.Name + m.Description {
		if r < ' ' || r == 0x7f {
			return bad("control characters are not allowed")
		}
	}
	if raw.Policy.MaxRisk != MaxRiskD0 {
		return bad("policy.max_risk must be D0")
	}
	d := Defaults{DiskWarnPercent: raw.Defaults.DiskWarnPercent, DiskCritPercent: raw.Defaults.DiskCritPercent,
		LoadWarnPerCPU: raw.Defaults.LoadWarnPerCPU, ObservationTTLMinutes: raw.Defaults.ObservationTTLMinutes}
	inRange := func(p *int, lo, hi int) bool { return p == nil || (*p >= lo && *p <= hi) }
	if !inRange(d.DiskWarnPercent, 50, 99) || !inRange(d.DiskCritPercent, 51, 100) ||
		!inRange(d.LoadWarnPerCPU, 1, 64) || !inRange(d.ObservationTTLMinutes, 5, 1440) {
		return bad("a default is out of range")
	}
	if (d.DiskWarnPercent == nil) != (d.DiskCritPercent == nil) || (d.DiskWarnPercent != nil && *d.DiskWarnPercent >= *d.DiskCritPercent) {
		return bad("disk_warn_percent and disk_crit_percent are set together and warn is below crit")
	}
	if len(raw.Tasks) < 1 || len(raw.Tasks) > maxTasks {
		return bad("tasks must list 1 to 32 pinned task versions")
	}
	seen := map[string]bool{}
	refs := make([]TaskRef, 0, len(raw.Tasks))
	for _, t := range raw.Tasks {
		if !slugForm.MatchString(t.ID) || t.Version < 1 || seen[t.ID] {
			return bad("malformed or duplicate task reference " + t.ID)
		}
		seen[t.ID] = true
		dg, ok := resolve(t.ID, t.Version)
		if !ok {
			return bad("task reference " + t.ID + " does not name a published task version")
		}
		if t.Digest != "" && (!digestForm.MatchString(t.Digest) || t.Digest != dg) {
			return bad("task reference " + t.ID + " has a digest that does not match the published version")
		}
		refs = append(refs, TaskRef{Slug: t.ID, Version: t.Version, Digest: dg})
	}
	def := &Definition{Slug: m.ID, Version: m.Version, Name: m.Name, Description: m.Description, Defaults: d, MaxRisk: raw.Policy.MaxRisk, Tasks: refs}
	var err error
	def.Canonical, def.Digest, err = task.Canonicalize(def.model())
	if err != nil {
		return nil, fmt.Errorf("profile: %w", err)
	}
	return def, nil
}

// model is the canonical JSON model: defaults that are not set are absent, never null.
func (d *Definition) model() map[string]any {
	meta := map[string]any{"id": d.Slug, "version": int64(d.Version), "name": d.Name}
	if d.Description != "" {
		meta["description"] = d.Description
	}
	defs := map[string]any{}
	set := func(k string, p *int) {
		if p != nil {
			defs[k] = int64(*p)
		}
	}
	set(KeyDiskWarnPercent, d.Defaults.DiskWarnPercent)
	set(KeyDiskCritPercent, d.Defaults.DiskCritPercent)
	set(KeyLoadWarnPerCPU, d.Defaults.LoadWarnPerCPU)
	set(KeyObservationTTLMinutes, d.Defaults.ObservationTTLMinutes)
	tasks := make([]any, 0, len(d.Tasks))
	for _, t := range d.Tasks {
		tasks = append(tasks, map[string]any{"id": t.Slug, "version": int64(t.Version), "digest": t.Digest})
	}
	return map[string]any{"apiVersion": APIVersion, "kind": KindProfile, "metadata": meta, "defaults": defs,
		"policy": map[string]any{"max_risk": d.MaxRisk}, "tasks": tasks}
}
