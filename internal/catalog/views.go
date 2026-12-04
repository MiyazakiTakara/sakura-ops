package catalog

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

// Availability of a version in the catalog. Computed in one place (task.Availability).
type Availability struct {
	Runnable bool
	Reason   string // empty when runnable
	// BlockedBy is "simulator_disabled" when the simulator switch is off and the task has a simulator action (Reason is then adapter_not_accepted).
	BlockedBy string
}

// Summary is one catalog entry: the task and its latest published version.
type Summary struct {
	Slug          string
	Source        string
	Name          string
	LatestVersion int
	Digest        string
	Risk          string
	Availability  Availability
	Retired       bool
	PublishedAt   time.Time
}

// VersionSummary is one published version in the list of a task.
type VersionSummary struct {
	Version      int
	Name         string
	Digest       string
	Risk         string
	Capabilities []string
	Availability Availability
	PublishedAt  time.Time
	PublishedBy  string // user id; empty for builtin
}

// TaskView is a task with all its published versions, newest first.
type TaskView struct {
	Slug      string
	Source    string
	Retired   bool
	RetiredAt *time.Time
	CreatedAt time.Time
	Versions  []VersionSummary
}

// InputView is an input of a definition, for form generation. Default is nil and HasDefault
// false for a required input.
type InputView struct {
	Name       string
	Type       string
	Label      string
	Required   bool
	HasDefault bool
	Default    any
	Enum       []any
}

// StepView is a step of a definition.
type StepView struct {
	ID          string
	Action      string
	Version     int
	Conditional bool
}

// DefinitionView is a definition as the API shows it: the canonical JSON model plus what a
// form and a catalog card need.
type DefinitionView struct {
	Slug         string
	Version      int
	Name         string
	Description  string
	Digest       string
	Risk         string
	Capabilities []string
	Availability Availability
	Inputs       []InputView
	Steps        []StepView
	Document     map[string]any // the canonical model
}

// VersionView is a published version.
type VersionView struct {
	DefinitionView
	Source      string
	Retired     bool
	PublishedAt time.Time
	PublishedBy string
}

// canonDoc is the part of the canonical model the views read.
type canonDoc struct {
	Metadata struct {
		ID          string `json:"id"`
		Version     int    `json:"version"`
		Name        string `json:"name"`
		Description string `json:"description"`
	} `json:"metadata"`
	Inputs map[string]struct {
		Type    string            `json:"type"`
		Label   string            `json:"label"`
		Default json.RawMessage   `json:"default"`
		Enum    []json.RawMessage `json:"enum"`
	} `json:"inputs"`
	Steps []struct {
		ID      string          `json:"id"`
		Action  string          `json:"action"`
		Version int             `json:"version"`
		When    json.RawMessage `json:"when"`
	} `json:"steps"`
}

// refsOrActions prefers the version-qualified references (the stored ids alone cannot tell versions of one action apart).
func refsOrActions(r VersionRow) []string {
	if len(r.ActionRefs) > 0 {
		return r.ActionRefs
	}
	return r.Actions
}

func availability(m task.SimulatorMode, actions []string) Availability {
	ok, reason := task.AvailabilityFor(m)(actions)
	if reason == task.ReasonSimulatorDisabled {
		// The API keeps its reason vocabulary (additive-only contract): the switch is a separate field.
		return Availability{Runnable: ok, Reason: task.ReasonAdapterNotAccepted, BlockedBy: task.ReasonSimulatorDisabled}
	}
	return Availability{Runnable: ok, Reason: reason}
}

func digestMatches(canonical []byte, digest string) bool {
	sum := sha256.Sum256(canonical)
	want := "sha256:" + hex.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(want), []byte(digest)) == 1
}

// viewOfCanonical builds the definition view from canonical bytes. It reads the stored
// document and never consults the action registry, so a version published earlier stays
// readable whatever a later release does to the registry.
func viewOfCanonical(m task.SimulatorMode, canonical []byte, digest, risk string, caps, actions []string) (DefinitionView, error) {
	var doc canonDoc
	if err := json.Unmarshal(canonical, &doc); err != nil {
		return DefinitionView{}, fmt.Errorf("%w: %v", ErrIntegrity, err)
	}
	dec := json.NewDecoder(bytes.NewReader(canonical))
	dec.UseNumber()
	var full map[string]any
	if err := dec.Decode(&full); err != nil {
		return DefinitionView{}, fmt.Errorf("%w: %v", ErrIntegrity, err)
	}
	v := DefinitionView{
		Slug: doc.Metadata.ID, Version: doc.Metadata.Version, Name: doc.Metadata.Name, Description: doc.Metadata.Description,
		Digest: digest, Risk: risk, Capabilities: append([]string{}, caps...), Availability: availability(m, task.ActionRefsOf(canonical)),
		Inputs: []InputView{}, Steps: make([]StepView, 0, len(doc.Steps)), Document: full,
	}
	names := make([]string, 0, len(doc.Inputs))
	for n := range doc.Inputs {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		in := doc.Inputs[n]
		iv := InputView{Name: n, Type: in.Type, Label: in.Label, Required: len(in.Default) == 0, Enum: []any{}}
		if len(in.Default) > 0 {
			iv.HasDefault = true
			if err := json.Unmarshal(in.Default, &iv.Default); err != nil {
				return DefinitionView{}, fmt.Errorf("%w: %v", ErrIntegrity, err)
			}
		}
		for _, e := range in.Enum {
			var x any
			if err := json.Unmarshal(e, &x); err != nil {
				return DefinitionView{}, fmt.Errorf("%w: %v", ErrIntegrity, err)
			}
			iv.Enum = append(iv.Enum, x)
		}
		v.Inputs = append(v.Inputs, iv)
	}
	for _, s := range doc.Steps {
		v.Steps = append(v.Steps, StepView{ID: s.ID, Action: s.Action, Version: s.Version, Conditional: len(s.When) > 0})
	}
	return v, nil
}

// versionView verifies the row against its own digest and builds the view.
func versionView(m task.SimulatorMode, r VersionRow) (VersionView, error) {
	if !digestMatches(r.Canonical, r.Digest) {
		return VersionView{}, ErrIntegrity
	}
	d, err := viewOfCanonical(m, r.Canonical, r.Digest, r.Risk, r.Capabilities, r.Actions)
	if err != nil {
		return VersionView{}, err
	}
	if d.Slug != r.Slug || d.Version != r.Version {
		return VersionView{}, ErrIntegrity
	}
	return VersionView{DefinitionView: d, Source: r.Source, Retired: r.Retired, PublishedAt: r.PublishedAt, PublishedBy: r.PublishedBy}, nil
}

// previewOf is the definition view of a freshly compiled definition (validate, draft).
func previewOf(m task.SimulatorMode, def *task.Definition) (DefinitionView, error) {
	return viewOfCanonical(m, def.Canonical, def.Digest, string(def.Risk), def.Capabilities, def.Task.Actions())
}
