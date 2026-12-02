package server

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/MiyazakiTakara/sakura-ops/internal/agentproto/agentv1"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

var factsCmd = Command{ID: "c", Envelope: []byte(`{"action_id":"linux.facts","action_version":1,"timeout_seconds":10}`)}

const goodFacts = `{"outputs":{"os_id":"ubuntu","os_version":"24.04","kernel":"6.8.0-45-generic","arch":"amd64","uptime_seconds":86400,` +
	`"boot_id":"0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d","status":"ok","error_code":"","changed":false,"observed_at":"2026-03-04T05:06:07Z",` +
	`"adapter_id":"linux-common","adapter_version":"1"}}`

func TestFactsAreRecordedOnlyFromACompleteSucceededLinuxFactsResult(t *testing.T) {
	t.Parallel()
	s := srvForResults(t)
	ok := func(c Command, body string) *HostFacts {
		return s.checkResult(c, result(pb.CommandResult_OUTCOME_SUCCEEDED, pb.CommandResult_EFFECT_NONE, body)).Facts
	}
	f := ok(factsCmd, goodFacts)
	if f == nil || f.OSID != "ubuntu" || f.OSVersion != "24.04" || f.Arch != "amd64" || f.UptimeSeconds != 86400 || f.Kernel != "6.8.0-45-generic" {
		t.Fatalf("facts = %+v", f)
	}
	if rep := s.checkResult(factsCmd, result(pb.CommandResult_OUTCOME_SUCCEEDED, pb.CommandResult_EFFECT_NONE, goodFacts)); rep.Final.Status != StatusSucceeded {
		t.Fatalf("%+v", rep.Final)
	}
	cut := func(s string) string { return strings.Replace(goodFacts, s, "", 1) }
	for name, body := range map[string]string{
		"partial status":     strings.Replace(goodFacts, `"status":"ok"`, `"status":"partial"`, 1),
		"missing boot_id":    cut(`"boot_id":"0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",`),
		"missing uptime":     cut(`"uptime_seconds":86400,`),
		"missing os_version": cut(`"os_version":"24.04",`),
		"injected os_id":     strings.Replace(goodFacts, `"os_id":"ubuntu"`, `"os_id":"$(rm -rf /)"`, 1),
		"upper-case os_id":   strings.Replace(goodFacts, `"os_id":"ubuntu"`, `"os_id":"Ubuntu"`, 1),
		"space in kernel":    strings.Replace(goodFacts, `6.8.0-45-generic`, `6.8 0`, 1),
		"unknown arch":       strings.Replace(goodFacts, `"arch":"amd64"`, `"arch":"vax"`, 1),
		"bad boot_id":        strings.Replace(goodFacts, `0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d`, `not-a-uuid`, 1),
		"negative uptime":    strings.Replace(goodFacts, `86400`, `-1`, 1),
		"huge uptime":        strings.Replace(goodFacts, `86400`, `9999999999999`, 1),
	} {
		if got := ok(factsCmd, body); got != nil {
			t.Errorf("%s: recorded %+v", name, got)
		}
	}
	// Other actions never write facts, even with the same outputs; a failed outcome never does either; neither does version 2.
	echoLike := Command{ID: "c", Envelope: []byte(`{"action_id":"agent.version","action_version":1,"timeout_seconds":10}`)}
	if got := ok(echoLike, goodFacts); got != nil {
		t.Errorf("another action wrote facts: %+v", got)
	}
	if rep := s.checkResult(factsCmd, result(pb.CommandResult_OUTCOME_FAILED, pb.CommandResult_EFFECT_NONE, `{"code":"action_error"}`)); rep.Facts != nil {
		t.Error("a failed result wrote facts")
	}
	// An outputs member the contract does not declare makes the result invalid: nothing is recorded.
	bad := strings.Replace(goodFacts, `"os_id":"ubuntu",`, `"os_id":"ubuntu","hostname":"x",`, 1)
	if rep := s.checkResult(factsCmd, result(pb.CommandResult_OUTCOME_SUCCEEDED, pb.CommandResult_EFFECT_NONE, bad)); rep.Facts != nil || rep.Final.Reason != ReasonResultInvalid {
		t.Errorf("undeclared output: %+v", rep)
	}
	// No observed_at on the wire: no facts.
	r := result(pb.CommandResult_OUTCOME_SUCCEEDED, pb.CommandResult_EFFECT_NONE, goodFacts)
	r.ObservedAt = nil
	if rep := s.checkResult(factsCmd, r); rep.Facts != nil {
		t.Error("facts without an observation time")
	}
}

func TestObservedAtOutsideTheWindowStoresTheResultButNoFact(t *testing.T) {
	t.Parallel()
	s := srvForResults(t)
	mk := func(sec int64) *pb.CommandResult {
		r := result(pb.CommandResult_OUTCOME_SUCCEEDED, pb.CommandResult_EFFECT_NONE, goodFacts)
		r.ObservedAt = &timestamppb.Timestamp{Seconds: sec}
		return r
	}
	now := time.Now()
	for name, sec := range map[string]int64{
		"seconds = 1e13 (not representable)": 1e13,
		"negative beyond the year 1":         -1e13,
		"two days ago":                       now.Add(-48 * time.Hour).Unix(),
		"two days ahead":                     now.Add(48 * time.Hour).Unix(),
	} {
		rep := s.checkResult(factsCmd, mk(sec))
		if rep.Final == nil || rep.Final.Status != StatusSucceeded || rep.Facts != nil {
			t.Errorf("%s: final %+v facts %+v (the result must be stored and succeeded, without a fact)", name, rep.Final, rep.Facts)
		}
		var top map[string]any
		if err := json.Unmarshal(rep.Payload, &top); err != nil {
			t.Fatal(err)
		}
		if _, has := top["observed_at"]; has && sec == 1e13 {
			t.Errorf("%s: an unrepresentable time was formatted into the payload: %s", name, rep.Payload)
		}
	}
	if rep := s.checkResult(factsCmd, mk(now.Add(-time.Hour).Unix())); rep.Facts == nil {
		t.Error("an observation an hour ago must be a fact")
	}
}

func TestStringOutputsRefuseControlAndFormatCharacters(t *testing.T) {
	t.Parallel()
	s := srvForResults(t)
	for name, v := range map[string]string{
		"ESC (CSI)":              "a\\u001b[2Jb",
		"OSC 52 clipboard":       "\\u001b]52;c;Zm9v\\u0007",
		"BEL":                    "x\\u0007",
		"newline":                "a\\nb",
		"C1 CSI":                 "a\\u009bb",
		"right-to-left override": "gpj.\\u202Eexe",
		"zero width space":       "a\\u200bb",
		"isolate":                "a\\u2066b",
		"DEL":                    "a\\u007fb",
	} {
		body := `{"outputs":{"echo":"` + v + `"}}`
		rep := s.checkResult(echoCmd, result(pb.CommandResult_OUTCOME_SUCCEEDED, pb.CommandResult_EFFECT_NONE, body))
		if rep.Final.Status != StatusFailed || rep.Final.Reason != ReasonResultInvalid || !strings.Contains(string(rep.Payload), "output_value_invalid") {
			t.Errorf("%s accepted: %+v %s", name, rep.Final, rep.Payload)
		}
	}
	ok := s.checkResult(echoCmd, result(pb.CommandResult_OUTCOME_SUCCEEDED, pb.CommandResult_EFFECT_NONE, `{"outputs":{"echo":"Zażółć gęślą jaźń 日本語 $(x)"}}`))
	if ok.Final.Status != StatusSucceeded {
		t.Errorf("printable text, including non-ASCII, must pass: %+v %s", ok.Final, ok.Payload)
	}
}

// The facts gate is on the action id and version, not on the outputs: a contract that declares all six outputs under another id must not
// write facts (agent.version with facts outputs is refused earlier by checkOutputs, which made the old check vacuous).
func TestFactsGateIsTheActionIDAndVersion(t *testing.T) {
	t.Parallel()
	c := task.ActionContract{ID: "other.facts", Version: 1, Title: "x", Risk: task.RiskD0, Capabilities: []string{"x"}, Timeout: time.Second, Adapters: []string{"linux-common"}}
	lf, _ := task.BuiltinRegistry().Lookup("linux.facts", 1)
	c.Outputs = lf.Outputs
	reg, err := task.NewRegistry(c)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{reg: reg}
	cmd := Command{ID: "c", Envelope: []byte(`{"action_id":"other.facts","action_version":1,"timeout_seconds":10}`)}
	rep := s.checkResult(cmd, result(pb.CommandResult_OUTCOME_SUCCEEDED, pb.CommandResult_EFFECT_NONE, goodFacts))
	if rep.Final == nil || rep.Final.Status != StatusSucceeded {
		t.Fatalf("the control must be a valid succeeded result: %+v %s", rep.Final, rep.Payload)
	}
	if rep.Facts != nil {
		t.Errorf("an action other than linux.facts wrote facts: %+v", rep.Facts)
	}
}

func TestIntegerOutputsAreBoundedToTheSafeRange(t *testing.T) {
	t.Parallel()
	s := srvForResults(t)
	for v, want := range map[string]string{
		"9007199254740991": StatusSucceeded, "-9007199254740991": StatusSucceeded,
		"9007199254740992": StatusFailed, "-9007199254740992": StatusFailed, "9223372036854775807": StatusFailed, "99999999999999999999": StatusFailed,
	} {
		rep := s.checkResult(echoCmd, result(pb.CommandResult_OUTCOME_SUCCEEDED, pb.CommandResult_EFFECT_NONE, `{"outputs":{"count":`+v+`}}`))
		if rep.Final.Status != want {
			t.Errorf("count=%s: %s, want %s", v, rep.Final.Status, want)
		}
	}
}
