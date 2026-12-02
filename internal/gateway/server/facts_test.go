package server

import (
	"strings"
	"testing"

	pb "github.com/MiyazakiTakara/sakura-ops/internal/agentproto/agentv1"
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
