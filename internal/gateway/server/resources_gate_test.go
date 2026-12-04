package server

import (
	"strings"
	"testing"

	pb "github.com/MiyazakiTakara/sakura-ops/internal/agentproto/agentv1"
)

var resCmd = Command{ID: "c", Envelope: []byte(`{"action_id":"linux.resources","action_version":2,"timeout_seconds":10}`)}

const goodRes = `{"outputs":{"mem_total_bytes":8589934592,"mem_available_bytes":4294967296,"swap_total_bytes":0,"swap_used_bytes":0,` +
	`"load1_milli":500,"load5_milli":400,"load15_milli":300,"cpu_count":4,"cpu_model":"Fictional CPU","uptime_seconds":1000,` +
	`"disk_max_used_percent":55,"disk_max_used_mount":"/data","disk_mounts_count":2,"inode_max_used_percent":10,` +
	`"status":"ok","error_code":"","changed":false,"observed_at":"2026-03-04T05:06:07Z","adapter_id":"linux-procfs","adapter_version":"1"}}`

// The observation is recorded by the action id and version, from a succeeded result only, and the contract check still comes first.
func TestResourcesAreRecordedOnlyFromASucceededLinuxResourcesResult(t *testing.T) {
	t.Parallel()
	s := srvForResults(t)
	rep := s.checkResult(resCmd, result(pb.CommandResult_OUTCOME_SUCCEEDED, pb.CommandResult_EFFECT_NONE, goodRes))
	if rep.Resources == nil || rep.Resources.Status != "ok" || *rep.Resources.CPUCount != 4 || rep.Final.Status != StatusSucceeded || rep.Facts != nil {
		t.Fatalf("%+v", rep)
	}
	if rep := s.checkResult(resCmd, result(pb.CommandResult_OUTCOME_FAILED, pb.CommandResult_EFFECT_NONE, `{"code":"action_error"}`)); rep.Resources != nil {
		t.Error("a failed result wrote an observation")
	}
	other := Command{ID: "c", Envelope: []byte(`{"action_id":"linux.facts","action_version":1,"timeout_seconds":10}`)}
	if rep := s.checkResult(other, result(pb.CommandResult_OUTCOME_SUCCEEDED, pb.CommandResult_EFFECT_NONE, goodRes)); rep.Resources != nil {
		t.Error("another action wrote an observation")
	}
	// linux.resources@1 is a frozen design entry: no agent implements it and its result never becomes an observation (its contract does not
	// declare the @2 outputs either, so such a result is rejected).
	v1 := Command{ID: "c", Envelope: []byte(`{"action_id":"linux.resources","action_version":1,"timeout_seconds":10}`)}
	if rep := s.checkResult(v1, result(pb.CommandResult_OUTCOME_SUCCEEDED, pb.CommandResult_EFFECT_NONE, goodRes)); rep.Resources != nil {
		t.Error("version 1 wrote an observation")
	}
	bad := strings.Replace(goodRes, `"cpu_count":4,`, `"cpu_count":4,"hostname":"x",`, 1)
	if rep := s.checkResult(resCmd, result(pb.CommandResult_OUTCOME_SUCCEEDED, pb.CommandResult_EFFECT_NONE, bad)); rep.Resources != nil || rep.Final.Reason != ReasonResultInvalid {
		t.Errorf("an undeclared output: %+v", rep)
	}
	r := result(pb.CommandResult_OUTCOME_SUCCEEDED, pb.CommandResult_EFFECT_NONE, goodRes)
	r.ObservedAt = nil
	if rep := s.checkResult(resCmd, r); rep.Resources != nil || rep.Final.Status != StatusSucceeded {
		t.Error("no observation time: the result is stored, no observation")
	}
}
