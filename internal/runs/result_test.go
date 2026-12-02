package runs

import (
	"testing"
	"time"
)

func TestParseResult(t *testing.T) {
	t.Parallel()
	recv := time.Date(2026, 3, 4, 5, 6, 8, 0, time.UTC)
	off := recv.Add(-1500 * time.Millisecond)
	ack := off.Add(42 * time.Millisecond)
	r := ParseResult([]byte(`{"code":"","effect":"none","observed_at":"2026-03-04T05:06:07Z","outcome":"succeeded","schema":"x",`+
		`"outputs":{"os_id":"ubuntu","uptime_seconds":86400,"changed":false,"big":9007199254740991,"frac":1.5,"nested":{"a":1}}}`), recv, &off, &ack)
	if r == nil || r.Outcome != "succeeded" || r.Effect != "none" || r.ObservedAt == nil || r.ObservedAt.Second() != 7 {
		t.Fatalf("%+v", r)
	}
	if r.Outputs["os_id"] != "ubuntu" || r.Outputs["uptime_seconds"] != int64(86400) || r.Outputs["changed"] != false || r.Outputs["big"] != int64(9007199254740991) {
		t.Fatalf("outputs %v", r.Outputs)
	}
	if _, ok := r.Outputs["frac"]; ok {
		t.Error("a non-integer number must not appear")
	}
	if _, ok := r.Outputs["nested"]; ok {
		t.Error("a nested value must not appear")
	}
	if r.AckLatencyMs == nil || *r.AckLatencyMs != 42 {
		t.Fatalf("latency %v", r.AckLatencyMs)
	}
	// Times that do not make sense give no number rather than a negative or invented one.
	if r2 := ParseResult([]byte(`{"effect":"none","outcome":"succeeded"}`), recv, &ack, &off); r2 == nil || r2.AckLatencyMs != nil {
		t.Fatalf("%+v", r2)
	}
	if r3 := ParseResult([]byte(`{"effect":"none","outcome":"succeeded"}`), recv, nil, &ack); r3 == nil || r3.AckLatencyMs != nil {
		t.Fatalf("%+v", r3)
	}
	// A result the gateway refused carries its reason and no outputs.
	rj := ParseResult([]byte(`{"effect":"none","outcome":"succeeded","rejected":"output_type_mismatch","outputs":{"a":"b"}}`), recv, nil, nil)
	if rj == nil || rj.Rejected != "output_type_mismatch" || len(rj.Outputs) != 0 {
		t.Fatalf("%+v", rj)
	}
	for _, bad := range []string{"", "null", "[]", "{}", `{"outcome":"succeeded"}`, `not json`} {
		if ParseResult([]byte(bad), recv, nil, nil) != nil {
			t.Errorf("%q gave a result", bad)
		}
	}
}
