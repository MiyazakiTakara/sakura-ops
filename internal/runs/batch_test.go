package runs

import (
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestSanitizeStripsControlAndFormatCharacters(t *testing.T) {
	for in, want := range map[string]string{
		"plain":                       "plain",
		"a\x00b\x07c":                 "abc",
		"line1\nline2\ttab\r":         "line1 line2 tab ",
		"zero" + "\u200b" + "width":   "zerowidth",
		"rtl" + "\u202e" + "override": "rtloverride",
		"esc\x1b[31mred":              "esc[31mred",
		"żółć":                        "żółć",
		strings.Repeat("a", 600):      strings.Repeat("a", MaxCell),
	} {
		if got := Sanitize(in); got != want {
			t.Errorf("Sanitize(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCSVCellGuardsFormulas(t *testing.T) {
	for in, want := range map[string]string{
		"=1+1": "'=1+1", "+cmd": "'+cmd", "-2": "'-2", "@SUM(A1)": "'@SUM(A1)",
		"ok=1": "ok=1", "": "", "\t=1": " =1", // a leading tab becomes a space: not a formula start
	} {
		if got := CSVCell(in); got != want {
			t.Errorf("CSVCell(%q) = %q, want %q", in, got, want)
		}
	}
}

func finished(hosts ...HostRun) Run {
	t0 := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	return Run{ID: "11111111-1111-4111-8111-111111111111", PlanID: "p", State: StatePartial, CreatedAt: t0, HostRuns: hosts}
}

func TestRetryTargetsAreOnlyTheHostsWithoutAUsableResult(t *testing.T) {
	r := finished(HostRun{HostID: "a", State: "succeeded"}, HostRun{HostID: "b", State: "failed"}, HostRun{HostID: "c", State: "cancelled"},
		HostRun{HostID: "d", State: "blocked"}, HostRun{HostID: "e", State: "unknown"})
	got := strings.Join(RetryTargets(r), ",")
	if got != "b,d,e" {
		t.Fatalf("targets: %s", got)
	}
	if c := Counts(r); c["succeeded"] != 1 || c["failed"] != 1 || c["blocked"] != 1 {
		t.Fatalf("counts: %v", c)
	}
	for _, s := range []string{StateQueued, StateRunning} {
		if IsFinished(s) {
			t.Errorf("%s is not final", s)
		}
	}
	if !IsFinished(StatePartial) || !IsFinished(StateFailed) {
		t.Error("partial and failed are final")
	}
}

func TestExportIsSanitizedInBothFormats(t *testing.T) {
	r := finished(HostRun{HostID: "h1", State: "failed", Reason: "x\ny", Steps: []StepRun{{StepID: "s1", State: "failed", Result: &StepResult{
		Outcome: "failed", Effect: "none", Code: "=HYPERLINK(\"x\")",
		Outputs: map[string]any{"api_token": "abcd", "addr": "10.1.2.3", "note": "reach 192.168.0.9 now", "pub": "8.8.8.8", "n": int64(-5), "ok": true},
	}}}})
	ex := BuildExport(r, "echo@1", func(string) string { return "=evil" + "\u202e" })
	if ex.Hosts[0].Host != "=evil" {
		t.Fatalf("host: %q", ex.Hosts[0].Host)
	}
	js, err := ex.JSON()
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"abcd", "10.1.2.3", "192.168.0.9", "h1", "\\u202e"} {
		if strings.Contains(string(js), leak) {
			t.Errorf("json leaks %q: %s", leak, js)
		}
	}
	if !json.Valid(js) || !strings.Contains(string(js), "8.8.8.8") {
		t.Errorf("json: %s", js)
	}
	cs, err := ex.CSV()
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(strings.NewReader(string(cs))).ReadAll()
	if err != nil || len(rows) != 2 || len(rows[0]) != len(CSVHeader) {
		t.Fatalf("csv: %v %q", err, cs)
	}
	for _, row := range rows[1:] {
		for _, cell := range row {
			if cell != "" && strings.ContainsRune("=+-@", rune(cell[0])) {
				t.Errorf("formula cell %q", cell)
			}
			if strings.ContainsAny(cell, "\n\r\x00") {
				t.Errorf("control char in %q", cell)
			}
		}
	}
	if rows[1][3] != "'=evil" || rows[1][11] != "'=HYPERLINK(\"x\")" {
		t.Errorf("row: %q", rows[1])
	}
}

func TestExportHostWithoutNameIsNeverNamedByItsID(t *testing.T) {
	ex := BuildExport(finished(HostRun{HostID: "secret-id", State: "succeeded"}), "t@1", func(string) string { return "" })
	if ex.Hosts[0].Host != "host-1" || len(ex.Hosts[0].Steps) != 0 {
		t.Fatalf("%+v", ex.Hosts[0])
	}
	cs, _ := ex.CSV()
	if strings.Contains(string(cs), "secret-id") || strings.Count(string(cs), "\n") != 2 {
		t.Fatalf("csv: %q", cs)
	}
}
