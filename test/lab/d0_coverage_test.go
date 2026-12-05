//go:build lab

package lab

import (
	"os"
	"strings"
	"testing"

	"github.com/MiyazakiTakara/sakura-ops/internal/agent/action"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

// NEXT-036: every real action the agent registers must have a lab scenario that runs its builtin task (slug = action id with "." as "-") through
// the full path on the real agents. A new adapter (linux.status, linux.updates.status, ...) that lands without a scenario fails here, so the lab
// regression cannot silently fall behind the registry. Static check of the scenario source; the scenarios themselves run in TestLab.
func TestEveryRegisteredD0ActionHasALabScenario(t *testing.T) {
	src, err := os.ReadFile("scenario_test.go")
	if err != nil {
		t.Fatal(err)
	}
	reg := action.Default()
	n := 0
	for _, c := range task.BuiltinContracts() {
		if _, ok := reg.Lookup(c.ID, int64(c.Version)); !ok {
			continue
		}
		n++
		slug := strings.ReplaceAll(c.ID, ".", "-")
		if !strings.Contains(string(src), `"`+slug+`"`) {
			t.Errorf("%s@%d is registered in the agent but scenario_test.go never runs the task %q", c.ID, c.Version, slug)
		}
	}
	if n == 0 {
		t.Fatal("no registered action found")
	}
}
