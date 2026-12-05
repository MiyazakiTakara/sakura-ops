package task

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestBuiltinRegistryCoversEveryShippedAction(t *testing.T) {
	reg := BuiltinRegistry()
	re := regexp.MustCompile(`(?m)^\s+action:\s*"?([a-z0-9_.]+)"?\s*$`)
	seen := map[string]bool{}
	for _, f := range corpusFiles(t) {
		data, _ := os.ReadFile(f)
		for _, m := range re.FindAllStringSubmatch(string(data), -1) {
			seen[m[1]] = true
			if _, ok := reg.Lookup(m[1], 1); !ok {
				t.Errorf("%s uses %s which is not registered", filepath.Base(f), m[1])
			}
		}
	}
	if len(seen) != 20 {
		t.Errorf("expected the 18 catalog actions plus linux.status and linux.updates.status in the corpus, found %d", len(seen))
	}
	if _, ok := reg.Lookup(SimulatorEchoID, 1); !ok {
		t.Error("simulator echo must be registered")
	}
}

func TestBuiltinRiskClassesFollowTheCatalog(t *testing.T) {
	want := map[string]Risk{
		"agent.ping": RiskD0, "agent.version": RiskD0, "agent.upgrade": RiskZ2,
		"linux.facts": RiskD0, "linux.resources": RiskD0, "linux.services.status": RiskD0,
		"linux.updates.audit": RiskD0, "linux.packages.info": RiskD0, "linux.certificates.audit": RiskD0,
		"linux.reboot.status": RiskD1, "linux.updates.refresh": RiskD1,
		"linux.updates.security": RiskZ2, "linux.updates.selected": RiskZ2, "linux.services.reload": RiskZ2,
		"linux.services.restart": RiskZ2, "linux.services.start_stop": RiskZ2, "linux.reboot": RiskZ2,
		"linux.config.deploy": RiskZ2, SimulatorEchoID: RiskD0, "linux.status": RiskD0, "linux.updates.status": RiskD0,
	}
	reg := BuiltinRegistry()
	for id, r := range want {
		c, ok := reg.Lookup(id, 1)
		if !ok || c.Risk != r {
			t.Errorf("%s: %v %v, want %s", id, ok, c.Risk, r)
		}
	}
	if _, ok := reg.Lookup("linux.resources", 2); !ok {
		t.Error("linux.resources@2 (NEXT-030) must be registered")
	}
	// linux.resources has two versions, so the table has one more contract than there are action ids.
	if n := len(reg.List()); n != len(want)+1 {
		t.Errorf("registry has %d contracts, test knows %d ids plus linux.resources@2", n, len(want))
	}
}

// Action versions are immutable (AGENTS.md): linux.resources@1 was declared by a release that is installed, so its contract must stay
// exactly what that release shipped. New outputs belong to @2.
func TestLinuxResourcesV1ContractIsFrozen(t *testing.T) {
	reg := BuiltinRegistry()
	c, ok := reg.Lookup("linux.resources", 1)
	if !ok {
		t.Fatal("linux.resources@1 missing")
	}
	var got []string
	for _, o := range c.Outputs {
		got = append(got, o.Name+":"+string(o.Type))
	}
	want := "mem_total_bytes:integer mem_available_bytes:integer swap_used_bytes:integer load1_milli:integer disk_max_used_percent:integer " +
		"inode_max_used_percent:integer status:string error_code:string changed:boolean observed_at:string adapter_id:string adapter_version:string"
	if strings.Join(got, " ") != want {
		t.Errorf("linux.resources@1 outputs changed:\n got %s\nwant %s", strings.Join(got, " "), want)
	}
	if c.Title != "Resource check" || c.Risk != RiskD0 || c.Timeout != 30*time.Second || len(c.Params) != 0 ||
		strings.Join(c.Capabilities, ",") != "linux.resources" || strings.Join(c.Adapters, ",") != "linux-procfs" {
		t.Errorf("linux.resources@1 metadata changed: %+v", c)
	}
	c2, _ := reg.Lookup("linux.resources", 2)
	have := map[string]bool{}
	for _, o := range c2.Outputs {
		have[o.Name] = true
	}
	for _, n := range []string{"swap_total_bytes", "load5_milli", "load15_milli", "cpu_count", "cpu_model", "uptime_seconds", "disk_max_used_mount", "disk_mounts_count"} {
		if !have[n] {
			t.Errorf("linux.resources@2 lacks %s", n)
		}
	}
	for _, o := range c.Outputs {
		if !have[o.Name] {
			t.Errorf("linux.resources@2 dropped %s of @1", o.Name)
		}
	}
}

func TestSimulatorEchoContract(t *testing.T) {
	c, _ := BuiltinRegistry().Lookup(SimulatorEchoID, 1)
	p, ok := c.param("message")
	if !ok || p.Type != TypeString || !p.Required || p.MaxLen != 256 {
		t.Errorf("message param: %+v", p)
	}
	if o, ok := c.output("echo"); !ok || o.Type != TypeString {
		t.Error("echo output")
	}
	if o, ok := c.output("count"); !ok || o.Type != TypeInteger {
		t.Error("count output")
	}
	if c.Risk != RiskD0 || len(c.Adapters) != 1 || c.Adapters[0] != "simulator" {
		t.Errorf("risk/adapters: %+v", c)
	}
	d := mustCompile(t, newTestCompiler(t), steps(
		"  - {id: one, action: sakura.simulator.echo, version: 1, with: {message: hello}}",
		"  - {id: two, action: sakura.simulator.echo, version: 1, when: {left: {output: {step: one, field: count}}, op: gte, right: 1}, with: {message: {output: {step: one, field: echo}}}}"))
	if d.Risk != RiskD0 || len(d.Capabilities) != 1 || d.Capabilities[0] != "sakura.simulator" {
		t.Errorf("%+v", d)
	}
}

func TestRegistryIsImmutable(t *testing.T) {
	reg := BuiltinRegistry()
	c, _ := reg.Lookup("linux.updates.audit", 1)
	c.Risk = RiskD0
	c.Params[0].Enum[0] = "tampered"
	c.Params[0].Required = false
	c.Outputs[0].Name = "tampered"
	c.Capabilities[0] = "tampered"
	c.Adapters[0] = "tampered"
	again, _ := reg.Lookup("linux.updates.audit", 1)
	if again.Params[0].Enum[0] != "all" || !again.Params[0].Required || again.Outputs[0].Name == "tampered" ||
		again.Capabilities[0] == "tampered" || again.Adapters[0] == "tampered" {
		t.Error("a caller changed a registered contract")
	}
	for _, c := range reg.List() {
		c.Params = nil
	}
	list := reg.List()
	c2, _ := reg.Lookup("linux.services.start_stop", 1)
	if len(c2.Params) != 2 || len(list) == 0 {
		t.Error("List must return copies")
	}
	// the input slices given to NewRegistry are copied too
	in := ActionContract{ID: "a.b", Version: 1, Risk: RiskD0, Timeout: time.Second, Capabilities: []string{"x"}, Adapters: []string{"y"}}
	r2, err := NewRegistry(in)
	if err != nil {
		t.Fatal(err)
	}
	in.Capabilities[0] = "changed"
	got, _ := r2.Lookup("a.b", 1)
	if got.Capabilities[0] != "x" {
		t.Error("NewRegistry must copy its input")
	}
	// two registries are independent: no global state
	empty, _ := NewRegistry()
	if _, ok := empty.Lookup("linux.facts", 1); ok {
		t.Error("an empty registry must stay empty")
	}
	var zero Registry
	if zero.Has("linux.facts") {
		t.Error("zero Registry must be empty")
	}
}

func TestNewRegistryRejectsBadContracts(t *testing.T) {
	ok := ActionContract{ID: "a.b", Version: 1, Risk: RiskD0, Timeout: time.Second, Capabilities: []string{"x"}, Adapters: []string{"y"}}
	mut := func(f func(*ActionContract)) ActionContract { c := ok.clone(); f(&c); return c }
	bad := map[string]ActionContract{
		"bad id":           mut(func(c *ActionContract) { c.ID = "Bad" }),
		"single segment":   mut(func(c *ActionContract) { c.ID = "bad" }),
		"version 0":        mut(func(c *ActionContract) { c.Version = 0 }),
		"unknown risk":     mut(func(c *ActionContract) { c.Risk = "D9" }),
		"no timeout":       mut(func(c *ActionContract) { c.Timeout = 0 }),
		"no adapters":      mut(func(c *ActionContract) { c.Adapters = nil }),
		"no capabilities":  mut(func(c *ActionContract) { c.Capabilities = nil }),
		"bad param type":   mut(func(c *ActionContract) { c.Params = []ParamSpec{{Name: "p", Type: "float"}} }),
		"enum on integer":  mut(func(c *ActionContract) { c.Params = []ParamSpec{{Name: "p", Type: TypeInteger, Enum: []string{"a"}}} }),
		"string no maxlen": mut(func(c *ActionContract) { c.Params = []ParamSpec{{Name: "p", Type: TypeString}} }),
		"list no maxitems": mut(func(c *ActionContract) { c.Params = []ParamSpec{{Name: "p", Type: TypeStringList, MaxLen: 5}} }),
		"duplicate param": mut(func(c *ActionContract) {
			c.Params = []ParamSpec{{Name: "p", Type: TypeBoolean}, {Name: "p", Type: TypeBoolean}}
		}),
		"bad output type": mut(func(c *ActionContract) { c.Outputs = []OutputSpec{{"o", "object"}} }),
	}
	for name, c := range bad {
		if _, err := NewRegistry(c); err == nil {
			t.Errorf("%s: must be rejected", name)
		}
	}
	if _, err := NewRegistry(ok, ok); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Errorf("duplicate contract: %v", err)
	}
}

func TestRegistryWithoutTheActionRefusesTheDocument(t *testing.T) {
	// A registry without an action must refuse the documents that use it.
	empty, _ := NewRegistry()
	c, _ := NewCompiler(empty)
	data, _ := os.ReadFile("../../examples/tasks/system-health.yaml")
	if _, err := c.Compile(data, FormatAuto); err == nil {
		t.Error("unregistered actions must be rejected")
	}
}

func TestCheckParams(t *testing.T) {
	c, _ := BuiltinRegistry().Lookup(SimulatorEchoID, 1)
	cases := []struct {
		name   string
		params map[string]any
		param  string
	}{
		{"ok", map[string]any{"message": "hi"}, ""},
		{"missing", map[string]any{}, "message"},
		{"unknown", map[string]any{"message": "hi", "extra": "x"}, "extra"},
		{"type", map[string]any{"message": int64(1)}, "message"},
		{"too long", map[string]any{"message": string(make([]rune, 257))}, "message"},
	}
	for _, tc := range cases {
		if p, _ := c.CheckParams(tc.params); p != tc.param {
			t.Errorf("%s: param = %q, want %q", tc.name, p, tc.param)
		}
	}
}
