package task

import "time"

// SimulatorEchoID is the fixed test action used by later layers for end-to-end tests before
// real adapters exist. It touches nothing outside the simulator.
const SimulatorEchoID = "sakura.simulator.echo"

// commonOutputs are the normalized fields every action reports (docs/14-workflow-engine.md).
var commonOutputs = []OutputSpec{
	{"status", TypeString},
	{"error_code", TypeString},
	{"changed", TypeBoolean},
	{"observed_at", TypeString},
	{"adapter_id", TypeString},
	{"adapter_version", TypeString},
}

func out(extra ...OutputSpec) []OutputSpec {
	return append(append([]OutputSpec(nil), extra...), commonOutputs...)
}

func s(name string, maxLen int) ParamSpec {
	return ParamSpec{Name: name, Type: TypeString, Required: true, MaxLen: maxLen}
}

func list(name string, maxItems, maxLen int) ParamSpec {
	return ParamSpec{Name: name, Type: TypeStringList, Required: true, MaxItems: maxItems, MaxLen: maxLen}
}

var (
	pkgAdapters = []string{"apt", "dnf"}
	osAdapters  = []string{"linux-common"}
)

// BuiltinContracts returns a fresh slice of the contracts shipped with this release: every
// action referenced by builtin/tasks/*.yaml and examples/tasks/*, plus sakura.simulator.echo.
//
// Risk classes follow docs/04-task-catalog.md. Where the catalog gives two classes
// (linux.reboot.status D0/D1, linux.services.reload Z1/Z2) the higher one is registered, so
// that policy refuses rather than under-classifies. Describing an action here does NOT make
// it runnable: only D0 actions with a finished adapter can ever be enabled, and that is
// decided by later gates, not by this table.
func BuiltinContracts() []ActionContract {
	const m = time.Minute
	return []ActionContract{
		{ID: "agent.ping", Version: 1, Title: "Check agent connection", Risk: RiskD0,
			Outputs:      out(OutputSpec{"latency_ms", TypeInteger}, OutputSpec{"agent_version", TypeString}, OutputSpec{"last_seen", TypeString}),
			Capabilities: []string{"agent.ping"}, Timeout: 30 * time.Second, Adapters: []string{"agent-native"}},
		{ID: "agent.version", Version: 1, Title: "Check agent version", Risk: RiskD0,
			Outputs:      out(OutputSpec{"agent_version", TypeString}, OutputSpec{"build", TypeString}, OutputSpec{"protocol_compatible", TypeBoolean}),
			Capabilities: []string{"agent.version"}, Timeout: 30 * time.Second, Adapters: []string{"agent-native"}},
		{ID: "agent.upgrade", Version: 1, Title: "Upgrade the agent", Risk: RiskZ2,
			Params:       []ParamSpec{s("release_id", 128)},
			Outputs:      out(OutputSpec{"from_version", TypeString}, OutputSpec{"to_version", TypeString}),
			Capabilities: []string{"agent.self_update"}, Timeout: 10 * m, Adapters: []string{"agent-native"}},
		{ID: "linux.facts", Version: 1, Title: "System information", Risk: RiskD0,
			Outputs: out(OutputSpec{"os_id", TypeString}, OutputSpec{"os_version", TypeString}, OutputSpec{"kernel", TypeString},
				OutputSpec{"arch", TypeString}, OutputSpec{"uptime_seconds", TypeInteger}, OutputSpec{"boot_id", TypeString}),
			Capabilities: []string{"linux.facts"}, Timeout: 30 * time.Second, Adapters: osAdapters},
		// linux.resources@1 is byte-for-byte the declaration of the release that first shipped it (design entry, never runnable, no adapter): action
		// versions are immutable (AGENTS.md). NEXT-030 adds @2 below; @1 stays so that a stored task that names it keeps compiling.
		{ID: "linux.resources", Version: 1, Title: "Resource check", Risk: RiskD0,
			Outputs: out(OutputSpec{"mem_total_bytes", TypeInteger}, OutputSpec{"mem_available_bytes", TypeInteger},
				OutputSpec{"swap_used_bytes", TypeInteger}, OutputSpec{"load1_milli", TypeInteger},
				OutputSpec{"disk_max_used_percent", TypeInteger}, OutputSpec{"inode_max_used_percent", TypeInteger}),
			Capabilities: []string{"linux.resources"}, Timeout: 30 * time.Second, Adapters: []string{"linux-procfs"}},
		// linux.resources@2 (NEXT-030): the version the agent implements and the hub accepts. Adds swap total, load 5 and 15, CPU, uptime and the
		// mount behind the disk maximum.
		{ID: "linux.resources", Version: 2, Title: "Resource check", Risk: RiskD0,
			Outputs: out(OutputSpec{"mem_total_bytes", TypeInteger}, OutputSpec{"mem_available_bytes", TypeInteger},
				OutputSpec{"swap_total_bytes", TypeInteger}, OutputSpec{"swap_used_bytes", TypeInteger},
				OutputSpec{"load1_milli", TypeInteger}, OutputSpec{"load5_milli", TypeInteger}, OutputSpec{"load15_milli", TypeInteger},
				OutputSpec{"cpu_count", TypeInteger}, OutputSpec{"cpu_model", TypeString}, OutputSpec{"uptime_seconds", TypeInteger},
				OutputSpec{"disk_max_used_percent", TypeInteger}, OutputSpec{"disk_max_used_mount", TypeString},
				OutputSpec{"disk_mounts_count", TypeInteger}, OutputSpec{"inode_max_used_percent", TypeInteger}),
			Capabilities: []string{"linux.resources"}, Timeout: 30 * time.Second, Adapters: []string{"linux-procfs"}},
		// linux.status@1 (NEXT-031) and linux.updates.status@1 (NEXT-032): parameterless D0 observations read from files only (docs/dev/status.md).
		// New ids, so @1 is their first version; the older design entries below (services.status, updates.audit, ...) take parameters and stay untouched.
		{ID: "linux.status", Version: 1, Title: "Services, packages and reboot status", Risk: RiskD0,
			Outputs: out(OutputSpec{"services_state", TypeString}, OutputSpec{"services_running_count", TypeInteger},
				OutputSpec{"pkg_manager", TypeString}, OutputSpec{"packages_state", TypeString}, OutputSpec{"packages_installed_count", TypeInteger},
				OutputSpec{"reboot_state", TypeString}),
			Capabilities: []string{"linux.status"}, Timeout: 30 * time.Second, Adapters: []string{"linux-status"}},
		{ID: "linux.updates.status", Version: 1, Title: "Cached update audit", Risk: RiskD0,
			Outputs: out(OutputSpec{"updates_source", TypeString}, OutputSpec{"updates_state", TypeString}, OutputSpec{"upgradable_count", TypeInteger},
				OutputSpec{"security_count", TypeInteger}, OutputSpec{"cache_age_seconds", TypeInteger}),
			Capabilities: []string{"linux.updates.status"}, Timeout: 2 * m, Adapters: []string{"linux-updates"}},
		{ID: "linux.services.status", Version: 1, Title: "Service status", Risk: RiskD0,
			Params:       []ParamSpec{list("service_ids", 32, 128)},
			Outputs:      out(OutputSpec{"active_count", TypeInteger}, OutputSpec{"failed_count", TypeInteger}, OutputSpec{"unknown_count", TypeInteger}),
			Capabilities: []string{"service.read"}, Timeout: 30 * time.Second, Adapters: []string{"systemd"}},
		{ID: "linux.updates.audit", Version: 1, Title: "Available updates audit", Risk: RiskD0,
			Params: []ParamSpec{{Name: "scope", Type: TypeString, Required: true, Enum: []string{"all", "security"}, MaxLen: 16}},
			Outputs: out(OutputSpec{"cache_status", TypeString}, OutputSpec{"available_count", TypeInteger},
				OutputSpec{"security_count", TypeInteger}),
			Capabilities: []string{"pkg.read"}, Timeout: 2 * m, Adapters: pkgAdapters},
		{ID: "linux.packages.info", Version: 1, Title: "Package versions", Risk: RiskD0,
			Params:       []ParamSpec{list("packages", 64, 128)},
			Outputs:      out(OutputSpec{"installed_count", TypeInteger}, OutputSpec{"missing_count", TypeInteger}),
			Capabilities: []string{"pkg.read"}, Timeout: 2 * m, Adapters: pkgAdapters},
		{ID: "linux.reboot.status", Version: 1, Title: "Reboot required check", Risk: RiskD1,
			Outputs:      out(OutputSpec{"reboot_state", TypeString}),
			Capabilities: []string{"pkg.read", "privileged.read"}, Timeout: 30 * time.Second, Adapters: pkgAdapters},
		{ID: "linux.certificates.audit", Version: 1, Title: "Certificate expiry audit", Risk: RiskD0,
			Params:       []ParamSpec{list("certificate_ids", 32, 128)},
			Outputs:      out(OutputSpec{"expired_count", TypeInteger}, OutputSpec{"expiring_count", TypeInteger}, OutputSpec{"error_count", TypeInteger}, OutputSpec{"min_days_left", TypeInteger}),
			Capabilities: []string{"certs.read"}, Timeout: time.Minute, Adapters: []string{"x509-files"}},
		{ID: "linux.updates.refresh", Version: 1, Title: "Refresh update lists", Risk: RiskD1,
			Outputs:      out(OutputSpec{"cache_status", TypeString}),
			Capabilities: []string{"pkg.cache.refresh", "privileged.exec"}, Timeout: 5 * m, Adapters: pkgAdapters},
		{ID: "linux.updates.security", Version: 1, Title: "Install security updates", Risk: RiskZ2,
			Outputs:      out(OutputSpec{"updated_count", TypeInteger}, OutputSpec{"restart_required", TypeBoolean}),
			Capabilities: []string{"pkg.install", "privileged.exec"}, Timeout: 30 * m, Adapters: pkgAdapters},
		{ID: "linux.updates.selected", Version: 1, Title: "Update selected packages", Risk: RiskZ2,
			Params:       []ParamSpec{s("package_plan_id", 128)},
			Outputs:      out(OutputSpec{"updated_count", TypeInteger}, OutputSpec{"restart_required", TypeBoolean}),
			Capabilities: []string{"pkg.install", "privileged.exec"}, Timeout: 30 * m, Adapters: pkgAdapters},
		{ID: "linux.services.reload", Version: 1, Title: "Reload a service", Risk: RiskZ2,
			Params:       []ParamSpec{s("service_id", 128)},
			Outputs:      out(OutputSpec{"service_state", TypeString}),
			Capabilities: []string{"service.control", "privileged.exec"}, Timeout: 2 * m, Adapters: []string{"systemd"}},
		{ID: "linux.services.restart", Version: 1, Title: "Restart a service", Risk: RiskZ2,
			Params:       []ParamSpec{s("service_id", 128)},
			Outputs:      out(OutputSpec{"service_state", TypeString}),
			Capabilities: []string{"service.control", "privileged.exec"}, Timeout: 5 * m, Adapters: []string{"systemd"}},
		{ID: "linux.services.start_stop", Version: 1, Title: "Start or stop a service", Risk: RiskZ2,
			Params:       []ParamSpec{s("service_id", 128), {Name: "operation", Type: TypeString, Required: true, Enum: []string{"start", "stop"}, MaxLen: 8}},
			Outputs:      out(OutputSpec{"service_state", TypeString}),
			Capabilities: []string{"service.control", "privileged.exec"}, Timeout: 5 * m, Adapters: []string{"systemd"}},
		{ID: "linux.reboot", Version: 1, Title: "Reboot the server", Risk: RiskZ2,
			Outputs:      out(OutputSpec{"boot_id_changed", TypeBoolean}),
			Capabilities: []string{"system.reboot", "privileged.exec"}, Timeout: 15 * m, Adapters: osAdapters},
		{ID: "linux.config.deploy", Version: 1, Title: "Deploy an approved configuration", Risk: RiskZ2,
			Params:       []ParamSpec{s("artifact_id", 128), s("config_id", 128)},
			Outputs:      out(OutputSpec{"validated", TypeBoolean}),
			Capabilities: []string{"config.write", "privileged.exec"}, Timeout: 10 * m, Adapters: osAdapters},
		{ID: SimulatorEchoID, Version: 1, Title: "Simulator echo (test only)", Risk: RiskD0,
			Params:       []ParamSpec{s("message", 256)},
			Outputs:      out(OutputSpec{"echo", TypeString}, OutputSpec{"count", TypeInteger}),
			Capabilities: []string{"sakura.simulator"}, Timeout: 10 * time.Second, Adapters: []string{"simulator"}},
	}
}

// BuiltinRegistry builds a new immutable registry of BuiltinContracts. It panics only if the
// compiled-in table is malformed, which TestBuiltinRegistry guards against.
func BuiltinRegistry() Registry {
	r, err := NewRegistry(BuiltinContracts()...)
	if err != nil {
		panic(err)
	}
	return r
}
