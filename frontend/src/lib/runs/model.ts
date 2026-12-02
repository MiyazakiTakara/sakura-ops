// Presentation rules of the plan and run screens. The server authorises everything; these helpers only decide what to
// offer and how to word it.
import type { Host } from '../api/hosts';
import type { PermissionView } from '../api/auth';
import type { TaskDefinition } from '../api/tasks';
import { STATE_LABEL } from '../hosts/model';
import { RUN_STATES, type RunState } from '../api/runs';

/** run.plan is held somewhere (globally or in a group). A hint: every target is checked by the server. */
export function canPlanAnywhere(p: PermissionView): boolean {
	return p.global.includes('run.plan') || p.groups.some((g) => g.permissions.includes('run.plan'));
}

export const TTL_OPTIONS: ReadonlyArray<{ seconds: number; label: string }> = [
	{ seconds: 300, label: '5 minut' },
	{ seconds: 900, label: '15 minut (domyślnie)' },
	{ seconds: 3600, label: '1 godzina' },
	{ seconds: 14400, label: '4 godziny' },
	{ seconds: 86400, label: '24 godziny' }
];
export const DEFAULT_TTL = 900;

/** True when a step uses the simulator: such a task may only target hosts of the lab environment. */
export function usesSimulator(def: Pick<TaskDefinition, 'steps'>): boolean {
	return def.steps.some((s) => s.action.startsWith('sakura.simulator.'));
}

export interface HostChoice {
	host: Host;
	/** Why the host cannot be chosen; absent when it can. */
	disabled?: string;
}

/** Which hosts may be chosen for this task and why the others may not (the server checks again). */
export function hostChoices(
	hosts: readonly Host[],
	def: Pick<TaskDefinition, 'steps'>
): HostChoice[] {
	const sim = usesSimulator(def);
	return hosts.map((host) => {
		if (host.state !== 'active') {
			return {
				host,
				disabled: `serwer jest w stanie „${STATE_LABEL[host.state]}”; planować można tylko na aktywnych`
			};
		}
		if (sim && host.env !== 'lab') {
			return { host, disabled: 'zadanie z symulatorem działa tylko na serwerach w środowisku lab' };
		}
		return { host };
	});
}

export const RUN_STATE_FILTER_LABEL = 'Stan uruchomienia';

export function parseRunState(v: string | null): RunState | undefined {
	return (RUN_STATES as readonly string[]).includes(v ?? '') ? (v as RunState) : undefined;
}

export const runPath = (id: string): string => `/runs/${encodeURIComponent(id)}`;
export const planPath = (id: string): string => `/plans/${encodeURIComponent(id)}`;

export const PLAN_STATUS_LABEL = {
	ready: 'gotowy',
	expired: 'wygasł',
	cancelled: 'anulowany'
} as const;

/** Whole minutes and seconds left until `iso`, or null when it has passed. */
export function timeLeft(iso: string, now: number): string | null {
	const ms = Date.parse(iso) - now;
	if (!(ms > 0)) return null;
	const s = Math.floor(ms / 1000);
	if (s >= 3600) return `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`;
	return `${Math.floor(s / 60)} min ${s % 60} s`;
}
export const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
