// The last status and update-audit observations of a host (operation getHostStatus, NEXT-031/032). The server authorises and decides
// freshness; the narrowing here only makes sure a body that does not match the contract (enums, ranges, the state/value pairing) is never
// rendered.
import { call, isRecord, type ApiResult, type Requester } from './client';

const enc = encodeURIComponent;

type State = 'ok' | 'unsupported' | 'unknown';

interface Observed {
	status: 'ok' | 'partial';
	errorCode?: string;
	/** The agent's clock. */
	observedAt: string;
	/** The hub's clock; freshness is judged by it. */
	receivedAt: string;
	stale: boolean;
	/** The host's effective observation_ttl_minutes, in seconds. */
	staleAfterSeconds: number;
}

export type SystemStatus =
	| { collected: false }
	| ({
			collected: true;
			servicesState: State;
			servicesRunningCount?: number;
			pkgManager: 'dpkg' | 'rpm' | 'none';
			packagesState: State;
			packagesInstalledCount?: number;
			rebootState: 'required' | 'not_required' | 'unknown';
	  } & Observed);

export type UpdatesStatus =
	| { collected: false }
	| ({
			collected: true;
			updatesSource: 'apt' | 'dnf' | 'none';
			updatesState: 'ok' | 'unknown';
			upgradableCount?: number;
			securityCount?: number;
			cacheAgeSeconds?: number;
	  } & Observed);

export interface HostStatus {
	hostId: string;
	system: SystemStatus;
	updates: UpdatesStatus;
}

const str = (x: unknown): x is string => typeof x === 'string' && x !== '';
const oneOf = <T extends string>(x: unknown, set: readonly T[]): x is T =>
	typeof x === 'string' && (set as readonly string[]).includes(x);

function num(v: Record<string, unknown>, key: string, hi: number): number | undefined | null {
	const x = v[key];
	if (x === undefined) return undefined;
	return typeof x === 'number' && Number.isInteger(x) && x >= 0 && x <= hi ? x : null;
}

function observed(v: Record<string, unknown>): Observed | null {
	if (!str(v.observed_at) || !str(v.received_at) || typeof v.stale !== 'boolean') return null;
	if (v.status !== 'ok' && v.status !== 'partial') return null;
	const after = v.stale_after_seconds;
	if (typeof after !== 'number' || !Number.isInteger(after) || after <= 0) return null;
	// `ok` carries no error code; `partial` always names its reason (the shape the hub stores).
	if ((v.status === 'ok') !== (v.error_code === undefined)) return null;
	if (v.error_code !== undefined && !str(v.error_code)) return null;
	const o: Observed = {
		status: v.status,
		observedAt: v.observed_at,
		receivedAt: v.received_at,
		stale: v.stale,
		staleAfterSeconds: after
	};
	if (v.error_code !== undefined) o.errorCode = v.error_code as string;
	return o;
}

const STATES = ['ok', 'unsupported', 'unknown'] as const;

function toSystem(v: unknown): SystemStatus | null {
	if (!isRecord(v)) return null;
	if (v.collected === false) return { collected: false };
	if (v.collected !== true) return null;
	const o = observed(v);
	if (o === null) return null;
	if (!oneOf(v.services_state, STATES) || !oneOf(v.packages_state, STATES)) return null;
	if (!oneOf(v.pkg_manager, ['dpkg', 'rpm', 'none'] as const)) return null;
	if (!oneOf(v.reboot_state, ['required', 'not_required', 'unknown'] as const)) return null;
	const running = num(v, 'services_running_count', 100000);
	const installed = num(v, 'packages_installed_count', 1000000);
	if (running === null || installed === null) return null;
	// A count exists exactly when its state is ok (the table's rule): never a number for an unknown part, never a hole in a known one.
	if ((v.services_state === 'ok') !== (running !== undefined)) return null;
	if ((v.packages_state === 'ok') !== (installed !== undefined)) return null;
	const out: SystemStatus = {
		...o,
		collected: true,
		servicesState: v.services_state,
		pkgManager: v.pkg_manager,
		packagesState: v.packages_state,
		rebootState: v.reboot_state
	};
	if (running !== undefined) out.servicesRunningCount = running;
	if (installed !== undefined) out.packagesInstalledCount = installed;
	return out;
}

function toUpdates(v: unknown): UpdatesStatus | null {
	if (!isRecord(v)) return null;
	if (v.collected === false) return { collected: false };
	if (v.collected !== true) return null;
	const o = observed(v);
	if (o === null) return null;
	if (!oneOf(v.updates_source, ['apt', 'dnf', 'none'] as const)) return null;
	if (!oneOf(v.updates_state, ['ok', 'unknown'] as const)) return null;
	const up = num(v, 'upgradable_count', 1000000);
	const sec = num(v, 'security_count', 1000000);
	const age = num(v, 'cache_age_seconds', 315360000);
	if (up === null || sec === null || age === null) return null;
	if (
		(v.updates_state === 'ok') !== (up !== undefined) ||
		(up === undefined) !== (sec === undefined)
	)
		return null;
	if (up !== undefined && sec !== undefined && sec > up) return null;
	const out: UpdatesStatus = {
		...o,
		collected: true,
		updatesSource: v.updates_source,
		updatesState: v.updates_state
	};
	if (up !== undefined) out.upgradableCount = up;
	if (sec !== undefined) out.securityCount = sec;
	if (age !== undefined) out.cacheAgeSeconds = age;
	return out;
}

export function toHostStatus(v: unknown): HostStatus | null {
	if (!isRecord(v) || !str(v.host_id)) return null;
	const system = toSystem(v.system);
	const updates = toUpdates(v.updates);
	return system && updates ? { hostId: v.host_id, system, updates } : null;
}

export function getHostStatus(r: Requester, id: string): Promise<ApiResult<HostStatus>> {
	return call(r, 'GET', `/api/v1/hosts/${enc(id)}/status`, { parse: toHostStatus });
}
