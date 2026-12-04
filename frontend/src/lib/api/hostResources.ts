// The last resource observation of a host (operation getHostResources, NEXT-030). The server authorises and decides freshness; the
// narrowing here only makes sure a body that does not match the contract (ranges, the ok/partial shape) is never rendered.
import { call, isRecord, type ApiResult, type Requester } from './client';

const enc = encodeURIComponent;

/**
 * GET /api/v1/hosts/{id}/resources. `collected: false`: nothing was stored yet and nothing is invented. `status` is `ok` (every value
 * was read) or `partial`; a value that was not read is `undefined`, never 0.
 */
export type HostResources =
	{ collected: false; hostId: string } | ({ collected: true; hostId: string } & ObservedResources);

export interface ObservedResources {
	status: 'ok' | 'partial';
	errorCode?: string;
	memTotalBytes?: number;
	memAvailableBytes?: number;
	swapTotalBytes?: number;
	swapUsedBytes?: number;
	load1Milli?: number;
	load5Milli?: number;
	load15Milli?: number;
	cpuCount?: number;
	cpuModel?: string;
	/** Uptime at `observedAt`, not now. */
	uptimeSeconds?: number;
	diskMaxUsedPercent?: number;
	diskMaxUsedMount?: string;
	diskMountsCount?: number;
	inodeMaxUsedPercent?: number;
	/** The agent's clock. */
	observedAt: string;
	/** The hub's clock; freshness is judged by it. */
	receivedAt: string;
	stale: boolean;
	/** The host's effective observation_ttl_minutes, in seconds. */
	staleAfterSeconds: number;
}

const MAX = Number.MAX_SAFE_INTEGER;

/** Inclusive ranges of the contract (api/openapi/sakuraops.v1.yaml, HostResources): wire name, field, lo, hi. */
const NUMBERS = [
	['mem_total_bytes', 'memTotalBytes', 1, MAX],
	['mem_available_bytes', 'memAvailableBytes', 0, MAX],
	['swap_total_bytes', 'swapTotalBytes', 0, MAX],
	['swap_used_bytes', 'swapUsedBytes', 0, MAX],
	['load1_milli', 'load1Milli', 0, 10_000_000],
	['load5_milli', 'load5Milli', 0, 10_000_000],
	['load15_milli', 'load15Milli', 0, 10_000_000],
	['cpu_count', 'cpuCount', 1, 65536],
	['uptime_seconds', 'uptimeSeconds', 0, 3_153_600_000],
	['disk_max_used_percent', 'diskMaxUsedPercent', 0, 100],
	['disk_mounts_count', 'diskMountsCount', 1, 64],
	['inode_max_used_percent', 'inodeMaxUsedPercent', 0, 100]
] as const;

const str = (x: unknown): x is string => typeof x === 'string' && x !== '';

export function toHostResources(v: unknown): HostResources | null {
	if (!isRecord(v) || !str(v.host_id)) return null;
	if (v.collected === false) return { collected: false, hostId: v.host_id };
	if (v.collected !== true) return null;
	if (!str(v.observed_at) || !str(v.received_at)) return null;
	if (v.status !== 'ok' && v.status !== 'partial') return null;
	if (typeof v.stale !== 'boolean') return null;
	const after = v.stale_after_seconds;
	if (typeof after !== 'number' || !Number.isInteger(after) || after <= 0) return null;
	// `ok` carries no error code; `partial` always names its reason (the shape the hub stores).
	if ((v.status === 'ok') !== (v.error_code === undefined)) return null;
	if (v.error_code !== undefined && !str(v.error_code)) return null;
	if (v.cpu_model !== undefined && !str(v.cpu_model)) return null;
	if (v.disk_max_used_mount !== undefined && !str(v.disk_max_used_mount)) return null;
	const out: Extract<HostResources, { collected: true }> = {
		collected: true,
		hostId: v.host_id,
		status: v.status,
		observedAt: v.observed_at,
		receivedAt: v.received_at,
		stale: v.stale,
		staleAfterSeconds: after
	};
	if (v.error_code !== undefined) out.errorCode = v.error_code as string;
	if (v.cpu_model !== undefined) out.cpuModel = v.cpu_model as string;
	if (v.disk_max_used_mount !== undefined) out.diskMaxUsedMount = v.disk_max_used_mount as string;
	for (const [wire, field, lo, hi] of NUMBERS) {
		const x = v[wire];
		if (x === undefined) continue;
		if (typeof x !== 'number' || !Number.isInteger(x) || x < lo || x > hi) return null;
		out[field] = x;
	}
	return out;
}

export function getHostResources(r: Requester, id: string): Promise<ApiResult<HostResources>> {
	return call(r, 'GET', `/api/v1/hosts/${enc(id)}/resources`, { parse: toHostResources });
}
