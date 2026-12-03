import { describe, expect, it } from 'vitest';
import type { Requester } from './client';
import { getHostResources, toHostResources } from './hostResources';

const HID = '3f2b6c1e-8a4d-4c5e-9b7a-1d2e3f4a5b6c';

function fake(status: number, body: unknown) {
	const seen: { method: string; path: string }[] = [];
	const r: Requester = {
		fetch: async (path, init) => {
			seen.push({ method: init?.method ?? 'GET', path });
			return new Response(JSON.stringify(body), {
				status,
				headers: { 'Content-Type': 'application/json' }
			});
		}
	};
	return { r, seen };
}

const ok = {
	host_id: HID,
	collected: true,
	status: 'ok',
	mem_total_bytes: 8589934592,
	mem_available_bytes: 4294967296,
	swap_total_bytes: 0,
	swap_used_bytes: 0,
	load1_milli: 520,
	load5_milli: 1500,
	load15_milli: 59,
	cpu_count: 4,
	cpu_model: 'Fictional CPU',
	uptime_seconds: 93784,
	disk_max_used_percent: 95,
	disk_max_used_mount: '/data',
	disk_mounts_count: 3,
	inode_max_used_percent: 40,
	observed_at: '2026-03-04T05:06:07Z',
	received_at: '2026-03-04T05:06:08Z',
	stale: false,
	stale_after_seconds: 3600
};

describe('host resources', () => {
	it('reads a complete observation', () => {
		expect(toHostResources(ok)).toMatchObject({
			collected: true,
			status: 'ok',
			memTotalBytes: 8589934592,
			load1Milli: 520,
			cpuCount: 4,
			diskMaxUsedMount: '/data',
			inodeMaxUsedPercent: 40,
			stale: false,
			staleAfterSeconds: 3600
		});
	});
	it('reads "nothing collected yet"', () => {
		expect(toHostResources({ host_id: HID, collected: false })).toEqual({
			collected: false,
			hostId: HID
		});
	});
	it('a partial reading keeps absent values absent (undefined, never 0) and its reason', () => {
		const { load1_milli, load5_milli, load15_milli, inode_max_used_percent, ...rest } = ok;
		void [load1_milli, load5_milli, load15_milli, inode_max_used_percent];
		const r = toHostResources({ ...rest, status: 'partial', error_code: 'loadavg_malformed' });
		expect(r).toMatchObject({ collected: true, status: 'partial', errorCode: 'loadavg_malformed' });
		expect(r && r.collected && r.load1Milli).toBeUndefined();
		expect(r && r.collected && 'inodeMaxUsedPercent' in r).toBe(false);
	});
	it.each([
		['no host_id', { ...ok, host_id: undefined }],
		['collected missing', { ...ok, collected: undefined }],
		['unknown status', { ...ok, status: 'fine' }],
		['ok with an error code', { ...ok, error_code: 'meminfo_malformed' }],
		['partial without a code', { ...ok, status: 'partial' }],
		['percent over 100', { ...ok, disk_max_used_percent: 101 }],
		['negative load', { ...ok, load1_milli: -1 }],
		['fractional memory', { ...ok, mem_total_bytes: 1.5 }],
		['memory as a string', { ...ok, mem_total_bytes: '8' }],
		['memory beyond the exact range', { ...ok, mem_total_bytes: Number.MAX_SAFE_INTEGER + 2 }],
		['zero cpus', { ...ok, cpu_count: 0 }],
		['too many mounts', { ...ok, disk_mounts_count: 65 }],
		['empty mount', { ...ok, disk_max_used_mount: '' }],
		['stale not a boolean', { ...ok, stale: 'no' }],
		['no stale_after_seconds', { ...ok, stale_after_seconds: undefined }],
		['no received_at', { ...ok, received_at: undefined }]
	])('refuses %s', (_n, v) => expect(toHostResources(v)).toBeNull());
	it('calls the resources endpoint with a path-encoded id; a body that is not the contract is bad_response', async () => {
		const good = fake(200, ok);
		expect(await getHostResources(good.r, HID)).toMatchObject({ ok: true });
		expect(good.seen[0]).toEqual({ method: 'GET', path: `/api/v1/hosts/${HID}/resources` });
		const bad = fake(200, { host_id: HID });
		expect(await getHostResources(bad.r, HID)).toMatchObject({ ok: false, code: 'bad_response' });
		const nf = fake(404, { code: 'not_found', message: 'm', request_id: 'r' });
		expect(await getHostResources(nf.r, '../x')).toMatchObject({ ok: false, status: 404 });
		expect(nf.seen[0]?.path).toBe('/api/v1/hosts/..%2Fx/resources');
	});
});
