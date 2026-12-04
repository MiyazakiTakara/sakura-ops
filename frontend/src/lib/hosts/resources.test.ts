import { describe, expect, it } from 'vitest';
import type { HostResources } from '../api/hostResources';
import { toHostResources } from '../api/hostResources';
import { outputRows } from '../runs/results';
import {
	diskText,
	formatBytes,
	formatLoad,
	loadText,
	memoryUsed,
	MISSING,
	needsLinuxBasicV2,
	observationState,
	partialReason,
	swapUsed,
	ttlText,
	uptimeText
} from './resources';

const base = {
	host_id: '3f2b6c1e-8a4d-4c5e-9b7a-1d2e3f4a5b6c',
	collected: true,
	status: 'ok',
	mem_total_bytes: 8589934592,
	mem_available_bytes: 4294967296,
	swap_total_bytes: 2147483648,
	swap_used_bytes: 536870912,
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
const obs = (extra: object = {}, drop: string[] = []) => {
	const v = { ...base, ...extra } as Record<string, unknown>;
	for (const k of drop) delete v[k];
	const r = toHostResources(v);
	if (!r || !r.collected) throw new Error('fixture');
	return r;
};

describe('observation states', () => {
	it('none, fresh and stale; partial is separate from freshness', () => {
		expect(observationState({ collected: false, hostId: 'x' })).toBe('none');
		expect(observationState(obs())).toBe('fresh');
		expect(observationState(obs({ stale: true }))).toBe('stale');
		const partial = obs({ status: 'partial', error_code: 'meminfo_unavailable' });
		expect(observationState(partial as HostResources)).toBe('fresh');
	});
});

describe('formatting', () => {
	it.each([
		[0, '0 B'],
		[1023, '1023 B'],
		[1024, '1,0 KiB'],
		[8589934592, '8,0 GiB'],
		[1649267441664, '1,5 TiB']
	])('%i bytes', (n, text) => expect(formatBytes(n)).toBe(text));
	it('a value that was not read is "brak odczytu", never 0', () => {
		expect(formatBytes(undefined)).toBe(MISSING);
		expect(formatLoad(undefined)).toBe(MISSING);
		expect(memoryUsed(obs({}, ['mem_available_bytes']))).toBe(MISSING);
		expect(swapUsed(obs({}, ['swap_total_bytes', 'swap_used_bytes']))).toBe(MISSING);
		expect(loadText(obs({}, ['load5_milli', 'load15_milli', 'load1_milli']))).toBe(MISSING);
		expect(
			diskText(obs({}, ['disk_max_used_percent', 'disk_max_used_mount', 'disk_mounts_count']))
		).toBe(MISSING);
		expect(uptimeText(obs({}, ['uptime_seconds']))).toBe(MISSING);
	});
	it('prints memory in use, swap, load, disk and uptime', () => {
		const r = obs();
		expect(memoryUsed(r)).toBe('4,0 GiB z 8,0 GiB');
		expect(swapUsed(r)).toBe('512,0 MiB z 2,0 GiB');
		expect(swapUsed(obs({ swap_total_bytes: 0, swap_used_bytes: 0 }))).toBe('brak swapu');
		expect(loadText(r)).toBe('0,52 / 1,50 / 0,06');
		expect(diskText(r)).toBe('95% (/data), sprawdzono systemów plików: 3');
		expect(uptimeText(r)).toBe('1 d 2 h 3 min');
	});
	it('the TTL in words', () => {
		expect(ttlText(3600)).toBe('1 h');
		expect(ttlText(5400)).toBe('90 min');
		expect(ttlText(7200)).toBe('2 h');
	});
	it('names the reason of a partial reading, in Polish, with the stable code', () => {
		const r = obs({ status: 'partial', error_code: 'disk_unreadable' });
		expect(partialReason(r)).toContain('(disk_unreadable)');
		expect(partialReason(r)).toContain('nie można odczytać');
		expect(partialReason(obs({ status: 'partial', error_code: 'something_new' }))).toBe(
			'odczyt niepełny (something_new)'
		);
	});
});

describe('run screen rows of a linux.resources result', () => {
	it('shows bytes, load and percent in words, in a fixed order, and the partial reason', () => {
		const rows = outputRows({
			outcome: 'succeeded',
			effect: 'none',
			receivedAt: '2026-03-04T05:06:08Z',
			outputs: {
				disk_max_used_percent: 95,
				mem_total_bytes: 8589934592,
				load1_milli: 520,
				status: 'partial',
				error_code: 'inodes_unsupported',
				adapter_id: 'linux-procfs'
			}
		});
		expect(rows.map((r) => r.key)).toEqual([
			'mem_total_bytes',
			'load1_milli',
			'disk_max_used_percent',
			'status',
			'error_code'
		]);
		expect(rows.map((r) => r.value)).toEqual([
			'8,0 GiB',
			'0,52',
			'95%',
			'częściowy',
			'żaden system plików nie podaje liczby i-węzłów (inodes_unsupported)'
		]);
	});
});

describe('a host on an older linux-basic', () => {
	it('is told it needs linux-basic version 2, and nothing is claimed for other profiles', () => {
		expect(needsLinuxBasicV2({ slug: 'linux-basic', version: 1 })).toBe(true);
		expect(needsLinuxBasicV2({ slug: 'linux-basic', version: 2 })).toBe(false);
		expect(needsLinuxBasicV2({ slug: 'linux-basic', version: 3 })).toBe(false);
		expect(needsLinuxBasicV2({ slug: 'team-base', version: 1 })).toBe(false);
		expect(needsLinuxBasicV2(undefined)).toBe(false);
	});
});
