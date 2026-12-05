import { describe, expect, it } from 'vitest';
import { toHostStatus } from './hostStatus';
import {
	ageText,
	needsLinuxBasicV3,
	packagesText,
	rebootText,
	servicesText,
	updatesText,
	UNKNOWN,
	UNSUPPORTED
} from '../hosts/status';

const host_id = '3f2b6c1e-8a4d-4c5e-9b7a-1d2e3f4a5b6c';
const times = {
	observed_at: '2026-03-04T05:06:07Z',
	received_at: '2026-03-04T05:06:08Z',
	stale: false,
	stale_after_seconds: 3600
};
const system = {
	collected: true,
	status: 'ok',
	services_state: 'ok',
	services_running_count: 12,
	pkg_manager: 'dpkg',
	packages_state: 'ok',
	packages_installed_count: 640,
	reboot_state: 'required',
	...times
};
const updates = {
	collected: true,
	status: 'ok',
	updates_source: 'apt',
	updates_state: 'ok',
	upgradable_count: 4,
	security_count: 1,
	cache_age_seconds: 7200,
	...times
};
const body = (s: unknown = system, u: unknown = updates) => ({ host_id, system: s, updates: u });
const mut = (o: object, f: (m: Record<string, unknown>) => void) => {
	const m = { ...o } as Record<string, unknown>;
	f(m);
	return m;
};

describe('toHostStatus', () => {
	it('accepts a full reading', () => {
		const r = toHostStatus(body());
		expect(r?.system.collected && r.system.servicesRunningCount).toBe(12);
		expect(r?.updates.collected && r.updates.securityCount).toBe(1);
	});
	it('accepts uncollected parts and nothing else', () => {
		const r = toHostStatus(body({ collected: false }, { collected: false }));
		expect(r?.system).toEqual({ collected: false });
		expect(r?.updates).toEqual({ collected: false });
	});
	it('keeps unsupported and unknown parts without numbers', () => {
		const sys = mut(system, (m) => {
			m.status = 'partial';
			m.error_code = 'rpm_count_unsupported';
			m.pkg_manager = 'rpm';
			m.packages_state = 'unsupported';
			delete m.packages_installed_count;
			m.reboot_state = 'unknown';
		});
		const up = mut(updates, (m) => {
			m.status = 'partial';
			m.error_code = 'rpm_db_unreadable';
			m.updates_source = 'dnf';
			m.updates_state = 'unknown';
			delete m.upgradable_count;
			delete m.security_count;
		});
		const r = toHostStatus(body(sys, up));
		expect(r).not.toBeNull();
		if (r?.system.collected && r.updates.collected) {
			expect(packagesText(r.system)).toBe(`${UNSUPPORTED} (rpm)`);
			expect(rebootText(r.system)).toBe(UNKNOWN);
			expect(updatesText(r.updates)).toBe(UNKNOWN);
			expect(ageText(r.updates.cacheAgeSeconds)).toBe('2 h');
		}
	});
	it('refuses bodies that do not match the contract', () => {
		const bad: unknown[] = [
			null,
			{ host_id },
			body({ ...system, reboot_state: 'maybe' }),
			body({ ...system, pkg_manager: 'brew' }),
			body(mut(system, (m) => delete m.services_running_count)),
			body(mut(system, (m) => (m.packages_state = 'unknown'))),
			body({ ...system, services_running_count: -1 }),
			body({ ...system, services_running_count: 1.5 }),
			body({ ...system, error_code: 'x_y' }),
			body(mut(system, (m) => (m.status = 'partial'))),
			body({ ...system, stale_after_seconds: 0 }),
			body(system, { ...updates, security_count: 9 }),
			body(
				system,
				mut(updates, (m) => delete m.security_count)
			),
			body(system, { ...updates, updates_source: 'yum' }),
			body(system, { ...updates, cache_age_seconds: -1 }),
			body(system, { ...updates, collected: 'yes' })
		];
		for (const b of bad) expect(toHostStatus(b), JSON.stringify(b)).toBeNull();
	});
});

describe('display helpers', () => {
	it('never turn an unknown part into 0', () => {
		const r = toHostStatus(
			body(
				mut(system, (m) => {
					m.services_state = 'unsupported';
					delete m.services_running_count;
				})
			)
		);
		if (!r?.system.collected) throw new Error('expected collected');
		expect(servicesText(r.system)).toBe(UNSUPPORTED);
	});
	it('formats ages', () => {
		expect(ageText(undefined)).toBe('brak informacji');
		expect(ageText(30)).toBe('30 s');
		expect(ageText(600)).toBe('10 min');
		expect(ageText(3 * 3600)).toBe('3 h');
		expect(ageText(5 * 86400)).toMatch(/^5 d/);
	});
	it('knows which profiles lack the status tasks', () => {
		expect(needsLinuxBasicV3({ slug: 'linux-basic', version: 2 })).toBe(true);
		expect(needsLinuxBasicV3({ slug: 'linux-basic', version: 3 })).toBe(false);
		expect(needsLinuxBasicV3({ slug: 'custom', version: 1 })).toBe(false);
		expect(needsLinuxBasicV3(undefined)).toBe(false);
	});
});
