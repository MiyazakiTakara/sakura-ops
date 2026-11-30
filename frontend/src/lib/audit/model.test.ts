import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { toAuditEvent, toAuditPage, toDeniedPage } from '../api/audit';
import {
	ACTION_LABEL,
	ACTION_PREFIX_LABEL,
	actionLabel,
	anyFilter,
	checkUuid,
	NO_FILTERS,
	parseFilters,
	rangeInverted,
	toApiQuery,
	toSearch
} from './model';

const MIGRATIONS = join(__dirname, '../../../../db/migrations');

/** The action list of the newest migration that replaces audit_events_action_check. */
function dbActions(): string[] {
	const files = readdirSync(MIGRATIONS)
		.filter((f) => /^\d{5}_.*\.sql$/.test(f))
		.sort();
	for (const f of files.reverse()) {
		const sql = readFileSync(join(MIGRATIONS, f), 'utf8').split('-- +goose Down')[0] as string;
		const m = /ADD CONSTRAINT audit_events_action_check CHECK \(action IN\s*\(([^)]*)\)\)/.exec(
			sql
		);
		if (m) return [...(m[1] as string).matchAll(/'([a-z_.]+)'/g)].map((x) => x[1] as string);
	}
	throw new Error('no migration defines audit_events_action_check');
}

describe('action labels', () => {
	it('cover exactly the actions the database accepts (drift test)', () => {
		const db = dbActions().sort();
		expect(db.length).toBeGreaterThan(30);
		expect(Object.keys(ACTION_LABEL).sort()).toEqual(db);
	});
	it('are non-empty Polish text, never the raw code', () => {
		for (const [code, label] of Object.entries(ACTION_LABEL)) {
			expect(label.length, code).toBeGreaterThan(3);
			expect(label, code).not.toBe(code);
		}
	});
	it('every action belongs to a prefix family offered in the filter', () => {
		for (const code of Object.keys(ACTION_LABEL)) {
			const fam = code.slice(0, code.indexOf('.') + 1);
			const known = fam in ACTION_PREFIX_LABEL || ['settings.', 'group.', 'authz.'].includes(fam);
			expect(known, code).toBe(true);
		}
	});
	it('an unknown action is shown as such, not hidden', () => {
		expect(actionLabel('made.up')).toContain('made.up');
	});
});

describe('filters', () => {
	const p = (q: string) => parseFilters(new URLSearchParams(q));
	it('round trip through the URL', () => {
		const f = {
			action: 'host.',
			result: 'failure' as const,
			host: '3f2b6c1e-8a4d-4c5e-9b7a-1d2e3f4a5b6c',
			actor: '',
			from: '2026-01-02',
			to: '2026-01-05'
		};
		expect(p(toSearch(f).slice(1))).toEqual(f);
		expect(toSearch(NO_FILTERS)).toBe('');
	});
	it('drops values that fail their check instead of forwarding them', () => {
		const f = p('action=host.%25&result=maybe&host=nope&actor=1&from=2026-13-40&to=yesterday');
		expect(f).toEqual(NO_FILTERS);
		expect(anyFilter(f)).toBe(false);
	});
	it('maps whole UTC days to a half-open range', () => {
		expect(toApiQuery({ ...NO_FILTERS, from: '2026-01-02', to: '2026-01-05' })).toEqual({
			since: '2026-01-02T00:00:00Z',
			until: '2026-01-06T00:00:00Z'
		});
		expect(toApiQuery({ ...NO_FILTERS, to: '2026-12-31' }).until).toBe('2027-01-01T00:00:00Z');
	});
	it('detects an inverted range', () => {
		expect(rangeInverted({ ...NO_FILTERS, from: '2026-02-01', to: '2026-01-01' })).toBe(true);
		expect(rangeInverted({ ...NO_FILTERS, from: '2026-01-01', to: '2026-01-01' })).toBe(false);
	});
	it('checks identifiers', () => {
		expect(checkUuid(' ').ok).toBe(true);
		expect(checkUuid('3F2B6C1E-8A4D-4C5E-9B7A-1D2E3F4A5B6C')).toEqual({
			ok: true,
			value: '3f2b6c1e-8a4d-4c5e-9b7a-1d2e3f4a5b6c'
		});
		expect(checkUuid('x').ok).toBe(false);
	});
});

describe('response narrowing', () => {
	const ev = {
		seq: 1,
		occurred_at: '2026-01-01T00:00:00Z',
		action: 'host.create',
		result: 'success',
		code: 'ok',
		client_net: '203.0.113.0/24',
		request_id: 'r1',
		details: { host_id: 'h' },
		actor: { id: 'u1', username: 'alice' }
	};
	it('accepts the contract shape', () => {
		expect(toAuditEvent(ev)?.actor?.username).toBe('alice');
		expect(toAuditPage({ items: [ev], next_cursor: 'c' })?.nextCursor).toBe('c');
	});
	it('refuses anything else', () => {
		expect(toAuditEvent({ ...ev, result: 'maybe' })).toBeNull();
		expect(toAuditEvent({ ...ev, details: { a: 1 } })).toBeNull();
		expect(toAuditEvent({ ...ev, actor: { username: 'x' } })).toBeNull();
		expect(toAuditPage({ items: [ev, {}] })).toBeNull();
		expect(toDeniedPage({ items: [{}] })).toBeNull();
	});
});
