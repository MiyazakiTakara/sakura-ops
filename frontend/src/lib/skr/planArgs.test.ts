import { describe, expect, it } from 'vitest';
import type { TaskInput } from '../api/tasks';
import { parseHostAliases, parseInputs, parseTtl } from './planArgs';

const inputs: TaskInput[] = [
	{ name: 'msg', type: 'string', label: '', required: true },
	{ name: 'n', type: 'integer', label: '', required: false, default: 1 },
	{ name: 'v', type: 'boolean', label: '', required: false },
	{ name: 'l', type: 'string_list', label: '', required: false },
	{ name: 'mode', type: 'string', label: '', required: false, enum: ['full', 'quick'] }
];

describe('parseHostAliases', () => {
	it('accepts distinct aliases and refuses empty, duplicate and malformed ones', () => {
		expect(parseHostAliases('lab-01, lab-02')).toEqual({ ok: true, value: ['lab-01', 'lab-02'] });
		expect(parseHostAliases('a,,b').ok).toBe(false);
		expect(parseHostAliases('a,A').ok).toBe(false);
		expect(parseHostAliases('a b').ok).toBe(false);
		expect(parseHostAliases('$(x)').ok).toBe(false);
		expect(parseHostAliases(Array.from({ length: 101 }, (_, i) => `h${i}`).join(',')).ok).toBe(
			false
		);
	});
});

describe('parseInputs', () => {
	it('types values by the declared input', () => {
		expect(parseInputs(inputs, 'msg=hi=there\nn=-5\nv=true\nl=a, b,c\nmode=full')).toEqual({
			ok: true,
			value: { msg: 'hi=there', n: -5, v: true, l: ['a', 'b', 'c'], mode: 'full' }
		});
	});
	it('refuses unknown names, bad types, enum violations, duplicates and missing required ones', () => {
		for (const bad of [
			'msg=a\nx=1',
			'msg=a\nn=1.5',
			'msg=a\nv=yes',
			'msg=a\nmode=other',
			'msg=a\nmsg=b',
			'noequals',
			'=x',
			'msg=a\u0007b'
		]) {
			expect(parseInputs(inputs, bad).ok, bad).toBe(false);
		}
		const m = parseInputs(inputs, undefined);
		expect(m.ok).toBe(false);
		expect(!m.ok && m.message).toContain('msg');
	});
});

describe('parseTtl', () => {
	it('bounds', () => {
		expect(parseTtl(undefined)).toEqual({ ok: true, value: undefined });
		expect(parseTtl('900')).toEqual({ ok: true, value: 900 });
		for (const b of ['59', '86401', 'x', '1e3', '-60']) expect(parseTtl(b).ok, b).toBe(false);
	});
});
