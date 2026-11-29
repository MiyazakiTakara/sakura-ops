import { describe, expect, it } from 'vitest';
import type { InstanceSettings } from '../api/settings';
import { buildPatch, checkDraft, draftFrom, fieldMessages, firstInvalid } from './form';

const current: InstanceSettings = {
	instance_name: 'SakuraOps',
	timezone: 'UTC',
	public_url: '',
	revision: 3,
	updated_at: '2026-01-02T03:04:05Z'
};

describe('buildPatch', () => {
	it('is null when nothing changed, also after trimming', () => {
		expect(buildPatch(current, draftFrom(current))).toBeNull();
		expect(
			buildPatch(current, { ...draftFrom(current), instance_name: '  SakuraOps ' })
		).toBeNull();
	});
	it('sends only the changed fields and the revision that was read', () => {
		expect(buildPatch(current, { ...draftFrom(current), timezone: 'Europe/Warsaw' })).toEqual({
			revision: 3,
			timezone: 'Europe/Warsaw'
		});
	});
	it('sends an empty public_url to clear it', () => {
		const set = { ...current, public_url: 'https://hub.example.test' };
		expect(buildPatch(set, { ...draftFrom(set), public_url: ' ' })).toEqual({
			revision: 3,
			public_url: ''
		});
	});
});

describe('checkDraft', () => {
	it('accepts the defaults', () => {
		expect(checkDraft(draftFrom(current))).toEqual({});
	});
	it('flags empty fields and non-https addresses, and counts characters not bytes', () => {
		const m = checkDraft({
			instance_name: ' ',
			timezone: '',
			public_url: 'http://hub.example.test'
		});
		expect(Object.keys(m).sort()).toEqual(['instance_name', 'public_url', 'timezone']);
		expect(checkDraft({ ...draftFrom(current), instance_name: 'ż'.repeat(100) })).toEqual({});
		expect(
			checkDraft({ ...draftFrom(current), instance_name: 'ż'.repeat(101) }).instance_name
		).toBeDefined();
	});
	it('leaves deep validation (zones, URL syntax) to the server', () => {
		expect(checkDraft({ ...draftFrom(current), timezone: 'Mars/Olympus' })).toEqual({});
	});
});

describe('fieldMessages', () => {
	it('maps field errors to Polish text and never shows the server message', () => {
		const { fields, rest } = fieldMessages([
			{ path: 'timezone', code: 'timezone', message: 'unknown IANA time zone name' },
			{ path: 'body', code: 'empty', message: 'x' },
			{ path: 'weird', code: 'x', message: 'y' }
		]);
		expect(fields.timezone).toMatch(/IANA/);
		expect(JSON.stringify(fields)).not.toContain('unknown IANA');
		expect(rest).toHaveLength(2);
	});
	it('focuses the first invalid field in form order', () => {
		expect(firstInvalid({ public_url: 'a', timezone: 'b' })).toBe('timezone');
		expect(firstInvalid({})).toBeNull();
	});
});
