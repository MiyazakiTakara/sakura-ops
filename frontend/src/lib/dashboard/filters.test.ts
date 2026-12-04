import { describe, expect, it } from 'vitest';
import { NO_FILTERS, anyFilter, parseFilters, toSearch } from '../hosts/model';
import { releaseText } from '../shell/status';

describe('attention filter of the host list', () => {
	it('round-trips through the URL', () => {
		const f = { ...NO_FILTERS, attention: 'offline' as const };
		expect(toSearch(f)).toBe('?attention=offline');
		expect(parseFilters(new URLSearchParams('?attention=offline')).attention).toBe('offline');
		expect(anyFilter(f)).toBe(true);
	});
	it('drops an unknown or run-only reason instead of forwarding it', () => {
		expect(parseFilters(new URLSearchParams('?attention=bogus')).attention).toBe('');
		expect(parseFilters(new URLSearchParams('?attention=run_failed')).attention).toBe('');
	});
});

describe('releaseText', () => {
	it('shows the injected lab release and its commit', () => {
		expect(releaseText({ version: 'lab-0123456789ab', commit: '0123456789ab' })).toBe(
			'lab-0123456789ab (commit 0123456789ab)'
		);
	});
	it('shows the commit of a dev build when known', () => {
		expect(releaseText({ version: 'dev', commit: 'abcdef012345', modified: true })).toBe(
			'dev (commit abcdef012345, zmodyfikowane drzewo)'
		);
	});
	it('says so when the build has no identification', () => {
		expect(releaseText({ version: 'dev' })).toContain('commit nieznany');
	});
});
