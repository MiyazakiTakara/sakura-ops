import { describe, expect, it } from 'vitest';
import { formatDate, tokenStatus } from './format';

describe('tokenStatus', () => {
	const now = Date.parse('2030-06-01T00:00:00Z');
	it('revoked wins over everything', () => {
		expect(
			tokenStatus({ revokedAt: '2030-01-01T00:00:00Z', expiresAt: '2031-01-01T00:00:00Z' }, now)
		).toBe('revoked');
	});
	it('expired at and after the deadline', () => {
		expect(tokenStatus({ expiresAt: '2030-06-01T00:00:00Z' }, now)).toBe('expired');
		expect(tokenStatus({ expiresAt: '2030-05-01T00:00:00Z' }, now)).toBe('expired');
	});
	it('active before the deadline', () => {
		expect(tokenStatus({ expiresAt: '2030-06-01T00:00:01Z' }, now)).toBe('active');
	});
});

describe('formatDate', () => {
	it('shows a dash for missing or malformed values', () => {
		expect(formatDate(undefined)).toBe('—');
		expect(formatDate('not a date')).toBe('—');
		expect(formatDate('2030-06-01T12:00:00Z')).not.toBe('—');
	});
});
