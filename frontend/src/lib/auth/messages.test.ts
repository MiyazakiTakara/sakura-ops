import { describe, expect, it } from 'vitest';
import { formatWait, loginMessage, MSG_INVALID } from './messages';

describe('login messages', () => {
	it('invalid credentials is the generic text', () => {
		expect(loginMessage({ kind: 'failed', reason: 'invalid_credentials' })).toBe(MSG_INVALID);
		expect(MSG_INVALID).toBe('Nieprawidłowa nazwa użytkownika lub hasło.');
	});
	it('throttled shows the wait time', () => {
		expect(loginMessage({ kind: 'failed', reason: 'throttled', retryAfterSec: 31 })).toContain(
			'za 31 s.'
		);
		expect(loginMessage({ kind: 'failed', reason: 'throttled', retryAfterSec: 90 })).toContain(
			'za 2 min.'
		);
		expect(loginMessage({ kind: 'failed', reason: 'throttled' })).toContain('za chwilę');
	});
	it('formatWait rounds minutes up', () => {
		expect(formatWait(59)).toBe('59 s');
		expect(formatWait(60)).toBe('1 min');
		expect(formatWait(61)).toBe('2 min');
	});
});
