import { describe, expect, it } from 'vitest';
import {
	charCount,
	newPasswordProblem,
	tokenChoices,
	usernameProblem,
	validateNewUser,
	validatePasswordChange,
	validateToken
} from './validation';

describe('newPasswordProblem', () => {
	it('counts characters, not bytes, for the minimum', () => {
		expect(newPasswordProblem('żółćżółćżółć', 'a')).toBeNull(); // 12 characters, 24 bytes
		expect(newPasswordProblem('żółćżółćżół', 'a')).toMatch(/co najmniej 12/);
		expect(charCount('😀😀')).toBe(2);
	});
	it('bounds the size in bytes', () => {
		expect(newPasswordProblem('x'.repeat(256), 'a')).toBeNull();
		expect(newPasswordProblem('x'.repeat(257), 'a')).toMatch(/256 bajtów/);
		expect(newPasswordProblem('ż'.repeat(129), 'a')).toMatch(/256 bajtów/);
	});
	it('refuses NUL, the username in any case and empty input', () => {
		expect(newPasswordProblem('abcdefgh\0ijkl', 'a')).toMatch(/NUL/);
		expect(newPasswordProblem('Alice.Example', 'alice.example')).toMatch(/nazwa użytkownika/);
		expect(newPasswordProblem('', 'a')).toMatch(/Podaj/);
	});
});

describe('validatePasswordChange', () => {
	const good = {
		current: 'the current phrase',
		next: 'a brand new phrase',
		confirm: 'a brand new phrase'
	};
	it('accepts a valid change', () => {
		expect(validatePasswordChange(good, 'bob')).toEqual({});
	});
	it('reports each field', () => {
		const e = validatePasswordChange({ current: '', next: 'short', confirm: 'other' }, 'bob');
		expect(e.current).toBeDefined();
		expect(e.next).toMatch(/co najmniej/);
		expect(e.confirm).toMatch(/nie jest takie samo/);
	});
	it('refuses a new password equal to the current one', () => {
		const same = 'an identical phrase';
		expect(
			validatePasswordChange({ current: same, next: same, confirm: same }, 'bob').next
		).toMatch(/różnić/);
	});
	it('needs the repeat', () => {
		expect(validatePasswordChange({ ...good, confirm: '' }, 'bob').confirm).toMatch(/Powtórz/);
	});
});

describe('usernames and new users', () => {
	it('follows the server rule', () => {
		for (const ok of ['a', 'Alice.Example', 'x_y-z', '9lives'])
			expect(usernameProblem(ok)).toBeNull();
		for (const bad of ['', '.dot', '-dash', 'with space', 'zażółć', 'a'.repeat(65)]) {
			expect(usernameProblem(bad)).not.toBeNull();
		}
	});
	it('validates both fields', () => {
		expect(validateNewUser({ username: 'dora', password: 'a long enough phrase' })).toEqual({});
		const e = validateNewUser({ username: 'bad name', password: 'short' });
		expect(e.username).toBeDefined();
		expect(e.password).toBeDefined();
	});
});

describe('validateToken', () => {
	it('accepts a good token', () => {
		expect(validateToken({ name: 'ci runner', days: 30, permissions: ['host.read'] })).toEqual({});
	});
	it('checks name, days and permissions', () => {
		const e = validateToken({ name: ' x', days: 91, permissions: [] });
		expect(e.name).toBeDefined();
		expect(e.days).toMatch(/1 do 90/);
		expect(e.permissions).toBeDefined();
		expect(validateToken({ name: 'ok', days: 0, permissions: ['a'] }).days).toBeDefined();
		expect(validateToken({ name: 'ok', days: 1.5, permissions: ['a'] }).days).toBeDefined();
		expect(validateToken({ name: '', days: 1, permissions: ['a'] }).name).toMatch(/Podaj/);
	});
});

describe('tokenChoices', () => {
	it('offers the union of own permissions minus administration, sorted and unique', () => {
		const got = tokenChoices({
			global: ['rbac.manage', 'host.read', 'policy.manage', 'run.plan', 'task.publish'],
			groups: [{ permissions: ['host.read', 'ssh.session', 'enrollment.manage'] }]
		});
		expect(got).toEqual(['host.read', 'run.plan', 'ssh.session', 'task.publish']);
	});
	it('offers nothing for a user without permissions', () => {
		expect(tokenChoices({ global: [], groups: [] })).toEqual([]);
	});
});
