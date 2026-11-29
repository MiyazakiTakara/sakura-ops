import { describe, expect, it } from 'vitest';
import type { ApiFailure } from '../api/client';
import { isDraftConflict, taskFailureMessage } from './messages';

const f = (code: string, status: number, extra: Partial<ApiFailure> = {}): ApiFailure => ({
	ok: false,
	status,
	code,
	fieldErrors: [],
	...extra
});

describe('taskFailureMessage', () => {
	it.each([
		['slug_reserved', 409, 'zarezerwowany'],
		['task_retired', 409, 'wycofane'],
		['version_conflict', 409, 'wyższego numeru wersji'],
		['version_not_greater', 409, 'większy niż każda'],
		['builtin_immutable', 409, 'niezmienne'],
		['draft_limit', 409, '50 szkiców'],
		['payload_too_large', 413, '64 KiB'],
		['precondition_failed', 412, 'Wczytaj aktualną'],
		['precondition_required', 428, 'Brak wersji szkicu']
	])('%s is explained in Polish', (code, status, part) => {
		expect(taskFailureMessage(f(code, status), 'task_save')).toContain(part);
	});

	it('a 403 on publish names task.publish, on a draft task.write', () => {
		expect(taskFailureMessage(f('forbidden', 403), 'task_publish')).toContain('task.publish');
		expect(taskFailureMessage(f('forbidden', 403), 'task_save')).toContain('task.write');
	});

	it('invalid_task with issues points at the list', () => {
		const m = taskFailureMessage(
			f('invalid_task', 422, { issues: [{ code: 'x', path: '', message: '' }] }),
			'task_save'
		);
		expect(m).toContain('nic nie zostało zapisane');
	});

	it('falls back to the shared messages (unreachable, 503, generic)', () => {
		expect(taskFailureMessage(f('unreachable', 0), 'task')).toContain('Nie można połączyć');
		expect(taskFailureMessage(f('x', 503), 'task')).toContain('chwilowo niedostępna');
		expect(taskFailureMessage(f('weird', 500), 'task_publish')).toContain('opublikować wersji');
	});

	it('never shows the server text', () => {
		expect(taskFailureMessage(f('x', 500), 'tasks')).not.toMatch(/[a-z]+ [a-z]+ failed/);
	});

	it('recognises the draft conflict', () => {
		expect(isDraftConflict(f('precondition_failed', 412))).toBe(true);
		expect(isDraftConflict(f('not_found', 404))).toBe(false);
	});
});
