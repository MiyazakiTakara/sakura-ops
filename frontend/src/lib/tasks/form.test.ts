import { describe, expect, it } from 'vitest';
import type { TaskInput } from '../api/tasks';
import {
	buildForm,
	checkField,
	initialValues,
	listItems,
	toInputValues,
	validateForm
} from './form';

const inputs: TaskInput[] = [
	{ name: 'host_note', type: 'string', label: 'Notatka', required: true },
	{ name: 'count', type: 'integer', label: 'Liczba', required: false, default: 3 },
	{ name: 'verbose', type: 'boolean', label: 'Szczegóły', required: false, default: true },
	{ name: 'quiet', type: 'boolean', label: 'Cicho', required: true },
	{ name: 'packages', type: 'string_list', label: 'Pakiety', required: false, default: ['nginx'] },
	{ name: 'services', type: 'string_list', label: 'Usługi', required: true },
	{
		name: 'scope',
		type: 'string',
		label: 'Zakres',
		required: false,
		default: 'all',
		enum: ['all', 'security']
	},
	{ name: 'level', type: 'string', label: '', required: true, enum: ['a', 'b'] }
];

describe('buildForm', () => {
	const fields = buildForm(inputs);
	it('maps every type and prefills defaults as text', () => {
		const v = initialValues(fields);
		expect(v.host_note).toBe('');
		expect(v.count).toBe('3');
		expect(v.verbose).toBe(true);
		expect(v.quiet).toBe(false);
		expect(v.packages).toBe('nginx');
		expect(v.scope).toBe('all');
	});
	it('keeps required flags, enum options and falls back to the name for an empty label', () => {
		expect(fields.find((f) => f.name === 'host_note')?.required).toBe(true);
		expect(fields.find((f) => f.name === 'scope')?.options).toEqual(['all', 'security']);
		expect(fields.find((f) => f.name === 'level')?.label).toBe('level');
	});
	it('an empty input list is an empty form', () => {
		expect(buildForm([])).toEqual([]);
	});
});

describe('validateForm', () => {
	const fields = buildForm(inputs);
	it('flags the required fields that have no default and nothing else', () => {
		const e = validateForm(fields, initialValues(fields));
		expect(Object.keys(e).sort()).toEqual(['host_note', 'level', 'services']);
	});
	it('accepts a complete form', () => {
		const v = { ...initialValues(fields), host_note: 'x', services: 'sshd\ncron', level: 'a' };
		expect(validateForm(fields, v)).toEqual({});
	});
	const f = (name: string) => fields.find((x) => x.name === name)!;
	it('integer: digits only, safe range', () => {
		expect(checkField(f('count'), '12')).toBeNull();
		expect(checkField(f('count'), '-4')).toBeNull();
		expect(checkField(f('count'), '1.5')).not.toBeNull();
		expect(checkField(f('count'), '1e3')).not.toBeNull();
		expect(checkField(f('count'), 'abc')).not.toBeNull();
		expect(checkField(f('count'), '9007199254740993')).not.toBeNull();
		expect(checkField(f('count'), '')).toBeNull(); // optional: the default is used
	});
	it('enum: only listed values; select value outside the list is an error', () => {
		expect(checkField(f('scope'), 'security')).toBeNull();
		expect(checkField(f('scope'), 'everything')).not.toBeNull();
		expect(checkField(f('level'), '')).not.toBeNull();
	});
	it('string_list: one per line, blanks dropped, required needs one', () => {
		expect(listItems(' a \n\n b\r\nc ')).toEqual(['a', 'b', 'c']);
		expect(checkField(f('services'), '  \n ')).not.toBeNull();
		expect(checkField(f('packages'), '')).toBeNull();
		expect(checkField(f('services'), 'a\u0007b')).not.toBeNull();
	});
	it('string: required, and no control characters', () => {
		expect(checkField(f('host_note'), '   ')).not.toBeNull();
		expect(checkField(f('host_note'), 'ok')).toBeNull();
		expect(checkField(f('host_note'), 'a\u0000b')).not.toBeNull();
	});
	it('boolean is always valid as a checkbox', () => {
		expect(checkField(f('quiet'), false)).toBeNull();
		expect(checkField(f('verbose'), true)).toBeNull();
	});
});

describe('toInputValues', () => {
	const fields = buildForm([
		{ name: 'msg', type: 'string', label: 'M', required: true },
		{ name: 'n', type: 'integer', label: 'N', required: false },
		{ name: 'flag', type: 'boolean', label: 'F', required: false },
		{ name: 'l', type: 'string_list', label: 'L', required: false },
		{ name: 'd', type: 'string', label: 'D', required: false, default: 'x' }
	]);
	it('types values, leaves empty optionals out and keeps defaults prefilled', () => {
		const out = toInputValues(fields, { msg: ' hi ', n: '7', flag: true, l: 'a\n\n b ', d: 'x' });
		expect(out).toEqual({ msg: 'hi', n: 7, flag: true, l: ['a', 'b'], d: 'x' });
		expect(toInputValues(fields, { msg: 'hi', n: '', flag: false, l: '', d: '' })).toEqual({
			msg: 'hi',
			flag: false
		});
	});
});
