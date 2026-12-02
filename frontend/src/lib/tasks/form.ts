// The form generated from a task version's inputs (preview only: nothing is submitted, bound or
// planned). The same rules run on the client as a convenience; binding and validation of real
// values belong to the plan (a later gate) and are done by the server.
import type { InputType, InputValue, TaskInput } from '../api/tasks';

export type FieldValue = string | boolean;

export interface FormField {
	name: string;
	label: string;
	type: InputType;
	required: boolean;
	/** Allowed values as text, when the input declares an enum. */
	options?: string[];
	/** Starting value: the default, or empty. */
	initial: FieldValue;
}

export type FormValues = Record<string, FieldValue>;
export type FormErrors = Record<string, string>;

export const MAX_SAFE = Number.MAX_SAFE_INTEGER;

function asText(v: InputValue | undefined): FieldValue {
	if (v === undefined) return '';
	if (typeof v === 'boolean') return v;
	if (Array.isArray(v)) return v.join('\n');
	return String(v);
}

export function buildForm(inputs: readonly TaskInput[]): FormField[] {
	return inputs.map((i) => {
		const initial: FieldValue =
			i.default !== undefined ? asText(i.default) : i.type === 'boolean' ? false : '';
		return {
			name: i.name,
			label: i.label === '' ? i.name : i.label,
			type: i.type,
			required: i.required,
			...(i.enum && i.enum.length > 0 ? { options: i.enum.map(String) } : {}),
			initial
		};
	});
}

export function initialValues(fields: readonly FormField[]): FormValues {
	return Object.fromEntries(fields.map((f) => [f.name, f.initial]));
}

/** Lines of a string_list field: trimmed, blank lines dropped. */
export function listItems(text: string): string[] {
	return text
		.split(/\r?\n/)
		.map((l) => l.trim())
		.filter((l) => l !== '');
}

/** The error of one field, or null. A value outside the declared options is always an error. */
export function checkField(f: FormField, value: FieldValue | undefined): string | null {
	const v = value ?? f.initial;
	if (f.type === 'boolean') {
		if (typeof v !== 'boolean') return 'Wybierz wartość logiczną.';
		if (f.options && !f.options.includes(String(v))) return 'Wybierz jedną z dozwolonych wartości.';
		return null;
	}
	if (typeof v !== 'string') return 'Nieprawidłowa wartość.';
	if (f.type === 'string_list') {
		const items = listItems(v);
		if (items.length === 0)
			return f.required ? 'Podaj co najmniej jedną pozycję (jedna w wierszu).' : null;
		if (/[\u0000-\u001f\u007f-\u009f]/.test(items.join('')))
			return 'Pozycje nie mogą zawierać znaków sterujących.';
		if (f.options) return 'Lista z ograniczonym zbiorem wartości nie jest obsługiwana.';
		return null;
	}
	const t = v.trim();
	if (t === '') return f.required ? 'To pole jest wymagane.' : null;
	if (f.options && !f.options.includes(t)) return 'Wybierz jedną z dozwolonych wartości.';
	if (f.type === 'integer') {
		if (!/^-?[0-9]+$/.test(t)) return 'Podaj liczbę całkowitą.';
		if (Math.abs(Number(t)) > MAX_SAFE) return 'Liczba jest poza dozwolonym zakresem.';
		return null;
	}
	if (/[\u0000-\u001f\u007f-\u009f]/.test(t)) return 'Tekst nie może zawierać znaków sterujących.';
	return null;
}

export function validateForm(fields: readonly FormField[], values: FormValues): FormErrors {
	const errors: FormErrors = {};
	for (const f of fields) {
		const e = checkField(f, values[f.name]);
		if (e) errors[f.name] = e;
	}
	return errors;
}

/**
 * The values of a plan request: only what the operator filled in or the form prefilled. An empty optional field is left
 * out (the server applies the declared default once, at creation); a required empty one is an error found by validateForm.
 */
export function toInputValues(
	fields: readonly FormField[],
	values: FormValues
): Record<string, string | number | boolean | string[]> {
	const out: Record<string, string | number | boolean | string[]> = {};
	for (const f of fields) {
		const v = values[f.name] ?? f.initial;
		if (f.type === 'boolean') {
			out[f.name] = v === true;
			continue;
		}
		if (typeof v !== 'string') continue;
		if (f.type === 'string_list') {
			const items = listItems(v);
			if (items.length > 0) out[f.name] = items;
			continue;
		}
		const t = v.trim();
		if (t === '') continue;
		out[f.name] = f.type === 'integer' ? Number(t) : t;
	}
	return out;
}
