// Parsing of the arguments of `plan`: aliases, `--input name=value` pairs typed by the declared inputs of the task version,
// and the time to live. Pure; the server binds and validates everything again.
import type { InputValue, TaskInput } from '../api/tasks';
import { ALIAS_RE } from '../hosts/model';

export type Parsed<T> = { ok: true; value: T } | { ok: false; message: string };

/** `a,b,c` of aliases: 1-100, ASCII alias charset, distinct (case-insensitive). */
export function parseHostAliases(raw: string): Parsed<string[]> {
	const parts = raw.split(',').map((x) => x.trim());
	if (parts.some((p) => p === ''))
		return {
			ok: false,
			message: 'Lista serwerów: aliasy rozdzielone przecinkami, bez pustych pozycji.'
		};
	if (parts.length > 100) return { ok: false, message: 'Plan może mieć najwyżej 100 serwerów.' };
	const seen = new Set<string>();
	for (const p of parts) {
		if (!ALIAS_RE.test(p.toLowerCase())) {
			return {
				ok: false,
				message:
					'Alias: litery ASCII, cyfry, kropka i myślnik (maks. 63 znaki), zaczyna się od litery lub cyfry.'
			};
		}
		if (seen.has(p.toLowerCase()))
			return { ok: false, message: `Serwer ${p} jest na liście dwa razy.` };
		seen.add(p.toLowerCase());
	}
	return { ok: true, value: parts };
}

const INT = /^-?[0-9]{1,15}$/;

/** `name=value` lines (joined by a newline in the option) typed by the declared inputs. Required inputs without default must be given. */
export function parseInputs(
	inputs: readonly TaskInput[],
	joined: string | undefined
): Parsed<Record<string, InputValue>> {
	const out: Record<string, InputValue> = {};
	for (const line of joined === undefined ? [] : joined.split('\n')) {
		const eq = line.indexOf('=');
		if (eq <= 0) return { ok: false, message: `Wejście „${line}” ma mieć postać nazwa=wartość.` };
		const name = line.slice(0, eq);
		const raw = line.slice(eq + 1);
		const def = inputs.find((i) => i.name === name);
		if (!def)
			return {
				ok: false,
				message: `Zadanie nie ma wejścia „${name}”. Dostępne: ${inputs.map((i) => i.name).join(', ') || '(brak)'}.`
			};
		if (name in out) return { ok: false, message: `Wejście „${name}” podano dwa razy.` };
		if (/[\u0000-\u001f\u007f-\u009f]/.test(raw))
			return { ok: false, message: `Wejście „${name}” zawiera znaki sterujące.` };
		switch (def.type) {
			case 'integer':
				if (!INT.test(raw))
					return { ok: false, message: `Wejście „${name}” musi być liczbą całkowitą.` };
				out[name] = Number(raw);
				break;
			case 'boolean':
				if (raw !== 'true' && raw !== 'false')
					return { ok: false, message: `Wejście „${name}” musi mieć wartość true albo false.` };
				out[name] = raw === 'true';
				break;
			case 'string_list': {
				const items = raw
					.split(',')
					.map((x) => x.trim())
					.filter((x) => x !== '');
				if (items.length === 0)
					return {
						ok: false,
						message: `Wejście „${name}” musi mieć co najmniej jedną pozycję (po przecinku).`
					};
				out[name] = items;
				break;
			}
			default:
				out[name] = raw;
		}
		if (
			def.enum &&
			!def.enum.map(String).includes(String(Array.isArray(out[name]) ? '' : out[name]))
		) {
			return { ok: false, message: `Wejście „${name}” przyjmuje tylko: ${def.enum.join(', ')}.` };
		}
	}
	const missing = inputs
		.filter((i) => i.required && i.default === undefined && !(i.name in out))
		.map((i) => i.name);
	if (missing.length > 0)
		return {
			ok: false,
			message: `Brak wymaganych wejść: ${missing.join(', ')}. Użyj --input nazwa=wartość.`
		};
	return { ok: true, value: out };
}

/** `--ttl` in seconds, 60..86400. */
export function parseTtl(raw: string | undefined): Parsed<number | undefined> {
	if (raw === undefined) return { ok: true, value: undefined };
	if (!/^[0-9]{2,5}$/.test(raw) || Number(raw) < 60 || Number(raw) > 86400) {
		return { ok: false, message: 'Czas ważności (--ttl) w sekundach: od 60 do 86400.' };
	}
	return { ok: true, value: Number(raw) };
}
