// Pure logic of the settings form. The server is the authority on every value; the checks here
// only give early, Polish feedback and decide what to send. Nothing here grants or denies access.
import type { FieldError } from '../api/errors';
import type { InstanceSettings, PatchSettingsRequest } from '../api/settings';

export type Field = 'instance_name' | 'timezone' | 'public_url';
export const FIELDS: readonly Field[] = ['instance_name', 'timezone', 'public_url'];

export interface Draft {
	instance_name: string;
	timezone: string;
	public_url: string;
}

export const MAX_NAME = 100;
export const MAX_URL = 2048;

export function draftFrom(s: InstanceSettings): Draft {
	return { instance_name: s.instance_name, timezone: s.timezone, public_url: s.public_url };
}

function normalised(d: Draft): Draft {
	return {
		instance_name: d.instance_name.trim(),
		timezone: d.timezone.trim(),
		public_url: d.public_url.trim()
	};
}

/** Only the fields that differ from `current`, with its revision; null when nothing changed. */
export function buildPatch(current: InstanceSettings, draft: Draft): PatchSettingsRequest | null {
	const d = normalised(draft);
	const patch: PatchSettingsRequest = { revision: current.revision };
	let changed = false;
	for (const f of FIELDS) {
		if (d[f] !== current[f]) {
			patch[f] = d[f];
			changed = true;
		}
	}
	return changed ? patch : null;
}

export type FieldMessages = Partial<Record<Field, string>>;

/** Early hints. Returns the messages of the fields that are plainly wrong. */
export function checkDraft(draft: Draft): FieldMessages {
	const d = normalised(draft);
	const out: FieldMessages = {};
	if (d.instance_name === '') out.instance_name = 'Podaj nazwę instancji.';
	else if ([...d.instance_name].length > MAX_NAME)
		out.instance_name = `Nazwa może mieć najwyżej ${MAX_NAME} znaków.`;
	if (d.timezone === '') out.timezone = 'Podaj strefę czasową, na przykład Europe/Warsaw lub UTC.';
	if (d.public_url !== '') {
		if (!d.public_url.toLowerCase().startsWith('https://'))
			out.public_url = 'Adres musi zaczynać się od https://.';
		else if (d.public_url.length > MAX_URL)
			out.public_url = `Adres może mieć najwyżej ${MAX_URL} znaków.`;
	}
	return out;
}

const SERVER_MESSAGES: Record<Field, string> = {
	instance_name: 'Nazwa musi mieć od 1 do 100 znaków i nie może zawierać znaków sterujących.',
	timezone: 'Nieznana strefa czasowa. Użyj nazwy IANA, na przykład Europe/Warsaw lub UTC.',
	public_url:
		'Adres musi być adresem https:// z nazwą hosta, bez danych logowania, zapytania ani fragmentu.'
};

/** Maps the server's field errors to Polish messages; errors without a field go to `rest`. */
export function fieldMessages(errors: readonly FieldError[]): {
	fields: FieldMessages;
	rest: string[];
} {
	const fields: FieldMessages = {};
	const rest: string[] = [];
	for (const e of errors) {
		if ((FIELDS as readonly string[]).includes(e.path)) {
			fields[e.path as Field] = SERVER_MESSAGES[e.path as Field];
		} else if (e.path === 'revision') {
			rest.push('Brakuje wersji ustawień. Wczytaj je ponownie.');
		} else if (e.path === 'body') {
			rest.push('Nie wprowadzono żadnej zmiany.');
		} else {
			rest.push('Serwer odrzucił wprowadzone wartości.');
		}
	}
	return { fields, rest };
}

export const FIELD_LABEL: Record<Field, string> = {
	instance_name: 'Nazwa instancji',
	timezone: 'Domyślna strefa czasowa',
	public_url: 'Adres publiczny'
};

/** The first field to focus after a failed save, in form order. */
export function firstInvalid(m: FieldMessages): Field | null {
	return FIELDS.find((f) => m[f] !== undefined) ?? null;
}

/** Time zone names offered as suggestions; empty where the browser cannot list them. */
export function timezoneChoices(): string[] {
	const intl = Intl as unknown as { supportedValuesOf?: (k: string) => string[] };
	try {
		const list = intl.supportedValuesOf?.('timeZone') ?? [];
		return list.includes('UTC') ? list : ['UTC', ...list];
	} catch {
		return ['UTC'];
	}
}

/** Date and time of a server timestamp for display, in the viewer's locale. */
export function formatStamp(iso: string): string {
	const d = new Date(iso);
	if (Number.isNaN(d.getTime())) return iso;
	return d.toLocaleString('pl-PL', { dateStyle: 'medium', timeStyle: 'medium' });
}
