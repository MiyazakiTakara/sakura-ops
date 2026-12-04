// Dates on the dashboard: the server sends UTC instants; the screen shows relative time as the
// text and the absolute local time in the element's title (and datetime attribute).
const abs = new Intl.DateTimeFormat('pl-PL', { dateStyle: 'medium', timeStyle: 'medium' });

export function formatAbsolute(iso: string): string | null {
	const t = Date.parse(iso);
	return Number.isNaN(t) ? null : abs.format(new Date(t));
}

function days(n: number): string {
	return n === 1 ? '1 dzień' : `${n} dni`;
}

/** "5 min temu", "za 3 dni", "przed chwilą". Null for an unparseable instant: never invented. */
export function formatRelative(iso: string, now: number): string | null {
	const t = Date.parse(iso);
	if (Number.isNaN(t)) return null;
	const diff = t - now;
	const s = Math.round(Math.abs(diff) / 1000);
	if (s < 45) return diff > 0 ? 'za chwilę' : 'przed chwilą';
	const min = Math.round(s / 60);
	let unit: string;
	if (min < 60) unit = `${min} min`;
	else if (Math.round(min / 60) < 24) unit = `${Math.round(min / 60)} godz.`;
	else unit = days(Math.round(min / 1440));
	return diff > 0 ? `za ${unit}` : `${unit} temu`;
}
