// Persisted geometry and open state of the floating window, per user, in localStorage.
// Non-sensitive by construction: six numbers/flags, keyed by the user name (a display value the
// page already shows). Anything read back is validated and clamped; a corrupted or hostile value
// falls back to the defaults. Terminal content is never stored here.

export interface Geometry {
	x: number;
	y: number;
	w: number;
	h: number;
	minimized: boolean;
	maximized: boolean;
}

export interface WindowState extends Geometry {
	open: boolean;
}

export const MIN_W = 280;
export const MIN_H = 160;
const PREFIX = 'sakuraops.skr.window.v1:';
const MAX_DIM = 20_000;

export interface Store {
	getItem(key: string): string | null;
	setItem(key: string, value: string): void;
}

function localStore(): Store | null {
	try {
		return typeof localStorage === 'undefined' ? null : localStorage;
	} catch {
		return null;
	}
}

export const storageKey = (user: string | null): string =>
	`${PREFIX}${user === null ? '~dev' : encodeURIComponent(user)}`;

function finite(v: unknown): v is number {
	return typeof v === 'number' && Number.isFinite(v) && Math.abs(v) <= MAX_DIM;
}

/** Keeps the window inside the viewport and above the minimum size. */
export function clampState(s: WindowState, vw: number, vh: number): WindowState {
	const w = Math.max(Math.min(MIN_W, vw), Math.min(s.w, vw));
	const h = Math.max(Math.min(MIN_H, vh), Math.min(s.h, vh));
	return {
		...s,
		w,
		h,
		x: Math.max(0, Math.min(s.x, vw - w)),
		y: Math.max(0, Math.min(s.y, vh - h))
	};
}

export function loadWindowState(
	user: string | null,
	store: Store | null = localStore()
): WindowState | null {
	if (!store) return null;
	try {
		const raw = store.getItem(storageKey(user));
		if (raw === null) return null;
		const v: unknown = JSON.parse(raw);
		if (typeof v !== 'object' || v === null) return null;
		const o = v as Record<string, unknown>;
		if (!finite(o.x) || !finite(o.y) || !finite(o.w) || !finite(o.h)) return null;
		return {
			x: o.x,
			y: o.y,
			w: o.w,
			h: o.h,
			open: o.open === true,
			minimized: o.minimized === true,
			maximized: o.maximized === true
		};
	} catch {
		return null;
	}
}

export function saveWindowState(
	user: string | null,
	s: WindowState,
	store: Store | null = localStore()
): void {
	if (!store) return;
	try {
		store.setItem(storageKey(user), JSON.stringify(s));
	} catch {
		/* quota or blocked storage: the window simply opens at the default place next time */
	}
}
