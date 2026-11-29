// Command history of one user. In memory, optionally mirrored to sessionStorage (cleared when
// the tab closes, never localStorage). Only lines that resolved to a known command and are not
// marked sensitive are ever added, so a mistyped secret at the prompt never reaches the history,
// the storage or Up/Down. The caller decides (TerminalSession.record); the class enforces size.

export const MAX_HISTORY = 100;
const STORAGE_PREFIX = 'sakuraops.skr.history.v1:';

export interface KeyValueStore {
	getItem(key: string): string | null;
	setItem(key: string, value: string): void;
	removeItem(key: string): void;
}

function sessionStore(): KeyValueStore | null {
	try {
		return typeof sessionStorage === 'undefined' ? null : sessionStorage;
	} catch {
		return null; // storage blocked (privacy mode): memory only
	}
}

export class History {
	#entries: string[] = [];
	readonly #key: string | null;
	readonly #store: KeyValueStore | null;

	/** `user` null: memory only. */
	constructor(user: string | null, store: KeyValueStore | null = sessionStore()) {
		this.#store = user === null ? null : store;
		this.#key = user === null ? null : `${STORAGE_PREFIX}${encodeURIComponent(user)}`;
		this.#load();
	}

	get entries(): readonly string[] {
		return this.#entries;
	}

	/** Adds a line (consecutive duplicates collapse). Blank lines are ignored. */
	add(line: string): void {
		if (line.trim() === '') return;
		if (this.#entries[this.#entries.length - 1] === line) return;
		this.#entries.push(line);
		if (this.#entries.length > MAX_HISTORY) this.#entries.shift();
		this.#save();
	}

	clear(): void {
		this.#entries = [];
		if (this.#store && this.#key) {
			try {
				this.#store.removeItem(this.#key);
			} catch {
				/* storage unavailable: memory already cleared */
			}
		}
	}

	/** Most recent entry at or before `from` (index) that contains `query`, searching backwards. */
	search(query: string, from: number): number {
		if (query === '') return -1;
		for (let i = Math.min(from, this.#entries.length - 1); i >= 0; i--) {
			if ((this.#entries[i] as string).includes(query)) return i;
		}
		return -1;
	}

	#load(): void {
		if (!this.#store || !this.#key) return;
		try {
			const raw = this.#store.getItem(this.#key);
			if (raw === null) return;
			const v: unknown = JSON.parse(raw);
			if (Array.isArray(v)) {
				this.#entries = v
					.filter((x): x is string => typeof x === 'string' && x.length <= 512)
					.slice(-MAX_HISTORY);
			}
		} catch {
			this.#entries = []; // corrupted value: start clean
		}
	}

	#save(): void {
		if (!this.#store || !this.#key) return;
		try {
			this.#store.setItem(this.#key, JSON.stringify(this.#entries));
		} catch {
			/* quota or blocked storage: memory only */
		}
	}
}
