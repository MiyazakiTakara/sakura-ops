// Typed command registry of skr. Commands are compiled-in definitions: a name path, typed
// arguments, Polish help, a completion hint and a permission hint. The registry only maps tokens to
// a definition and validates arguments against it; it never evaluates, expands or forwards text.
// The permission field is a HINT for help and completion. The server decides every request.
import type { Token } from './lex';

export type Tone = 'normal' | 'head' | 'muted' | 'ok' | 'warn' | 'error';

export interface OutLine {
	text: string;
	tone?: Tone;
}

export interface CommandOutput {
	lines: OutLine[];
	/** One plain sentence for the screen-reader live region. Defaults to a generic one. */
	summary?: string;
	/** False when the command failed (shown in the summary; the exit is not a process status). */
	ok?: boolean;
	/** The terminal clears the screen after printing this output. */
	clear?: boolean;
}

export type ArgKind = 'word' | 'id' | { readonly oneOf: readonly string[] };

export interface ArgSpec {
	name: string;
	help: string;
	required: boolean;
	kind: ArgKind;
	/** Named completion source resolved by the session (e.g. group identifiers from the API). */
	complete?: 'groupId';
}

/** A named option: `--name value` or `--name=value`. Only declared options are accepted; nothing is passed through. */
export interface OptionSpec {
	name: string;
	/** Placeholder shown in usage, e.g. "alias[,alias]". */
	value: string;
	help: string;
	required?: boolean;
	/** May appear several times; the values are joined with a newline in `args[name]`. */
	repeatable?: boolean;
}

export interface CommandSpec<Ctx> {
	/** Words that select the command, e.g. ['groups', 'list']. */
	path: readonly string[];
	/** Polish one-line description. */
	summary: string;
	args: readonly ArgSpec[];
	options?: readonly OptionSpec[];
	/** Global permission that normally allows this (hint only). */
	permission?: string;
	/** True when the command sends API requests and therefore needs a signed-in session. */
	needsSession: boolean;
	/** True when the command line may contain a secret: it is then never stored in history. */
	sensitive?: boolean;
	run(args: Readonly<Record<string, string>>, ctx: Ctx): Promise<CommandOutput>;
}

export type Parsed<Ctx> =
	| { kind: 'empty' }
	| { kind: 'ok'; spec: CommandSpec<Ctx>; args: Record<string, string> }
	| { kind: 'help'; spec: CommandSpec<Ctx> | null; prefix: readonly string[] }
	| { kind: 'group'; prefix: readonly string[] }
	| { kind: 'unknown'; suggestions: string[] }
	| { kind: 'usage'; spec: CommandSpec<Ctx>; message: string };

export const UUID = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;

export function levenshtein(a: string, b: string): number {
	const x = Array.from(a);
	const y = Array.from(b);
	let prev = Array.from({ length: y.length + 1 }, (_, i) => i);
	for (let i = 1; i <= x.length; i++) {
		const cur = [i];
		for (let j = 1; j <= y.length; j++) {
			cur[j] = Math.min(
				(prev[j] as number) + 1,
				(cur[j - 1] as number) + 1,
				(prev[j - 1] as number) + (x[i - 1] === y[j - 1] ? 0 : 1)
			);
		}
		prev = cur;
	}
	return prev[y.length] as number;
}

export class Registry<Ctx> {
	readonly #specs = new Map<string, CommandSpec<Ctx>>();
	readonly #aliases = new Map<string, string>();

	constructor(specs: readonly CommandSpec<Ctx>[], aliases: Record<string, string> = {}) {
		for (const s of specs) {
			const key = s.path.join(' ');
			if (this.#specs.has(key)) throw new Error(`duplicate command ${key}`);
			this.#specs.set(key, s);
		}
		for (const [from, to] of Object.entries(aliases)) {
			if (!this.#specs.has(to)) throw new Error(`alias ${from} points to unknown command ${to}`);
			this.#aliases.set(from, to);
		}
		// A leaf may not also be a group prefix, otherwise "groups" would be ambiguous.
		for (const s of specs) {
			for (let n = 1; n < s.path.length; n++) {
				if (this.#specs.has(s.path.slice(0, n).join(' '))) {
					throw new Error(`command ${s.path.join(' ')} is shadowed by a shorter command`);
				}
			}
		}
	}

	get specs(): readonly CommandSpec<Ctx>[] {
		return [...this.#specs.values()];
	}

	get aliases(): ReadonlyMap<string, string> {
		return this.#aliases;
	}

	/** Every word path as text, including aliases. */
	allPaths(): string[] {
		return [...this.#specs.keys(), ...this.#aliases.keys()];
	}

	/** Next words that can follow a prefix of whole words (commands and aliases). */
	children(prefix: readonly string[], keep?: (s: CommandSpec<Ctx>) => boolean): string[] {
		const out = new Set<string>();
		for (const p of this.allPaths()) {
			const w = p.split(' ');
			const spec = this.spec(w) as CommandSpec<Ctx>;
			if (keep && !keep(spec)) continue;
			if (w.length > prefix.length && prefix.every((v, i) => w[i] === v)) {
				out.add(w[prefix.length] as string);
			}
		}
		return [...out].sort();
	}

	/** The spec for exactly these words, following aliases. */
	spec(words: readonly string[]): CommandSpec<Ctx> | null {
		const key = words.join(' ');
		return this.#specs.get(this.#aliases.get(key) ?? key) ?? null;
	}

	/** Closest known commands for an unknown input, nearest first (at most 3). */
	suggest(words: readonly string[]): string[] {
		const input = words.join(' ').toLowerCase();
		const head = (words[0] ?? '').toLowerCase();
		const scored: Array<[number, string]> = [];
		for (const p of this.allPaths()) {
			const full = levenshtein(input, p);
			const first = levenshtein(head, p.split(' ')[0] as string);
			const d = Math.min(full, first + (words.length > 1 ? 1 : 0));
			if (d <= Math.max(2, Math.floor(head.length / 3))) scored.push([d, p]);
		}
		scored.sort((a, b) => a[0] - b[0] || a[1].localeCompare(b[1]));
		return [...new Set(scored.map((s) => s[1]))].slice(0, 3);
	}

	parse(tokens: readonly Token[]): Parsed<Ctx> {
		const words = tokens.map((t) => t.value);
		if (words.length === 0) return { kind: 'empty' };
		if (words[0] === '?') return { kind: 'help', spec: null, prefix: words.slice(1) };
		// Longest matching path wins ("groups show" before "groups").
		for (let n = Math.min(words.length, 4); n >= 1; n--) {
			const spec = this.spec(words.slice(0, n));
			if (!spec) continue;
			const rest = words.slice(n);
			if (rest.length === 1 && (rest[0] === '--help' || rest[0] === '-h' || rest[0] === '?')) {
				return { kind: 'help', spec, prefix: spec.path };
			}
			return this.#bind(spec, rest);
		}
		const children = this.children([words[0] as string]);
		if (children.length > 0) {
			const rest = words.slice(1);
			if (rest.length === 0 || rest[0] === '--help' || rest[0] === '-h' || rest[0] === '?') {
				return { kind: 'group', prefix: [words[0] as string] };
			}
			return {
				kind: 'unknown',
				suggestions: this.suggest(words.slice(0, 2)).filter((s) => s.startsWith(`${words[0]} `))
			};
		}
		return { kind: 'unknown', suggestions: this.suggest(words) };
	}

	#bind(spec: CommandSpec<Ctx>, words: readonly string[]): Parsed<Ctx> {
		const args: Record<string, string> = {};
		const rest: string[] = [];
		const options = spec.options ?? [];
		const bad = (message: string): Parsed<Ctx> => ({ kind: 'usage', spec, message });
		for (let i = 0; i < words.length; i++) {
			const w = words[i] as string;
			if (!(w.startsWith('-') && w.length > 1)) {
				rest.push(w);
				continue;
			}
			const eq = w.indexOf('=');
			const name = w.startsWith('--') ? w.slice(2, eq < 0 ? undefined : eq) : '';
			const opt = options.find((o) => o.name === name);
			if (!opt) return bad(`Nieznana opcja. Użyj: help ${spec.path.join(' ')}`);
			let value: string | undefined;
			if (eq >= 0) value = w.slice(eq + 1);
			else if (i + 1 < words.length && !(words[i + 1] as string).startsWith('--'))
				value = words[++i];
			if (value === undefined || value === '')
				return bad(`Opcja --${opt.name} wymaga wartości <${opt.value}>.`);
			if (name in args) {
				if (!opt.repeatable) return bad(`Opcja --${opt.name} może wystąpić tylko raz.`);
				args[name] += `\n${value}`;
			} else args[name] = value;
		}
		for (const o of options) {
			if (o.required && !(o.name in args)) return bad(`Brak opcji --${o.name} <${o.value}>.`);
		}
		if (rest.length > spec.args.length) {
			return {
				kind: 'usage',
				spec,
				message: `Za dużo argumentów (maksymalnie ${spec.args.length}).`
			};
		}
		for (let i = 0; i < spec.args.length; i++) {
			const a = spec.args[i] as ArgSpec;
			const v = rest[i];
			if (v === undefined) {
				if (a.required) {
					return { kind: 'usage', spec, message: `Brak argumentu <${a.name}>.` };
				}
				continue;
			}
			const bad = validateArg(a, v);
			if (bad) return { kind: 'usage', spec, message: bad };
			args[a.name] = v;
		}
		return { kind: 'ok', spec, args };
	}
}

function validateArg(a: ArgSpec, v: string): string | null {
	if (typeof a.kind === 'object') {
		return a.kind.oneOf.includes(v)
			? null
			: `Argument <${a.name}> musi być jednym z: ${a.kind.oneOf.join(', ')}.`;
	}
	if (a.kind === 'id') {
		return UUID.test(v) ? null : `Argument <${a.name}> musi być identyfikatorem UUID.`;
	}
	return null;
}

export function usageLine<Ctx>(spec: CommandSpec<Ctx>): string {
	const args = spec.args.map((a) => (a.required ? `<${a.name}>` : `[${a.name}]`)).join(' ');
	const opts = (spec.options ?? [])
		.map((o) => {
			const t = `--${o.name} <${o.value}>`;
			const x = o.repeatable ? `${t} ...` : t;
			return o.required ? x : `[${x}]`;
		})
		.join(' ');
	const tail = [args, opts].filter((x) => x !== '').join(' ');
	return `${spec.path.join(' ')}${tail ? ` ${tail}` : ''}`;
}
