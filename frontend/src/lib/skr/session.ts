// One skr session: turns a line into a result using the lexer, the registry and the commands.
// No DOM and no xterm, so it is unit-testable and the same code serves any renderer.
import { getGroupPage } from './api';
import { complete, type Completion } from './complete';
import { describe, helpFor, registry, unknownOutput } from './commands';
import type { SkrContext, SkrHost } from './context';
import type { History } from './history';
import { lex } from './lex';
import type { CommandOutput, CommandSpec, OutLine } from './registry';
import { UUID, usageLine } from './registry';

const GROUP_CACHE_MS = 30_000;

export interface SessionOptions {
	history: History;
	confirm: (question: string, signal: AbortSignal) => Promise<boolean>;
	/** Opens the editor (CodeMirror, loaded on demand). Omitted where there is no editor. */
	edit?: (text: string, signal: AbortSignal) => Promise<{ saved: boolean; text: string }>;
	/** Prints lines of a running command (the terminal writes them below the command line). */
	print?: (lines: readonly OutLine[]) => void;
	now?: () => number;
}

export class SkrSession {
	readonly #host: SkrHost;
	readonly #opts: SessionOptions;
	#groups: { ids: string[]; at: number } | null = null;
	readonly #draft = { text: '' };

	constructor(host: SkrHost, opts: SessionOptions) {
		this.#host = host;
		this.#opts = opts;
	}

	#ctx(signal: AbortSignal): SkrContext {
		return {
			host: this.#host,
			signal,
			history: this.#opts.history,
			confirm: (q) => this.#opts.confirm(q, signal),
			draft: this.#draft,
			print: this.#opts.print,
			edit: this.#opts.edit
				? (t) => (this.#opts.edit as NonNullable<SessionOptions['edit']>)(t, signal)
				: undefined
		};
	}

	/** Runs one submitted line. Never throws: a failing command becomes an error output. */
	async run(line: string, signal: AbortSignal): Promise<CommandOutput | null> {
		const lexed = lex(line);
		if (!lexed.ok) {
			return {
				ok: false,
				lines: [{ text: lexed.error.message, tone: 'error' }],
				summary: 'Błąd składni polecenia.'
			};
		}
		const ctx = this.#ctx(signal);
		const parsed = registry.parse(lexed.tokens);
		switch (parsed.kind) {
			case 'empty':
				return null;
			case 'unknown':
				// Not recorded: it may be something typed by mistake that must not be recalled.
				return unknownOutput(parsed.suggestions);
			case 'help':
				this.#record(line, null);
				return parsed.spec ? describe(parsed.spec) : helpFor(parsed.prefix, ctx);
			case 'group':
				this.#record(line, null);
				return helpFor(parsed.prefix, ctx);
			case 'usage':
				this.#record(line, parsed.spec);
				return {
					ok: false,
					lines: [
						{ text: parsed.message, tone: 'error' },
						{ text: `Użycie: ${usageLine(parsed.spec)}`, tone: 'muted' }
					],
					summary: parsed.message
				};
			case 'ok':
				this.#record(line, parsed.spec);
				try {
					return await parsed.spec.run(parsed.args, ctx);
				} catch {
					// The cause is not shown: it could carry server text. The command already
					// reports expected failures itself.
					return {
						ok: false,
						lines: [
							{ text: 'Polecenie nie powiodło się (błąd wewnętrzny terminala).', tone: 'error' }
						],
						summary: 'Polecenie nie powiodło się.'
					};
				}
		}
	}

	/** Only lines that resolved to a known command, and are not sensitive, enter the history. */
	#record(line: string, spec: CommandSpec<SkrContext> | null): void {
		if (spec?.sensitive) return;
		this.#opts.history.add(line);
	}

	async complete(line: string, signal: AbortSignal): Promise<Completion | null> {
		const held = new Set(this.#host.globalPermissions);
		return complete(line, registry, {
			visible: (s) => !s.permission || this.#host.mode !== 'signed_in' || held.has(s.permission),
			groupIds: () => this.#groupIds(signal)
		});
	}

	async #groupIds(signal: AbortSignal): Promise<string[]> {
		if (this.#host.mode !== 'signed_in') return [];
		const now = (this.#opts.now ?? Date.now)();
		if (this.#groups && now - this.#groups.at < GROUP_CACHE_MS) return this.#groups.ids;
		const r = await getGroupPage(this.#ctx(signal));
		if (!r.ok) return [];
		this.#groups = { ids: r.data.items.map((g) => g.id).filter((id) => UUID.test(id)), at: now };
		return this.#groups.ids;
	}
}
