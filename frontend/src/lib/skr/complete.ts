// Tab completion. Offers only what the registry defines and what the server showed this user:
// command words (hidden when the permission hint says the account normally cannot use them),
// enumerated arguments and group identifiers read from the API. It never completes file names,
// secrets or free text.
import { lex, quoteWord } from './lex';
import type { CommandSpec, Registry } from './registry';

export interface Completion {
	/** UTF-16 index in the line where the word being completed starts. */
	start: number;
	/** Full replacement words (already quoted when needed), sorted, without duplicates. */
	candidates: string[];
}

export interface CompleteOptions<Ctx> {
	/** Hides commands the permission hint excludes (presentation only). */
	visible?: (s: CommandSpec<Ctx>) => boolean;
	/** Group ids visible to the user; called only when a group id argument is being completed. */
	groupIds?: () => Promise<readonly string[]>;
}

export async function complete<Ctx>(
	line: string,
	registry: Registry<Ctx>,
	opts: CompleteOptions<Ctx> = {}
): Promise<Completion | null> {
	const lexed = lex(line, { partial: true });
	if (!lexed.ok) return null;
	const tokens = lexed.tokens;
	const last = tokens[tokens.length - 1];
	const typing = last !== undefined && (last.open || last.end === line.length);
	const current = typing ? (last as NonNullable<typeof last>) : undefined;
	const before = (typing ? tokens.slice(0, -1) : tokens).map((t) => t.value);
	const start = current ? current.start : line.length;
	const prefix = current ? current.value : '';

	let words: string[] = [];
	let n = Math.min(before.length, 4);
	let spec: CommandSpec<Ctx> | null = null;
	for (; n >= 1; n--) {
		spec = registry.spec(before.slice(0, n));
		if (spec) break;
	}
	if (spec) {
		const positional = before.slice(n).filter((w) => !w.startsWith('--')).length;
		const arg = spec.args[positional];
		if (prefix.startsWith('-') && spec.options) {
			words = spec.options.map((o) => `--${o.name}`);
		} else if (arg && !before.at(-1)?.startsWith('--')) {
			if (typeof arg.kind === 'object') words = [...arg.kind.oneOf];
			else if (arg.complete === 'groupId' && opts.groupIds) words = [...(await opts.groupIds())];
		}
	} else {
		words = registry.children(before, opts.visible);
	}
	const hits = [...new Set(words.filter((w) => w.startsWith(prefix)))].sort();
	if (hits.length === 0) return null;
	return { start, candidates: hits.map(quoteWord) };
}

export function commonPrefix(words: readonly string[]): string {
	if (words.length === 0) return '';
	let p = words[0] as string;
	for (const w of words) while (!w.startsWith(p)) p = p.slice(0, -1);
	return p;
}
