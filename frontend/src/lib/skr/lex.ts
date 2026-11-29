// Tokenizer of the skr command language. This is NOT a shell: there is no expansion, no
// substitution, no pipes, no redirection, no variables, no globbing, no comments and nothing is
// ever executed by the operating system. A line is split into words and handed to the typed
// command registry; anything the grammar does not define is an error, not "passed through".
//
// Grammar (docs/09-terminal.md, "Implementation notes"):
//   line    = *( SP ) [ word *( SP+ word ) ] *( SP )        SP = space or tab
//   word    = 1*( bare / single / double / escape )          segments concatenate: a"b c"d = ab cd
//   bare    = any character except SP, quotes, backslash and the reserved characters below
//   single  = "'" *( any except "'" ) "'"                    literal, no escapes inside
//   double  = '"' *( any except '"' and "\" / "\\" / '\"' ) '"'   only \\ and \" are escapes
//   escape  = "\" ( SP / "'" / '"' / "\" )                   outside quotes
// Reserved (shell metacharacters, rejected when unquoted so that nobody mistakes the line for
// shell syntax): ; & | < > $ ` ( ) { } [ ] * ! # ~ ^
// Any control, format (bidi, zero width), surrogate or unassigned character is rejected anywhere,
// quoted or not.

export const MAX_LINE = 512;
export const MAX_TOKENS = 32;
export const MAX_TOKEN_LENGTH = 256;

export type LexErrorCode =
	| 'unterminated_quote'
	| 'bad_escape'
	| 'reserved_character'
	| 'control_character'
	| 'line_too_long'
	| 'too_many_tokens'
	| 'token_too_long';

export interface LexError {
	code: LexErrorCode;
	/** Index in UTF-16 units of the offending character. */
	index: number;
	message: string;
}

export interface Token {
	/** Value after quote and escape removal. */
	value: string;
	/** Source span in UTF-16 units: [start, end). */
	start: number;
	end: number;
	/** True when any part was quoted or escaped. */
	quoted: boolean;
	/** True when the token ends inside an unterminated quote (partial mode only). */
	open: boolean;
}

export type LexResult =
	| { ok: true; tokens: Token[]; error?: undefined }
	| { ok: false; error: LexError; tokens: Token[] };

const RESERVED = new Set(';&|<>$`(){}[]*!#~^'.split(''));
const UNSAFE = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}\p{Co}\p{Cn}]/u;

const MESSAGES: Record<LexErrorCode, string> = {
	unterminated_quote: 'Niedomknięty cudzysłów.',
	bad_escape:
		'Nieprawidłowa sekwencja z ukośnikiem; dozwolone: \\\\ \\" \\\' oraz \\ przed spacją (w cudzysłowie "…" tylko \\\\ i \\").',
	reserved_character:
		'Znak zarezerwowany (metaznak powłoki) poza cudzysłowem; skr nie jest powłoką. Ujmij tekst w cudzysłów, jeśli to dane.',
	control_character: 'Znak sterujący lub niewidoczny jest niedozwolony.',
	line_too_long: `Wiersz jest za długi (limit ${MAX_LINE} znaków).`,
	too_many_tokens: `Za dużo słów w poleceniu (limit ${MAX_TOKENS}).`,
	token_too_long: `Słowo jest za długie (limit ${MAX_TOKEN_LENGTH} znaków).`
};

function fail(code: LexErrorCode, index: number, tokens: Token[]): LexResult {
	return { ok: false, error: { code, index, message: MESSAGES[code] }, tokens };
}

/**
 * Splits a line into words. With `partial: true` (completion) an unterminated quote is not an
 * error: the last token is returned with `open: true`.
 */
export function lex(line: string, opts: { partial?: boolean } = {}): LexResult {
	const partial = opts.partial === true;
	if (Array.from(line).length > MAX_LINE) return fail('line_too_long', 0, []);
	const tokens: Token[] = [];
	let i = 0;
	const n = line.length;
	while (i < n) {
		const c = line[i] as string;
		if (c === ' ' || c === '\t') {
			i++;
			continue;
		}
		// Start of a word.
		const start = i;
		let value = '';
		let quoted = false;
		let open = false;
		while (i < n) {
			const ch = line[i] as string;
			if (ch === ' ' || ch === '\t') break;
			const cp = line.codePointAt(i) as number;
			const full = String.fromCodePoint(cp);
			if (ch === "'") {
				quoted = true;
				const close = line.indexOf("'", i + 1);
				const body = close === -1 ? line.slice(i + 1) : line.slice(i + 1, close);
				const bad = UNSAFE.exec(body);
				if (bad) return fail('control_character', i + 1 + bad.index, tokens);
				value += body;
				if (close === -1) {
					if (!partial) return fail('unterminated_quote', i, tokens);
					open = true;
					i = n;
				} else {
					i = close + 1;
				}
			} else if (ch === '"') {
				quoted = true;
				i++;
				let closed = false;
				while (i < n) {
					const d = line[i] as string;
					if (d === '"') {
						closed = true;
						i++;
						break;
					}
					if (d === '\\') {
						const e = line[i + 1];
						if (e === '"' || e === '\\') {
							value += e;
							i += 2;
							continue;
						}
						if (e === undefined && partial) {
							i++;
							open = true;
							break;
						}
						return fail('bad_escape', i, tokens);
					}
					const dcp = String.fromCodePoint(line.codePointAt(i) as number);
					if (UNSAFE.test(dcp)) return fail('control_character', i, tokens);
					value += dcp;
					i += dcp.length;
				}
				if (!closed) {
					if (!partial) return fail('unterminated_quote', start, tokens);
					open = true;
				}
			} else if (ch === '\\') {
				const e = line[i + 1];
				if (e === ' ' || e === '\t' || e === "'" || e === '"' || e === '\\') {
					quoted = true;
					value += e;
					i += 2;
				} else if (e === undefined && partial) {
					i++;
				} else {
					return fail('bad_escape', i, tokens);
				}
			} else {
				if (UNSAFE.test(full)) return fail('control_character', i, tokens);
				if (RESERVED.has(ch)) return fail('reserved_character', i, tokens);
				value += full;
				i += full.length;
			}
			if (Array.from(value).length > MAX_TOKEN_LENGTH) return fail('token_too_long', start, tokens);
		}
		tokens.push({ value, start, end: i, quoted, open });
		if (tokens.length > MAX_TOKENS) return fail('too_many_tokens', start, tokens);
	}
	return { ok: true, tokens };
}

const NEEDS_QUOTES = /[\s'"\\;&|<>$`(){}[\]*!#~^\p{C}]/u;

/** Quotes a value so that lex() returns it unchanged (used by completion and history display). */
export function quoteWord(value: string): string {
	if (value === '') return "''";
	if (!NEEDS_QUOTES.test(value)) return value;
	if (!value.includes("'") && !UNSAFE.test(value)) return `'${value}'`;
	return `"${value.replace(/[\\"]/g, '\\$&')}"`;
}
