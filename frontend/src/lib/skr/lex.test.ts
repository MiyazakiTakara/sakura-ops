import { describe, expect, it } from 'vitest';
import { lex, MAX_LINE, MAX_TOKEN_LENGTH, MAX_TOKENS, quoteWord } from './lex';

const words = (line: string): string[] => {
	const r = lex(line);
	if (!r.ok) throw new Error(`lex failed: ${r.error.code}`);
	return r.tokens.map((t) => t.value);
};
const code = (line: string, partial = false): string | undefined => {
	const r = lex(line, { partial });
	return r.ok ? undefined : r.error.code;
};

describe('lex: words and quotes', () => {
	it('splits on spaces and tabs and ignores surrounding blanks', () => {
		expect(words('  groups \t list  ')).toEqual(['groups', 'list']);
		expect(words('')).toEqual([]);
	});
	it('single quotes are literal', () => {
		expect(words(`say 'a "b" \\ c'`)).toEqual(['say', 'a "b" \\ c']);
	});
	it('double quotes allow only \\\\ and \\" escapes', () => {
		expect(words('say "a \\"b\\" \\\\ c"')).toEqual(['say', 'a "b" \\ c']);
		expect(code('say "a\\nb"')).toBe('bad_escape');
	});
	it('segments concatenate and empty quotes make an empty word', () => {
		expect(words(`a"b c"d''`)).toEqual(['ab cd']);
		expect(words(`x ''`)).toEqual(['x', '']);
	});
	it('backslash escapes outside quotes', () => {
		expect(words('a\\ b c')).toEqual(['a b', 'c']);
		expect(code('a\\nb')).toBe('bad_escape');
		expect(code('a\\')).toBe('bad_escape');
	});
	it('Unicode words are kept whole', () => {
		expect(words('zażółć 日本 é')).toEqual(['zażółć', '日本', 'é']);
	});
	it('records spans for completion', () => {
		const r = lex('ab  "c d"');
		expect(r.ok && r.tokens.map((t) => [t.start, t.end, t.quoted])).toEqual([
			[0, 2, false],
			[4, 9, true]
		]);
	});
});

describe('lex: malformed and hostile input', () => {
	it('unterminated quotes are errors, or open tokens in partial mode', () => {
		expect(code(`a 'b`)).toBe('unterminated_quote');
		expect(code('a "b')).toBe('unterminated_quote');
		const r = lex('a "b c', { partial: true });
		expect(r.ok && r.tokens[1]).toMatchObject({ value: 'b c', open: true });
	});
	it('shell metacharacters are rejected when unquoted and fine inside quotes', () => {
		for (const c of ';&|<>$`(){}[]*!#~^') {
			expect(code(`a ${c} b`), c).toBe('reserved_character');
			expect(words(`a '${c}' b`)).toEqual(['a', c, 'b']);
		}
		expect(code('help; logout')).toBe('reserved_character');
		expect(code('help $(id)')).toBe('reserved_character');
		expect(code('a > /etc/x')).toBe('reserved_character');
	});
	it('control and format characters are rejected everywhere', () => {
		expect(code('a\x1bb')).toBe('control_character');
		expect(code('a "b\x00c"')).toBe('control_character');
		expect(code(`a 'b‮c'`)).toBe('control_character');
		expect(code('a​b')).toBe('control_character');
	});
	it('limits: line, tokens, token length', () => {
		expect(code('a'.repeat(MAX_LINE + 1))).toBe('line_too_long');
		expect(code(Array.from({ length: MAX_TOKENS + 1 }, () => 'a').join(' '))).toBe(
			'too_many_tokens'
		);
		expect(code('a'.repeat(MAX_TOKEN_LENGTH + 1))).toBe('token_too_long');
		expect(words(Array.from({ length: MAX_TOKENS }, () => 'a').join(' ')).length).toBe(MAX_TOKENS);
	});
	it('the error message is Polish and does not repeat the input', () => {
		const r = lex('secret-token; x');
		expect(!r.ok && r.error.message).not.toContain('secret-token');
	});
});

describe('quoteWord', () => {
	it('round-trips through lex', () => {
		for (const v of ['plain', 'a b', `it's`, 'q"uote', 'back\\slash', '', 'x;y', '日本']) {
			expect(words(`w ${quoteWord(v)}`)).toEqual(['w', v]);
		}
	});
});
