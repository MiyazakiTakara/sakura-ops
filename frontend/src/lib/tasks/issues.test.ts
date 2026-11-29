import { readFileSync, readdirSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { isKnownIssue, ISSUE_TEXT, issueText, positionText, sortIssues } from './issues';

const root = new URL('../../../../', import.meta.url);

/** Every code of the docs table (docs/dev/tasks.md, "Error codes"), including the paired rows. */
function docCodes(): string[] {
	const md = readFileSync(new URL('docs/dev/tasks.md', root), 'utf8');
	const section = md.slice(md.indexOf('## Error codes'), md.indexOf('## Strictness decisions'));
	const out = new Set<string>();
	for (const line of section.split('\n')) {
		if (!line.startsWith('|')) continue;
		const cells = line.split('|');
		const codeCell = cells[2] ?? '';
		for (const m of codeCell.matchAll(/`([a-z0-9_]+)`/g)) out.add(m[1] as string);
	}
	return [...out];
}

/** Every code constant the Go validator and the catalog service can emit. */
function goCodes(): string[] {
	const out = new Set<string>();
	for (const dir of ['internal/task', 'internal/catalog']) {
		const base = new URL(`${dir}/`, root);
		for (const f of readdirSync(base)) {
			if (!f.endsWith('.go') || f.endsWith('_test.go')) continue;
			const src = readFileSync(new URL(f, base), 'utf8');
			for (const m of src.matchAll(/Code\w*\s+(?:task\.)?Code\s*=\s*"([a-z0-9_]+)"/g)) {
				out.add(m[1] as string);
			}
		}
	}
	return [...out];
}

describe('issue code mapping', () => {
	it('covers every code of docs/dev/tasks.md', () => {
		const codes = docCodes();
		expect(codes.length).toBeGreaterThan(40);
		expect(codes.filter((c) => !isKnownIssue(c))).toEqual([]);
	});

	it('covers every code constant of the Go validator and catalog', () => {
		const codes = goCodes();
		expect(codes).toContain('duplicate_key');
		expect(codes).toContain('reserved_slug');
		expect(codes.filter((c) => !isKnownIssue(c))).toEqual([]);
	});

	it('has a Polish sentence for every entry and no stale entry', () => {
		const known = new Set([...docCodes(), ...goCodes()]);
		for (const [code, text] of Object.entries(ISSUE_TEXT)) {
			expect(text.length, code).toBeGreaterThan(10);
			expect(text, code).toMatch(/[.)]$/);
			expect(known.has(code), `${code} is not a code of the server`).toBe(true);
		}
	});

	it('shows an unknown code as the code itself, never as a blank or an English message', () => {
		expect(isKnownIssue('brand_new_code')).toBe(false);
		expect(issueText('brand_new_code')).toContain('brand_new_code');
		expect(issueText('constructor')).toContain('constructor'); // not an inherited property
	});

	it('formats positions and orders issues like the document', () => {
		expect(positionText({ code: 'x', path: '', message: '', line: 4, column: 7 })).toBe(
			'wiersz 4, kolumna 7'
		);
		expect(positionText({ code: 'x', path: '', message: '', line: 4 })).toBe('wiersz 4');
		expect(positionText({ code: 'x', path: '', message: '' })).toBe('');
		const s = sortIssues([
			{ code: 'c', path: '', message: '' },
			{ code: 'b', path: '', message: '', line: 5, column: 1 },
			{ code: 'a', path: '', message: '', line: 2, column: 9 },
			{ code: 'a2', path: '', message: '', line: 2, column: 3 }
		]);
		expect(s.map((i) => i.code)).toEqual(['a2', 'a', 'b', 'c']);
	});
});
