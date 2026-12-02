import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

// NEXT-021b (docs/dev/security-review-p07.md, row I9): server data — run, host and task names, reason texts, live
// SSE frames, skr output — must only ever reach the DOM through Svelte's escaping or textContent. Any raw-HTML sink in
// the application source fails this test; there is no allow-list.

const srcRoot = fileURLToPath(new URL('../..', import.meta.url));

const sinks: { name: string; re: RegExp }[] = [
	{ name: '{@html}', re: /\{@html\b/ },
	{ name: 'innerHTML', re: /\binnerHTML\b/ },
	{ name: 'outerHTML', re: /\bouterHTML\b/ },
	{ name: 'insertAdjacentHTML', re: /\binsertAdjacentHTML\b/ },
	{ name: 'document.write', re: /\bdocument\.write(ln)?\s*\(/ },
	{ name: 'createContextualFragment', re: /\bcreateContextualFragment\b/ },
	{ name: 'DOMParser', re: /\bDOMParser\b/ },
	{ name: 'javascript: URL', re: /["'`]javascript:/i },
	{ name: 'eval / new Function', re: /\beval\s*\(|\bnew\s+Function\s*\(/ }
];

function scan(source: string): string[] {
	return sinks.filter((s) => s.re.test(source)).map((s) => s.name);
}

function sourceFiles(dir: string): string[] {
	const out: string[] = [];
	for (const name of readdirSync(dir)) {
		const p = join(dir, name);
		if (statSync(p).isDirectory()) {
			out.push(...sourceFiles(p));
		} else if (/\.(svelte|ts|js)$/.test(name) && !/\.test\.ts$/.test(name)) {
			out.push(p);
		}
	}
	return out;
}

describe('no raw HTML sink in the UI source', () => {
	it('the scanner flags every sink form', () => {
		const fixtures = [
			'<p>{@html run.name}</p>',
			'el.innerHTML = reason;',
			'el.outerHTML = x;',
			"el.insertAdjacentHTML('beforeend', x);",
			'document.write(x);',
			'document.writeln(x);',
			'range.createContextualFragment(x);',
			'new DOMParser().parseFromString(x, "text/html");',
			'<a href="javascript:alert(1)">x</a>',
			'eval(code);',
			'new Function(code)();'
		];
		for (const f of fixtures) {
			expect(scan(f), f).not.toEqual([]);
		}
		expect(scan('<p>{run.name}</p> el.textContent = reason;')).toEqual([]);
	});

	it('the application source has none', () => {
		const files = sourceFiles(srcRoot);
		expect(files.length).toBeGreaterThan(50);
		const hits = files.flatMap((f) =>
			scan(readFileSync(f, 'utf8')).map((s) => `${f.slice(srcRoot.length)}: ${s}`)
		);
		expect(hits).toEqual([]);
	});
});
