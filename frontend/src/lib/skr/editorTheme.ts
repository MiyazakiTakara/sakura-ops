// Look of every CodeMirror instance in the app (skr `edit`, the task editor): DESIGN.md tokens
// and a highlight palette that passes WCAG AA on the dark editor background.
import { HighlightStyle } from '@codemirror/language';
import { EditorView } from '@codemirror/view';
import { tags as t } from '@lezer/highlight';

export const editorTheme = EditorView.theme(
	{
		'&': { backgroundColor: 'var(--terminal)', color: 'var(--text)', height: '100%' },
		'.cm-content': { fontFamily: 'var(--font-mono)', caretColor: 'var(--accent)' },
		'.cm-gutters': {
			backgroundColor: 'var(--panel)',
			color: 'var(--muted)',
			border: 'none'
		},
		'.cm-activeLine': { backgroundColor: 'rgb(255 255 255 / 5%)' },
		'&.cm-focused': { outline: '2px solid var(--accent)' }
	},
	{ dark: true }
);

// Token colours from the DESIGN.md palette; the default highlight style is made for light
// backgrounds and fails WCAG AA contrast on the dark editor.
export const editorHighlight = HighlightStyle.define([
	{ tag: [t.propertyName, t.keyword, t.definition(t.propertyName)], color: '#d9a0b7' },
	{ tag: [t.string, t.content], color: '#98cfa8' },
	{ tag: [t.number, t.bool, t.null, t.atom], color: '#e9bc83' },
	{ tag: [t.comment, t.lineComment], color: '#b9c1cb', fontStyle: 'italic' },
	{ tag: [t.meta, t.typeName, t.labelName], color: '#e9bc83' },
	{ tag: [t.punctuation, t.separator, t.brace, t.squareBracket], color: '#f0f2f5' }
]);
