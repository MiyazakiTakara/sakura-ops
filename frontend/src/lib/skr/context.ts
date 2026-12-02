// What a command may use. Everything a command can reach is listed here: the shared same-origin
// API client (auth store fetch with CSRF), SPA navigation, the in-terminal confirmation and the
// history. There is no process, file, shell or arbitrary network access.
import type { History } from './history';
import type { OutLine } from './registry';

export type SkrFetch = (path: string, init?: RequestInit) => Promise<Response>;

/** Provided by the page that mounts the terminal (the shell, or the technical spike page). */
export interface SkrHost {
	/** 'signed_in': API commands may run. 'dev': hub without login. 'signed_out': session ended. */
	readonly mode: 'signed_in' | 'dev' | 'signed_out';
	readonly username: string | null;
	/** Global permissions from the session. A hint for help/completion, never an authorization. */
	readonly globalPermissions: readonly string[];
	fetch: SkrFetch;
	navigate(path: string): Promise<void>;
	logout(): Promise<boolean>;
}

export interface SkrContext {
	readonly host: SkrHost;
	/** Aborted by Ctrl+C or when the terminal closes. */
	readonly signal: AbortSignal;
	readonly history: History;
	/** Asks a yes/no question at the prompt; resolves false for anything but "tak". */
	confirm(question: string): Promise<boolean>;
	/** Prints lines while the command is still running (run-watch). Absent where output only comes at the end. */
	print?(lines: readonly OutLine[]): void;
	/** Local scratch text of this tab (editor buffer). Memory only; never sent or stored. */
	draft: { text: string };
	/** Opens the multi-line editor on `text`; resolves when it closes. Absent where no editor exists. */
	edit?(text: string): Promise<{ saved: boolean; text: string }>;
}
