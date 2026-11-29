<script lang="ts">
	// The task editor: a draft (or a new, unsaved task) in CodeMirror, validated by the SERVER while
	// the author types. Nothing here decides validity: the issue list, the preview and the publish
	// button state all come from the hub's answer. A draft only stores text that compiles (a
	// rejected save is a 422 with issues and writes nothing). Publishing is explicit, needs
	// task.publish and a fresh password confirmation, and creates an immutable version.
	import { beforeNavigate, goto } from '$app/navigation';
	import { page } from '$app/state';
	import { onDestroy, onMount, tick } from 'svelte';
	import ConfirmDialog from '../account/ConfirmDialog.svelte';
	import Dialog from '../account/Dialog.svelte';
	import ReauthDialog from '../account/ReauthDialog.svelte';
	import { Reauth } from '../account/reauth.svelte';
	import {
		createDraft,
		deleteDraft,
		getDraft,
		MAX_SOURCE_BYTES,
		publishDraft,
		replaceDraft,
		validateTask,
		type Draft,
		type TaskFormat,
		type TaskIssue,
		type Validation
	} from '../api/tasks';
	import type { ApiFailure } from '../api/client';
	import { LOADING, reduceResource, type ResourceState } from '../api/resource';
	import type { AuthStore } from '../auth/store.svelte';
	import ActionError from '../hosts/ActionError.svelte';
	import { toCallResult } from '../hosts/adapt';
	import NotAvailable from '../shell/NotAvailable.svelte';
	import ResourceNotice from '../shell/ResourceNotice.svelte';
	import type CodeEditorType from './CodeEditor.svelte';
	import { convertDocument } from './convert';
	import DefinitionView from './DefinitionView.svelte';
	import IssueList from './IssueList.svelte';
	import { isDraftConflict, taskFailureMessage } from './messages';
	import { versionPath } from './model';
	import { NEW_TASK_YAML } from './template';
	import { Validator, type ValidationState } from './validator';

	let { auth, draftId }: { auth: AuthStore; draftId: string | null } = $props();
	// svelte-ignore state_referenced_locally
	const reauth = new Reauth(auth);

	interface Loaded {
		draft: Draft;
		etag: string;
	}

	// svelte-ignore state_referenced_locally
	const isNew = draftId === null;
	let load = $state<ResourceState<Loaded>>(LOADING);
	let loadGen = 0;

	// The text under edit and the last text the server holds.
	let text = $state(NEW_TASK_YAML);
	let format = $state<TaskFormat>('yaml');
	let saved = $state({ text: NEW_TASK_YAML, format: 'yaml' as TaskFormat });
	let etag = $state<string | null>(null);
	let published = $state(false);
	let initialText = $state(NEW_TASK_YAML);

	let vstate = $state<ValidationState>({ kind: 'idle' });
	let lastResult = $state<Validation | null>(null);
	let validatedFor = $state<string | null>(null);
	let saveIssues = $state<TaskIssue[]>([]);

	let Editor = $state<typeof CodeEditorType | null>(null);
	let editorLoadFailed = $state(false);
	let editor = $state<CodeEditorType>();

	let notice = $state<string | null>(null);
	let noticeLink = $state<{ href: string; label: string } | null>(null);
	let noticeEl = $state<HTMLElement>();
	let saving = $state(false);
	let saveProblem = $state<string | null>(null);
	let saveRequestId = $state<string | null>(null);
	let saveAlertEl = $state<HTMLElement>();

	type Modal = null | 'publish' | 'delete' | 'conflict' | 'leave';
	let modal = $state<Modal>(null);
	let publishing = $state(false);
	let publishProblem = $state<string | null>(null);
	let publishIssues = $state<TaskIssue[]>([]);
	let publishRequestId = $state<string | null>(null);
	let publishAlertEl = $state<HTMLElement>();
	let deleting = $state(false);
	let deleteProblem = $state<string | null>(null);
	let leaveTo = $state<URL | null>(null);
	let leaving = false;

	const bytes = $derived(new TextEncoder().encode(text).length);
	const tooBig = $derived(bytes > MAX_SOURCE_BYTES);
	const dirty = $derived(text !== saved.text || format !== saved.format);
	const canWrite = $derived(auth.hasGlobal('task.write'));
	const canPublish = $derived(auth.hasGlobal('task.publish'));
	const result = $derived(lastResult);
	const issues = $derived(result && !result.ok ? result.issues : saveIssues);
	const def = $derived(result?.ok && result.definition ? result.definition : null);
	const checking = $derived(vstate.kind === 'checking');
	const loaded = $derived(load.kind === 'ok' || load.kind === 'stale' ? load.data : null);

	const validator = new Validator(
		(f, s, signal) => validateTask(auth, f, s, signal),
		(s) => {
			vstate = s;
			if (s.kind === 'done') {
				lastResult = s.result;
				validatedFor = text;
				saveIssues = [];
			}
		}
	);
	onDestroy(() => validator.dispose());

	const publishBlocker = $derived(
		isNew || draftId === null
			? 'Najpierw zapisz szkic.'
			: dirty
				? 'Zapisz zmiany, aby je opublikować.'
				: checking
					? 'Trwa sprawdzanie dokumentu.'
					: !def
						? 'Popraw problemy z walidacji.'
						: null
	);

	function check(t: string, f: TaskFormat): void {
		saveProblem = null;
		if (new TextEncoder().encode(t).length > MAX_SOURCE_BYTES) {
			// Not sent: the server would refuse it, and the body limit is far larger than the source's.
			validator.dispose();
			lastResult = {
				ok: false,
				issues: [{ code: 'input_too_large', path: '', message: '' }]
			};
			vstate = { kind: 'done', result: lastResult, at: Date.now() };
			validatedFor = t;
			return;
		}
		validator.schedule(f, t);
	}

	function onEdit(t: string): void {
		text = t;
		notice = null;
		noticeLink = null;
		check(t, format);
	}

	// Mark the lines the server reported (decoration; the list below is the accessible text).
	$effect(() => {
		const lines = issues.flatMap((i) => (i.line === undefined ? [] : [i.line]));
		const ed = editor;
		if (ed) ed.mark(lines);
	});

	function jump(line: number, column: number): void {
		editor?.goTo(line, column);
	}

	async function say(message: string, link: { href: string; label: string } | null = null) {
		notice = message;
		noticeLink = link;
		await tick();
		noticeEl?.focus();
	}

	function applyDraft(d: Draft, tag: string | undefined): void {
		const t = tag ?? `"d${d.revision}"`;
		etag = t;
		published = d.published;
		saved = { text: d.source, format: d.format };
	}

	async function loadDraft(reset: boolean): Promise<void> {
		if (draftId === null) return;
		const mine = ++loadGen;
		if (reset) load = LOADING;
		const res = await getDraft(auth, draftId);
		if (mine !== loadGen) return;
		load = reduceResource(
			load,
			toCallResult(
				res.ok
					? { ...res, data: { draft: res.data, etag: res.etag ?? `"d${res.data.revision}"` } }
					: res
			),
			Date.now()
		);
		if (!res.ok) return;
		const d = res.data;
		applyDraft(d, res.etag);
		text = d.source;
		format = d.format;
		initialText = d.source;
		lastResult = d.validation;
		validatedFor = d.source;
		vstate = { kind: 'done', result: d.validation, at: Date.now() };
		editor?.setText(d.source);
	}

	onMount(() => {
		void import('./CodeEditor.svelte').then(
			(m) => (Editor = m.default),
			() => (editorLoadFailed = true)
		);
		if (page.url.searchParams.get('utworzono') === '1') {
			void say('Szkic został utworzony. Możesz go edytować, sprawdzać i publikować.');
		}
		if (!isNew && auth.state === 'signed_in') void loadDraft(true);
		else if (isNew) check(text, format);
	});

	// Unsaved changes: leaving through the app asks in a dialog, closing the tab uses the browser's.
	beforeNavigate((nav) => {
		if (!dirty || leaving || nav.type === 'leave' || !nav.to) return;
		nav.cancel();
		leaveTo = nav.to.url;
		modal = 'leave';
	});
	$effect(() => {
		if (!dirty) return;
		const h = (e: BeforeUnloadEvent) => e.preventDefault();
		window.addEventListener('beforeunload', h);
		return () => window.removeEventListener('beforeunload', h);
	});

	async function navigate(to: string): Promise<void> {
		leaving = true;
		try {
			await goto(to);
		} finally {
			leaving = false;
		}
	}

	async function save(): Promise<void> {
		if (saving) return;
		if (tooBig) {
			await say('Dokument jest większy niż 64 KiB: nie można go zapisać.');
			return;
		}
		if (!isNew && !dirty) {
			await say('Brak zmian do zapisania.');
			return;
		}
		saving = true;
		saveProblem = null;
		notice = null;
		const t = text;
		const f = format;
		try {
			if (draftId === null) {
				const res = await createDraft(auth, f, t);
				if (res.ok) {
					saved = { text: t, format: f };
					await navigate(`/tasks/drafts/${encodeURIComponent(res.data.id)}?utworzono=1`);
					return;
				}
				await failedSave(res);
				return;
			}
			if (etag === null) return;
			const res = await replaceDraft(auth, draftId, etag, f, t);
			if (res.ok) {
				applyDraft(res.data, res.etag);
				saved = { text: t, format: f };
				lastResult = res.data.validation;
				vstate = { kind: 'done', result: res.data.validation, at: Date.now() };
				validatedFor = t;
				saveIssues = [];
				await say('Szkic zapisany.');
				return;
			}
			await failedSave(res);
		} finally {
			saving = false;
		}
	}

	async function failedSave(res: ApiFailure): Promise<void> {
		if (res.status === 401) return;
		if (isDraftConflict(res)) {
			modal = 'conflict';
			return;
		}
		saveIssues = res.issues ?? [];
		if (res.issues && res.issues.length > 0) {
			lastResult = { ok: false, issues: res.issues };
			vstate = { kind: 'done', result: lastResult, at: Date.now() };
			validatedFor = text;
		}
		saveProblem = taskFailureMessage(res, 'task_save');
		saveRequestId = res.requestId ?? null;
		await tick();
		saveAlertEl?.focus();
	}

	async function reloadFromServer(): Promise<void> {
		modal = null;
		await loadDraft(false);
		await say(
			'Wczytano aktualną wersję szkicu z serwera. Twoje niezapisane zmiany zostały odrzucone.'
		);
	}

	async function checkNow(): Promise<void> {
		if (tooBig) return;
		await validator.now(format, text);
	}

	async function setFormat(f: TaskFormat): Promise<void> {
		if (f === format) return;
		const current = text;
		if (def && validatedFor === current && result?.ok) {
			const converted = convertDocument(def.document, f);
			format = f;
			editor?.setText(converted); // fires onEdit, which schedules the check
			await say(
				`Zmieniono format na ${f.toUpperCase()}. Tekst został zapisany od nowa z modelu kanonicznego: komentarze i kolejność kluczy nie są zachowane.`
			);
			return;
		}
		format = f;
		check(current, f);
		await say(
			`Format zmieniony na ${f.toUpperCase()}, ale tekst nie został przekonwertowany, bo nie jest poprawny. Popraw go albo przepisz w nowym formacie.`
		);
	}

	async function publish(): Promise<void> {
		if (publishing || draftId === null || etag === null) return;
		publishProblem = null;
		publishIssues = [];
		publishing = true;
		const tag = etag;
		try {
			const res = await reauth.run(() => publishDraft(auth, draftId, tag));
			if (res.ok) {
				const v = res.data;
				if (res.status === 200) {
					modal = null;
					published = true;
					await say('Ta wersja jest już opublikowana. Nic nie zostało zmienione.', {
						href: versionPath(v.slug, v.definition.version),
						label: `Otwórz wersję ${v.definition.version}`
					});
					return;
				}
				modal = null;
				await navigate(`${versionPath(v.slug, v.definition.version)}?opublikowano=1`);
				return;
			}
			if (res.status === 401 || res.code === 'cancelled') return;
			if (isDraftConflict(res)) {
				modal = 'conflict';
				return;
			}
			publishProblem = taskFailureMessage(res, 'task_publish');
			publishIssues = res.issues ?? [];
			publishRequestId = res.requestId ?? null;
			await tick();
			publishAlertEl?.focus();
		} finally {
			publishing = false;
		}
	}

	async function remove(): Promise<void> {
		if (deleting || draftId === null) return;
		deleting = true;
		deleteProblem = null;
		try {
			const res = await deleteDraft(auth, draftId);
			if (res.ok) {
				modal = null;
				await navigate('/tasks?widok=szkice');
				return;
			}
			if (res.status === 401) return;
			deleteProblem = taskFailureMessage(res, 'task_delete');
		} finally {
			deleting = false;
		}
	}

	const notFound = $derived(load.kind === 'refused' && load.status === 404);
	const sizeText = $derived(`${(bytes / 1024).toFixed(1).replace('.', ',')} KiB z 64 KiB`);
</script>

<svelte:head>
	<title>{isNew ? 'Nowe zadanie' : 'Edytor zadania'} — SakuraOps</title>
</svelte:head>

{#if auth.state !== 'signed_in'}
	<NotAvailable
		title="Edytor zadania"
		reason="Edytor zadań wymaga logowania, a ten hub działa bez kont albo bez bazy danych."
	/>
{:else if notFound}
	<div class="hs-page">
		<h1>Nie znaleziono szkicu</h1>
		<section class="hs-card" aria-labelledby="de-nf-h" data-testid="draft-not-found">
			<h2 id="de-nf-h">404</h2>
			<p class="acc-lead">
				Taki szkic nie istnieje (mógł zostać usunięty) albo nie należy do Ciebie. Cudzych szkiców
				nie widać nawet dla administratora.
			</p>
			<a class="acc-btn hs-back" href="/tasks?widok=szkice">Wróć do listy szkiców</a>
		</section>
	</div>
{:else if isNew && !canWrite}
	<div class="hs-page">
		<p><a class="hs-link" href="/tasks">← Zadania</a></p>
		<h1>Nowe zadanie</h1>
		<section class="hs-card" aria-labelledby="de-nw-h" data-testid="editor-forbidden">
			<h2 id="de-nw-h">Brak uprawnień</h2>
			<p class="acc-lead">
				To konto nie ma uprawnienia task.write, więc nie może tworzyć szkiców zadań. To podpowiedź z
				sesji; decyzję zawsze podejmuje serwer.
			</p>
		</section>
	</div>
{:else}
	<div class="hs-page">
		<p><a class="hs-link" href="/tasks">← Zadania</a></p>

		{#if !isNew && loaded === null}
			<h1>Edytor zadania</h1>
			<ResourceNotice state={load} what="szkicu" onretry={() => loadDraft(true)} />
		{:else}
			<h1>{isNew ? 'Nowe zadanie' : 'Edytor zadania'}</h1>

			{#if notice}
				<p
					class="acc-notice"
					role="status"
					tabindex="-1"
					bind:this={noticeEl}
					data-testid="editor-notice"
				>
					{notice}
					{#if noticeLink}<a href={noticeLink.href}>{noticeLink.label}</a>{/if}
				</p>
			{/if}
			{#if published && !isNew && !dirty}
				<p class="acc-notice" data-testid="already-published-note">
					Dokładnie ta treść jest już opublikowaną wersją zadania.
				</p>
			{/if}

			<div class="ts-toolbar" role="group" aria-label="Narzędzia edytora">
				<fieldset class="ts-format">
					<legend>Format</legend>
					<label class="acc-check" for="te-fmt-yaml">
						<input
							id="te-fmt-yaml"
							type="radio"
							name="te-format"
							checked={format === 'yaml'}
							onchange={() => setFormat('yaml')}
						/>
						<span>YAML</span>
					</label>
					<label class="acc-check" for="te-fmt-json">
						<input
							id="te-fmt-json"
							type="radio"
							name="te-format"
							checked={format === 'json'}
							onchange={() => setFormat('json')}
						/>
						<span>JSON</span>
					</label>
				</fieldset>
				<span class="ts-size" class:over={tooBig} data-testid="editor-size">
					{sizeText}{tooBig ? ' — za duży' : ''}
				</span>
				<span class="ts-size" data-testid="editor-dirty">
					{dirty ? 'Niezapisane zmiany' : isNew ? 'Nowy, niezapisany' : 'Zapisano'}
				</span>
			</div>

			{#if saveProblem}
				<ActionError message={saveProblem} requestId={saveRequestId} bind:el={saveAlertEl} />
			{/if}

			{#if Editor}
				<Editor
					bind:this={editor}
					value={initialText}
					{format}
					label="Edytor definicji zadania (Sakura Task v1, {format.toUpperCase()})"
					onchange={onEdit}
					onsave={() => void save()}
					onvalidate={() => void checkNow()}
				/>
			{:else if editorLoadFailed}
				<p class="acc-notice err" role="alert">
					Nie udało się wczytać edytora. Odśwież stronę i spróbuj ponownie.
				</p>
			{:else}
				<div class="ts-loading-editor" role="status">Wczytywanie edytora…</div>
			{/if}

			<p class="ts-editor-keys" id="te-keys">
				Klawiatura: <kbd>Tab</kbd> opuszcza edytor (nie wstawia wcięcia), wcięcie to
				<kbd>Ctrl</kbd>+<kbd>]</kbd> i <kbd>Ctrl</kbd>+<kbd>[</kbd>; <kbd>Ctrl</kbd>+<kbd>S</kbd>
				zapisuje szkic, <kbd>Ctrl</kbd>+<kbd>Enter</kbd> sprawdza dokument od razu. Limit dokumentu to
				64 KiB. Szkic zapisuje się tylko wtedy, gdy dokument przechodzi walidację serwera.
			</p>

			<div class="acc-actions" role="group" aria-label="Akcje szkicu">
				<button type="button" class="acc-btn acc-btn-primary" disabled={saving} onclick={save}>
					{saving ? 'Zapisywanie…' : 'Zapisz szkic'}
				</button>
				<button type="button" class="acc-btn" disabled={tooBig || checking} onclick={checkNow}>
					Sprawdź teraz
				</button>
				{#if canPublish && !isNew}
					<button
						type="button"
						class="acc-btn"
						disabled={publishBlocker !== null}
						aria-describedby={publishBlocker ? 'te-pub-hint' : undefined}
						onclick={() => {
							publishProblem = null;
							publishIssues = [];
							modal = 'publish';
						}}
					>
						Opublikuj…
					</button>
				{/if}
				{#if !isNew}
					<button type="button" class="acc-btn acc-btn-danger" onclick={() => (modal = 'delete')}>
						Usuń szkic
					</button>
				{/if}
			</div>
			{#if canPublish && !isNew && publishBlocker}
				<p id="te-pub-hint" class="acc-hint">Publikowanie niedostępne: {publishBlocker}</p>
			{:else if !canPublish}
				<p class="acc-hint" data-testid="no-publish-hint">
					Publikowanie wymaga uprawnienia task.publish, którego to konto nie ma. Możesz tworzyć i
					zapisywać szkice.
				</p>
			{/if}

			<section class="hs-card" aria-labelledby="te-val-h" aria-busy={checking}>
				<h2 id="te-val-h">Wynik walidacji</h2>
				<div role="status" data-testid="validation-status">
					{#if vstate.kind === 'failed'}
						<p class="acc-notice err">
							Nie udało się sprawdzić dokumentu:
							{taskFailureMessage(
								{ ok: false, status: vstate.status, code: vstate.code, fieldErrors: [] },
								'task_validate'
							)}
						</p>
					{:else if vstate.kind === 'done' && vstate.result.ok}
						<p data-testid="validation-ok">
							Dokument jest poprawny. Serwer przyjął go jako zadanie
							<strong>{vstate.result.definition?.id}</strong>, wersja
							{vstate.result.definition?.version}.
						</p>
					{:else if vstate.kind === 'done'}
						<p data-testid="validation-bad">
							Dokument zawiera problemy: {vstate.result.issues.length}. Nic nie zostanie zapisane,
							dopóki nie zostaną poprawione.
						</p>
					{:else if vstate.kind === 'idle'}
						<p class="hs-none">Dokument jest pusty.</p>
					{/if}
				</div>
				{#if checking}<p class="hs-none" aria-hidden="true">Sprawdzanie…</p>{/if}
				{#if issues.length > 0}
					<IssueList {issues} onjump={jump} />
				{/if}
			</section>

			{#if def}
				<DefinitionView {def} idPrefix="de" />
			{/if}
		{/if}
	</div>

	{#if modal === 'publish' && def}
		<Dialog title="Opublikuj wersję" onclose={() => !publishing && (modal = null)}>
			<form
				class="acc-form"
				method="post"
				novalidate
				onsubmit={(e) => {
					e.preventDefault();
					void publish();
				}}
				aria-busy={publishing}
			>
				{#if publishProblem}
					<ActionError
						message={publishProblem}
						requestId={publishRequestId}
						bind:el={publishAlertEl}
					/>
					{#if publishIssues.length > 0}<IssueList issues={publishIssues} />{/if}
				{/if}
				<p>
					Opublikowanie utworzy niezmienną wersję <strong>{def.version}</strong> zadania
					<strong>{def.id}</strong> (ryzyko {def.risk}). Po publikacji nie można jej zmienić ani
					usunąć; kolejna zmiana to kolejna wersja. Publikacja niczego nie uruchamia.
				</p>
				<p class="acc-hint ts-digest">{def.digest}</p>
				<div class="acc-actions">
					<button
						type="button"
						class="acc-btn"
						disabled={publishing}
						onclick={() => (modal = null)}
					>
						Anuluj
					</button>
					<button type="submit" class="acc-btn acc-btn-primary" disabled={publishing}>
						{publishing ? 'Publikowanie…' : `Opublikuj wersję ${def.version}`}
					</button>
				</div>
			</form>
		</Dialog>
	{/if}
	{#if modal === 'delete'}
		<ConfirmDialog
			title="Usuń szkic"
			message="Szkic zostanie usunięty na stałe. Opublikowane wersje zadania nie są dotknięte."
			confirmLabel="Usuń szkic"
			pending={deleting}
			error={deleteProblem}
			onconfirm={remove}
			oncancel={() => (modal = null)}
		/>
	{/if}
	{#if modal === 'conflict'}
		<Dialog title="Szkic zmieniony gdzie indziej" onclose={() => (modal = null)}>
			<div class="acc-form">
				<p class="acc-notice err" role="alert" data-testid="draft-conflict">
					Ktoś zmienił ten szkic w międzyczasie (np. w innej karcie). Twoje zmiany nie zostały
					zapisane i nie nadpisują cudzych.
				</p>
				<p>
					Możesz wczytać aktualną wersję (Twoje niezapisane zmiany zostaną odrzucone) albo zostać w
					edytorze, skopiować swój tekst i dopiero potem wczytać aktualną wersję.
				</p>
				<div class="acc-actions">
					<button type="button" class="acc-btn" onclick={() => (modal = null)}>
						Zostań w edytorze
					</button>
					<button type="button" class="acc-btn acc-btn-primary" onclick={reloadFromServer}>
						Wczytaj aktualną wersję
					</button>
				</div>
			</div>
		</Dialog>
	{/if}
	{#if modal === 'leave'}
		<Dialog title="Niezapisane zmiany" onclose={() => (modal = null)}>
			<div class="acc-form">
				<p>Masz niezapisane zmiany w edytorze. Jeśli wyjdziesz, zostaną utracone.</p>
				<div class="acc-actions">
					<button type="button" class="acc-btn" onclick={() => (modal = null)}>
						Zostań w edytorze
					</button>
					<button
						type="button"
						class="acc-btn acc-btn-danger"
						onclick={() => {
							const to = leaveTo;
							modal = null;
							if (to) void navigate(to.pathname + to.search + to.hash);
						}}
					>
						Odrzuć zmiany i wyjdź
					</button>
				</div>
			</div>
		</Dialog>
	{/if}
	<ReauthDialog {reauth} />
{/if}
