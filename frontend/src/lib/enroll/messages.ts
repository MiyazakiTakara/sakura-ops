// Concrete Polish messages of the "Dodaj serwer" wizard (NEXT-026): one sentence per state or error code, each saying what happened and
// what to do next. The server's English text is never shown; the stable code is mapped here and shown next to it for support.
import type { ApiFailure } from '../api/client';
import type { EnrollmentConfig } from '../api/enrollments';
import { failureMessage } from '../account/messages';
import type { Ended } from './model';
import { HOST_PATHS } from './model';

const REASON: Record<string, string> = {
	registered_in_error: 'zarejestrowane omyłkowo',
	key_compromise: 'podejrzenie przejęcia klucza',
	host_compromise: 'podejrzenie przejęcia serwera',
	decommissioned: 'serwer wycofany',
	replaced: 'serwer zastąpiony',
	host_retired: 'serwer został wycofany',
	identity_revoked: 'tożsamość agenta unieważniona',
	other: 'inny powód'
};
export const closedReason = (r: string): string => REASON[r] ?? 'powód spoza słownika';

/** Why the invite step is shown again, and what to do. */
export function endedMessage(e: Ended): string {
	switch (e.kind) {
		case 'expired':
			return e.claimed
				? 'Zgłoszenie serwera wygasło: od zgłoszenia minęło 30 minut bez zatwierdzenia, więc certyfikat nie zostanie wydany. Wystaw nowe zaproszenie i uruchom polecenie na serwerze ponownie.'
				: 'Zaproszenie wygasło, zanim serwer go użył. Stary token już nie działa. Wystaw nowe zaproszenie.';
		case 'rejected':
			return 'Zgłoszenie odrzucone po trzech błędnych odciskach klucza. Trzy wpisane odciski nie zgadzały się z kluczem, który zgłosił serwer (literówka albo zgłosił się inny klucz niż na konsoli), więc nic nie zostało zatwierdzone. Wystaw nowe zaproszenie i odczytaj odcisk z konsoli właściwego serwera.';
		case 'revoked':
			return `Zaproszenie unieważnione${e.reason ? ` (${closedReason(e.reason)})` : ''}. Wystaw nowe zaproszenie, jeśli serwer ma nadal zostać dodany.`;
	}
}

export const BLOCKED: Record<'retired' | 'suspended', string> = {
	retired:
		'Ten serwer jest wycofany i nie można go już rejestrować. Aliasy są zajęte na stałe: dodaj serwer pod nowym aliasem.',
	suspended:
		'Ten serwer jest wstrzymany. Wznów go na jego karcie, a potem wróć do kreatora; do czasu wznowienia zaproszenie nie może być wystawione.'
};

/** A failed read of wizard data. */
export function loadMessage(f: ApiFailure): string {
	if (f.status === 404)
		return 'Nie znaleziono tego serwera: został usunięty albo to konto nie ma do niego dostępu.';
	return failureMessage(f, 'host');
}

/** A failed attempt to issue an invite. */
export function inviteMessage(f: ApiFailure): string {
	switch (f.code) {
		case 'invite_exists':
			return 'Ten serwer ma już otwarte zaproszenie. Token pokazano tylko raz i nie da się go odzyskać: unieważnij zaproszenie i wystaw nowe.';
		case 'identity_exists':
			return 'Ten serwer ma już tożsamość agenta, więc nie wystawia się nowego zaproszenia. Odśwież kreator.';
		case 'host_retired':
			return BLOCKED.retired;
		case 'invalid_state':
			return 'W obecnym stanie serwera nie można wystawić zaproszenia. Odśwież kreator.';
		case 'invalid_request':
			return 'Czas ważności musi mieć od 1 do 60 minut.';
	}
	return failureMessage(f, 'host_create');
}

/** A failed approval. The mismatch count is read back from the server, not counted here. */
export function approveMessage(f: ApiFailure, mismatches?: number): string {
	switch (f.code) {
		case 'fingerprint_mismatch':
			return `Odcisk nie zgadza się z kluczem, który zgłosił serwer. Nic nie zatwierdzono.${mismatches !== undefined ? ` Błędne próby: ${mismatches} z 3; trzecia odrzuca zgłoszenie.` : ''} Odczytaj odcisk ponownie z konsoli serwera (nie z żadnego innego kanału) i wpisz go jeszcze raz.`;
		case 'enrollment_rejected':
			return 'Trzecia błędna próba odrzuciła zgłoszenie. Wystaw nowe zaproszenie.';
		case 'enrollment_expired':
			return 'Zgłoszenie wygasło, zanim je zatwierdzono. Wystaw nowe zaproszenie.';
		case 'invalid_state':
			return 'Zgłoszenie jest już w innym stanie (zatwierdzone, unieważnione albo wygasłe). Odświeżam stan.';
	}
	return failureMessage(f, 'host_lifecycle');
}

/** A failed revoke. */
export function revokeMessage(f: ApiFailure): string {
	if (f.code === 'invalid_state')
		return 'Tego zaproszenia nie da się już unieważnić: jest w innym stanie. Odświeżam stan.';
	return failureMessage(f, 'host_lifecycle');
}

export const WAITING_CLAIM =
	'Czekam, aż serwer zgłosi się z tym zaproszeniem. Uruchom polecenie na serwerze; ten ekran odświeża się sam.';
export const WAITING_ONLINE =
	'Certyfikat jest zatwierdzony. Czekam, aż agent połączy się z bramą; to zwykle trwa do minuty po uruchomieniu usługi.';

/** The lines of the "verify the release" panel, from the hub's configuration only. */
export interface ReleaseGuide {
	keyConfigured: boolean;
	/** One sentence about the key id, with the explicit "not configured" case. */
	keyStatement: string;
	verifierConfigured: boolean;
	verifierStatement: string;
	/** Lines to run on the host, in order (they change nothing). */
	commands: string[];
	/** What the operator compares and with what. */
	compare: string[];
}

export function releaseGuide(cfg: EnrollmentConfig): ReleaseGuide {
	const keyConfigured = cfg.releaseKeyId !== undefined;
	const verifierConfigured = cfg.verifierSha256 !== undefined;
	const commands = [
		`sha256sum ${HOST_PATHS.verifier}`,
		`${HOST_PATHS.verifier} verify -dir ${HOST_PATHS.releaseDir} -public-key ${HOST_PATHS.publicKey} -min-version ${cfg.minVersion ?? '<najniższa wersja>'} -arch amd64`
	];
	const compare: string[] = [];
	if (verifierConfigured)
		compare.push(
			`Skrót z pierwszego polecenia musi być identyczny z ${cfg.verifierSha256}. Przy różnicy nie uruchamiaj weryfikatora.`
		);
	if (keyConfigured)
		compare.push(
			`Drugie polecenie wypisuje, kluczem którego wydania podpisano paczkę. Musi to być ${cfg.releaseKeyId}, i to samo musi wynikać z kopii identyfikatora u właściciela wydania.`
		);
	else
		compare.push(
			'Drugie polecenie wypisze identyfikator klucza, którym podpisano wydanie. Nie masz z czym go porównać w panelu, więc porównaj go z kopią u właściciela wydania.'
		);
	return {
		keyConfigured,
		keyStatement: keyConfigured
			? `Klucz wydania skonfigurowany w hubie: ${cfg.releaseKeyId}. To wartość z konfiguracji huba, a nie niezależny kanał: porównaj ją z kopią u właściciela wydania.`
			: 'Nie skonfigurowano klucza wydania w hubie (laboratorium przed ceremonią klucza). Panel nie podaje żadnego identyfikatora i nie sprawdzi, czym podpisano wydanie; instalator tylko wypisze, kluczem którego wydania zweryfikowano paczkę.',
		verifierConfigured,
		verifierStatement: verifierConfigured
			? `Skrót SHA-256 weryfikatora w konfiguracji huba: ${cfg.verifierSha256}.`
			: 'Nie skonfigurowano skrótu SHA-256 weryfikatora. Instalator uzna weryfikator „tak jak podano”; sam zweryfikuj skrót tym samym kanałem, którym dostałeś plik.',
		commands,
		compare
	};
}
