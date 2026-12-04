// Wording of the one-certificate revoke, shared by the dialog and the skr command so that they say the same, true thing
// (docs/dev/cert-lifecycle.md, "Revoke (admin)"). Server semantics: every unrevoked certificate of the agent with the SAME KEY is revoked
// (a renewal keeps the key), the identity stays active, and no certificate can be issued for that identity or key again.

export const CERT_REVOKE_EFFECT =
	'Otwarte połączenia z tymi certyfikatami zostaną zamknięte w ciągu kilku sekund. Tożsamość agenta pozostaje aktywna, ale nie będzie miała żadnego ważnego certyfikatu, a nowy certyfikat dla tego klucza nie zostanie wydany.';

export const CERT_REVOKE_RECOVERY =
	'Przywrócenie agenta: najpierw wyrejestruj agenta (to zwalnia serwer), potem zainstaluj agenta od nowa i zarejestruj go nowym zaproszeniem. Samo nowe zaproszenie jest blokowane, dopóki tożsamość jest aktywna.';

/** One paragraph for the skr confirmation. */
export const CERT_REVOKE_CONFIRM = `Unieważnić wszystkie certyfikaty tego klucza (ten, jego poprzedniki i odnowienia)? ${CERT_REVOKE_EFFECT} ${CERT_REVOKE_RECOVERY} Wpisz „tak”, aby potwierdzić.`;
