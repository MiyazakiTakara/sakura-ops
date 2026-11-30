# 20. Model zagrożeń

Projekt STRIDE/abuse-case dla własnego agenta i huba. Ryzyko opisane jakościowo; nie twierdzimy, że zabezpieczenia są już zaimplementowane.

## Aktywa i granice

Tożsamość użytkownika, cert agent, klucze CA/signer/release, plany/zgody, lokalny helper, host OS, DB/audit, task definitions, gateway SSH, backup. Internet/przeglądarka -> reverse proxy/API; API -> store/worker/signer; agent gateway -> mTLS agent; agent -> lokalny helper; SSH gateway -> jawny sshd; CI/release -> instalator. Każde przejście uwierzytelnione i ograniczone; nie ufać danym dlatego, że są z sieci wewnętrznej.

| Zagrożenie | Kontrola / dowód do odbioru |
| --- | --- |
| Kradzież invite / fałszywy agent | hash/TTL, atomic claim, CSR, niezależny fingerprint, revoke, test race |
| MITM / fake hub / spoof cert header | pinned trust, mTLS, proxy isolation, zła CA i DNS, brak insecure |
| Kompromitacja API/operatora | RBAC/scope, policy, odrębny signer/issuer, lokalna allowlista, explicit approval, deny default |
| Replay, TOCTOU, zmiana planu | podpis canonical, nonce journal, frozen targets i revision, recheck, stale tests |
| Arbitrary code/privilege escalation | compiled action contracts, no shell/plugin, non-root UID, helper peer creds i lokalna polityka, param tests |
| Malicious YAML/JSON | strict parser, bounded depth/size, duplicate reject, no remote ref, fuzz |
| Klon/kradzież klucza agent | unique identity, duplicate connection block, rotation, revoke i quarantine |
| SSRF/pivot i SSH abuse | host/service allowlist, verified pin, egress, no arbitrary port/forward, scoped WSS grant, revoke, OS auth |
| XSS/CSRF/session theft | escaping output/terminal, CSP, secure cookie, CSRF/origin, session revoke, no secret in localStorage |
| Dostęp do cudzych hostów | resource auth przed list/count, IDOR tests, scope recheck po zmianie grupy |
| Log/secret leakage | typed output allowlist, redaction, bounded buffers, write-only secrets, brak session recording |
| Supply chain | lockfile/pinned tools, signature verification, SBOM, private keys outside repo, release review |
| DoS / reconnect storm | bounded queues/frames, rate limits, jitter, timeout, backpressure, load test |
| Crash/backup rollback | durable journal/outbox/fencing, unknown state, no mutation retry, revoke reconcile |
| Audit growth / log flooding by a signed-in user | refusals counted per subject, route, code and minute (hard cap of rows, exact counts), forensic refusals individual but capped, retention by an explicit migrator-only command with a database-enforced minimum (docs/dev/audit.md) |
| Privileged operator misuse | separation of duties, second person Z2, maintenance, canary, audit and review |
| Kompromitacja hosta/CA/signer | isolate/revoke, rotate trust, stop dispatch, incident review, restore gate; docelowe CA produkcyjne (offline root, intermediate z name constraints, rotacja, kompromitacja intermediate): ADR-0003 (polityka na przyszłość, produkcja niewłączona) |

Resztkowe ryzyko: root na hoście może przejąć tożsamość i sfałszować wyniki; panel nie jest systemem attestation. Przejęcie signera może umożliwić podpisanie akcji, lokalna polityka ogranicza zakres, nie daje gwarancji (bez zmian po NEXT-015b: signer ogranicza tylko to, co może uzyskać wywołujący; TOCTOU okna recheck ogranicza TTL <= 300 s, docs/dev/signing.md). Gateway widzi SSH strumień w pamięci, nie zapisuje treści. DB admin może zmieniać lokalny audit; zewnętrzny eksport później. Gateway agentów (NEXT-017b, docs/dev/gateway.md): przejęcie procesu gateway daje odczyt kolumn rejestru i zapis stanu połączeń, nie daje klucza CA ani signera (osobne procesy, rola z kolumnowymi grantami, test linkowania); fałszywy gateway wymaga klucza serwera i przypiętego CA serwera (osobny od CA agentów, brak trybu insecure); skradziony certyfikat agenta na drugim hoście = drugi stream z innym boot_id: nowy zamknięty, agent zamrożony do przeglądu operatora (nie wypieramy starego na ślepo; od 2026-11-30 crash i restart agenta z tym samym kluczem w czasie niewykrytego półotwartego połączenia NIE zamraża: gateway sonduje stary stream (LivenessProbe, limit 3 s), martwy zamyka i fencuje, żywy = klon = zamrożenie; inny klucz dla tego samego agent_id = zamrożenie `key_conflict`; stream nie do udowodnienia (inna instancja gateway) zamraża; zamrożenia nie zdejmuje automat, `clear-freeze` tylko bez żywego streamu (409 `stream_live`) albo revoke i ponowna rejestracja; ryzyko resztkowe: żywy klon, który nie odpowie na sondę w limicie (przeciążenie, partycja), jest uznany za martwy i fencowany; gdy wróci, zgłosi się jako nowy stream, trafi na sondę drugiego i zamrozi agenta); opóźnienie revoke = interwał rekontroli (<= 30 s, minimum operatora 1 s, domyślna wartość i pomiar: docs/dev/gateway.md i ADR-0003, bez cache) i awaria rejestru zamyka streamy (fail closed, kosztem burzy reconnectów, którą łagodzi jitter 2–60 s i limity); zalew połączeń/handshaków: limity połączeń, strumieni, równoległych lookupów (64) i budżet wiadomości na stream; terminacja TLS na proxy L7 przed gateway niszczy mTLS i jest nieobsługiwana. Odtworzenie DB wymaga niezależnej reconciliacji revoke (NEXT-017a: rejestr certyfikatów w PostgreSQL jest źródłem prawdy revoke; przywrócenie starej kopii DB cofa revoke, więc po restore trzeba powtórzyć revoke z audytu/kopii zewnętrznej, a nieznany certyfikat i tak jest odrzucany; kradzież klucza CA, issuance oracle, CSR forgery, reuse klucza i opóźnienie revoke: docs/dev/issuer.md). Wykonanie na OS nie jest exactly-once przy crash. Agent outbound nie jest zgodą na ominięcie segmentacji.

## Reakcja i gate

Suspect host -> suspend, revoke cert/stream, block runs/SSH, analiza i ręczna rejestracja po oczyszczeniu; nie odzyskiwać dostępu automatycznie. Compromised hub -> stop scheduler/dispatcher/signer, suspend agenty lokalną procedurą, rotate credentials/trust, sprawdź audyt, restore w izolacji i zatwierdź ponownie scope. Klucze release odwołać zgodnie z polityką. Nie publikować realnych sekretów/IoC prywatnej sieci w publicznym repo. Każdy boundary ma test negatywny w 17; przed D1/Z/SSH i produkcją osobny security review. Nie akceptować ryzyka przez przemilczenie, udokumentować właściciela i decyzję.
