# ADR-0003: Produkcyjne CA agentów, odzyskiwanie po zamrożeniu i interwał rekontroli revoke

- Status: **Proposed** (rekord decyzji właściciela z 2026-11-30, issue #28; status Accepted nadaje wyłącznie właściciel)
- Data: 2026-11-30
- Decydent: właściciel projektu
- Zakres NEXT: NEXT-017 (gateway, issuer). Zależy od: [ADR-0001](0001-agent-hub-linux-browser-only.md), [ADR-0002](0002-stack-go-svelte-postgres.md).
- Szczegóły techniczne: [issuer.md](../dev/issuer.md), [gateway.md](../dev/gateway.md), [13-agent-protocol.md](../13-agent-protocol.md), [05-enrollment.md](../05-enrollment.md), [20-threat-model.md](../20-threat-model.md).

## Zakres i granica (przeczytaj najpierw)

To jest **rekord decyzji dla przyszłej polityki produkcyjnej**. Nie włącza produkcji. **Produkcja NIE jest włączona**, **nie utworzono żadnych poświadczeń produkcyjnych** (żadnego klucza CA, certyfikatu, tokenu), `-envs prod` pozostaje wyłączone, a laboratoryjne CA nie zostaje w niczym „awansowane”. Włączenie produkcji wymaga odrębnej, jawnej zgody właściciela (AGENTS.md), osobnej ceremonii kluczy i osobnego PR. Część 1 opisuje politykę docelową; części 2 i 3 są już wdrożone w kodzie lab (PR „Gateway: safe freeze recovery, 5 s revocation recheck”) i obowiązują także w lab.

## Kontekst

Issuer (NEXT-017a) trzyma dziś jedno **CA laboratoryjne** (`init-ca`, ECDSA P-256, pathlen 0, EKU clientAuth, ważne domyślnie 5 lat, klucz w katalogu użytkownika issuera). Gateway (NEXT-017b) przypina je jako zaufane. To wystarcza do lab, ale nie jest polityką produkcyjną: klucz CA jest online, brak rotacji z nakładką, brak rozdzielenia korzenia od klucza podpisującego, brak planu na kompromitację. Równocześnie przegląd gateway wykazał dwa problemy operacyjne: (a) agent, który padł i wstał, bywał mylony z klonem i zamrażany, (b) domyślne 15 s opóźnienia revoke było wyborem bez pomiaru.

## Decyzja

### 1. Osobne produkcyjne CA SakuraOps (polityka docelowa)

| Element | Decyzja |
| --- | --- |
| Rozdzielenie | **Dedykowana hierarchia produkcyjna, całkowicie odrębna od CA lab.** Zaufanie lab nie jest zaufaniem prod i odwrotnie: osobne klucze, osobne `issuer_key_id`, osobne pinowanie w gatewayu i agencie, osobna konfiguracja `env`. Gateway prod odrzuca certyfikat z CA lab, gateway lab odrzuca CA prod. |
| Korzeń | **Offline root** (ECDSA P-256 lub P-384, ważny do 10 lat), klucz poza siecią (nośnik offline, ceremonia z dwiema osobami, zapis protokołu ceremonii). Korzeń podpisuje wyłącznie certyfikaty intermediate i CRL/ARL; nie jest nigdy pinowany na agencie jako wystawca liści. |
| Intermediate | **Online intermediate** działający wyłącznie w kontrolowanym procesie issuera (`sakuraops-issuer`), pathlen 0, ważny do 2 lat. To jest klucz, który podpisuje certyfikaty agentów. |
| Ograniczenia | Name constraints: dozwolone wyłącznie URI SAN używane przez profil agenta (`urn:sakuraops:agent:*`, `urn:sakuraops:host:*`), brak DNS/IP/e-mail; **EKU wyłącznie clientAuth**, KeyUsage digitalSignature, brak serverAuth, brak codeSigning (Go odrzuca łańcuch w innym celu). Profil liścia jak w issuer.md (P-256, <= 30 dni, dwa URI SAN, CN). |
| Ważność liści | Domyślnie 7 dni, maksimum 30 dni (jak teraz); odnawianie przed wygaśnięciem przez agenta, ten sam klucz lub nowy (patrz rotacja). |
| Custodia klucza intermediate | Domyślnie plik 0600 użytkownika issuera (jak lab) tylko jako **minimum**; zalecane: HSM lub PKCS#11/TPM za interfejsem `cakey` (opcja, nie wymóg v1); klucz nigdy w repozytorium, obrazie, kopii zapasowej DB, logu ani procesie hub. Kopia zapasowa intermediate: szyfrowana, offline, dwie osoby; odtworzenie = ceremonia. |
| Rozdzielenie od kluczy podpisu zleceń | Klucz CA (tożsamość agenta) i klucz signera (Ed25519, podpis zleceń) to **różne klucze, różne procesy, różni użytkownicy systemu, różne ceremonie i różne rotacje**. Kompromitacja jednego nie daje drugiego (ADR-0001/0002, docs/dev/signing.md). Issuer nie widzi klucza signera, signer nie widzi klucza CA. |
| Rotacja intermediate | **Z nakładką**: nowy intermediate podpisany przez root jest dodawany do pakietu zaufania (trust bundle) gatewayów i agentów **przed** wystawianiem z niego; obaj wystawcy ważni równolegle przez okres nakładki >= 2 x maksymalna ważność liścia (60 dni) + zapas; potem stary wystawca jest usuwany z pakietu. Pakiet zaufania agenta (`ca_bundle`) jest aktualizowany podpisaną, wersjonowaną ścieżką (przypięty root), nigdy przez zaufanie przy pierwszym użyciu; gateway przypina 1-4 wystawców (to już jest w kodzie). Rotacja liścia przy tym samym kluczu nie zmienia `key_fingerprint`; przy nowym kluczu stary certyfikat jest unieważniany po przejściu agenta. |
| Rotacja korzenia | Rzadka, planowana ceremonia: nowy root cross-signed przez stary lub jednoczesne pinowanie dwóch korzeni na czas przejścia; wymaga odrębnej zgody właściciela. |
| Unieważnianie | Źródłem prawdy jest rejestr w PostgreSQL (`agent_certificates.revoked_at`, `agent_identities.state`), sprawdzany przy handshake i co interwał rekontroli (część 3); nie polegamy na CRL/OCSP po stronie agenta, bo agent nie weryfikuje innych agentów. Dodatkowo issuer publikuje ARL korzenia dla intermediate. |
| Kompromitacja intermediate | Procedura: (1) natychmiast zatrzymać issuer, (2) zapisać `issuer_key_id` wystawcy jako unieważniony: wszystkie jego certyfikaty w rejestrze `revoked_at = now` (jedno zapytanie po `issuer_key_id`), co zamyka streamy w czasie <= interwał rekontroli i blokuje handshake, (3) usunąć wystawcę z pinów gatewayów (restart z nowym `-client-ca`), (4) ceremonia nowego intermediate z root, (5) ponowna rejestracja agentów (nowe tożsamości lub ponowne wystawienie po weryfikacji operatora), (6) przegląd incydentu i audit. Kompromitacja **korzenia** = wymiana całej hierarchii i ponowne zaufanie na każdym hoście (najdroższy scenariusz; dlatego root offline). |
| Audyt | Wystawienie i unieważnienie są w `issuer_journal` (maszyna) i `audit_events` (operator: `agent.identity_create`, `agent.revoke`, `agent.freeze_clear`); ceremonie kluczy mają protokół poza repozytorium. Eksport audytu: później (docs/20). |
| Czego to NIE robi | Nie tworzy kluczy, nie zmienia kodu issuera na prod, nie włącza `-envs prod`, nie dotyka hostów. Implementacja (HSM, ceremonia, trust bundle) to odrębne zadania po zgodzie właściciela. |

### 2. Zamrożenie i odzyskiwanie (wdrożone, także w lab)

Zamrożenie **pozostaje fail closed**. Dodano bezpieczną procedurę odzyskiwania (docs/dev/gateway.md „Freeze and recovery”):

- Automatyczne przejęcie wyłącznie, gdy to **ten sam klucz** (SPKI fingerprint, nie tylko ten sam agent_id), `boot_id` w nowym Hello jest inny, a stary stream jest **udowodnione martwy**: gateway wysyła na stary stream `LivenessProbe` (round trip aplikacyjny, protokół minor 1) i jeśli w limicie (3 s, 100 ms..10 s) nie ma `LivenessReply`, zamyka go, fencuje i przyjmuje nowy z wyższym epoch. Wynik sondy zapisuje `agent_connections.last_probe_outcome` (`dead`/`answered`/`not_probeable`); gateway nie ma grantu na audit, tabela stanu jest zapisem.
- Stary stream odpowiada (żywy) = prawdziwy duplikat/klon: zamrożenie `duplicate_stream`, nowy stream zamknięty (bez zmiany względem poprzedniego zachowania).
- Inny klucz dla tego samego agent_id przy żywym streamie (np. przyszła nakładka odnowienia) = zamrożenie `key_conflict`, nigdy automatycznie przejęte ani odmrożone.
- Stream, którego nie da się sondować (inna instancja gateway, minor 0, pełna kolejka) = zamrożenie (fail closed). Sondowanie między instancjami wymaga kanału hub-gateway i nie jest częścią tej decyzji.
- **Automat nigdy nie odmraża** agenta zamrożonego jako podejrzany klon. Ręcznie: (a) **revoke i ponowna rejestracja** (istniejące API revoke, certyfikat bezużyteczny wszędzie przy następnej rekontroli; audyt z `cause = freeze_recovery_revoke`), albo (b) `clear-freeze` (`enrollment.manage` + świeże potwierdzenie hasła, audyt `agent.freeze_clear`, `cause = clear_freeze`), **dozwolone tylko gdy w tej chwili nie ma żywego streamu agenta**; inaczej 409 `stream_live` (egzekwowane po stronie serwera pod blokadą wiersza, błąd audytowany). Klon, który połączy się po odmrożeniu, zamraża agenta ponownie.

### 3. Interwał rekontroli revoke: domyślnie 5 s (po pomiarze)

Domyślny interwał rekontroli zmieniony z 15 s na **5 s**, konfigurowalny `-recheck-interval` w zakresie **1 s..30 s** (twardy limit 30 s bez zmian; serwer akceptuje >= 100 ms tylko w testach). Najgorsze opóźnienie revoke = interwał + jedno zapytanie (cache wyłączony). Awaria bazy zamyka streamy i nie przyjmuje nowych (fail closed), także przy 5 s (test `TestGatewayDBOutageFailsClosedAtFiveSeconds`).

Pomiar (lab, loopback, jeden proces gateway z prawdziwym serwerem gRPC/mTLS, prawdziwym sqlstore i PostgreSQL, 60 s okna ustalonego; harness `TestGatewayRecheckLoad`, `make gateway-load`; sprzęt: 8 vCPU Xeon E5-2640 v4 2,4 GHz, 15 GiB RAM, PostgreSQL 18 lokalnie na gnieździe Unix; **pomiar laboratoryjny, nie SLA produkcyjne**):

| Strumienie | Interwał | Zapytania gateway/s | Lookup p50 / p95 / p99 | CPU procesu | Revoke do zamknięcia p50 / p95 / max |
| --- | --- | --- | --- | --- | --- |
| 200 | 15 s | 33,8 | 0,33 / 0,51 / 0,61 ms | 1,9 % rdzenia | 5,2 / 8,4 / 13,8 s |
| 200 | 5 s | 93,8 | 0,32 / 0,56 / 0,64 ms | 3,5 % | 1,9 / 3,6 / 4,0 s |
| 500 | 15 s | 84,4 | 0,27 / 0,47 / 0,54 ms | 4,3 % | 5,2 / 9,2 / 14,5 s |
| 500 | 5 s | 234,1 | 0,24 / 0,41 / 0,49 ms | 7,7 % | 2,1 / 4,2 / 4,8 s |

Kryterium regresji ustalone przed zmianą: p99 czasu zapytania lookup > 50 ms **lub** > 500 zapytań/s do bazy przy 500 agentach (budżet: ok. 10 % wydajności jednej małej instancji PostgreSQL) **lub** przekroczenie granicy czasu revoke (interwał + 2 s). Wynik przy 500 agentach i 5 s: p99 0,49 ms, 234 zapytań/s, najdłuższe zamknięcie 4,8 s: brak regresji, domyślnie 5 s. Pełne wyniki i opis metody: [gateway.md](../dev/gateway.md#revocation-recheck-measurement).

## Rozważone alternatywy

| Alternatywa | Powód odrzucenia |
| --- | --- |
| Jedno CA dla lab i prod | Kompromitacja lab = kompromitacja prod; brak separacji środowisk. |
| Tylko online root, bez offline | Jeden klucz online chroniący całą hierarchię; kompromitacja = wymiana zaufania na każdym hoście. |
| Automatyczne odmrożenie po restarcie agenta bez dowodu | Klon z kopią klucza uzyskałby ciche odmrożenie; wymagamy dowodu śmierci starego streamu. |
| Przejęcie wyłącznie po samym `agent_id`/serial | Dwa różne klucze tego samego agent_id to nie ten sam podmiot; wymagamy tego samego klucza. |
| Sonda przez PING HTTP/2 | grpc-go nie wystawia wyzwolenia PING na żądanie po stronie serwera, a zapis TCP do półotwartego połączenia się udaje; sonda aplikacyjna daje dowód odpowiedzi. |
| Push revoke (LISTEN/NOTIFY) zamiast pollingu | Możliwe później; dodaje stan i zależność, polling jest bezstanowy i spójny między replikami. |
| Cache wyników dobrych w checkerze | Dodaje do opóźnienia revoke; pomiar pokazuje, że nie jest potrzebny. |

## Konsekwencje i ryzyka

- Agent po crashu odzyskuje połączenie bez operatora w czasie limitu sondy (domyślnie 3 s) plus Hello; zniknęło ryzyko fałszywego zamrożenia z powodu niewykrytego półotwartego połączenia (dla jednej instancji gateway).
- Wiele instancji gateway: stary stream na innej instancji nie jest sondowany, więc w tym przypadku zamrożenie pozostaje (konserwatywnie).
- Żywy klon przeciążony tak, że nie odpowie w limicie, może zostać uznany za martwego; jego stream jest wtedy fencowany, a gdy wróci, trafia na sondę drugiego streamu i zamraża agenta. Dopuszczalne: skutkiem jest zamrożenie, nie wykonanie.
- Krótszy interwał zwiększa obciążenie bazy liniowo (liczby w tabeli), skraca okno wykorzystania skradzionego certyfikatu.
- Protokół minor 1 jest addytywny; agent minor 0 działa, ale jego stream nie jest sondowalny (zamrożenie przy konflikcie).
- Polityka CA prod nie jest egzekwowana kodem; jest zobowiązaniem do wykonania przy włączaniu produkcji.

## Kryteria akceptacji (właściciel)

1. Akceptacja części 1 jako **polityki na przyszłość**, bez włączania produkcji i bez generowania kluczy.
2. Akceptacja części 2 i 3 po przeglądzie PR (testy: sonda martwy/żywy, inny klucz, `stream_live`, ponowne zamrożenie po klonie, revoke-reenroll, awaria DB przy 5 s; pomiar w gateway.md).
3. Włączenie produkcji, ceremonia kluczy, HSM i trust bundle: osobne zadania i osobna zgoda.
