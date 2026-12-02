# 13. Protokół agent–hub v1 (projekt normatywny)

gRPC bidirectional streaming po HTTP/2 i mTLS. Osobny listener urządzeń; rejestracja i CSR przez HTTPS z 05-enrollment.md. Protobuf nie jest formatem podpisu ani językiem zadań. Kontrakt do spike w NEXT-002/006/016/017; konkretna implementacja i fixtures dopiero po review.

## Tożsamość i handshake

Agent generuje klucz prywatny lokalnie; cert clientAuth wiąże immutable agent UUID, serial i host UUID z rejestrem huba. Gateway weryfikuje zaufane CA, purpose, validity, serial/revoke, identity, nie ufa samemu polu host_id. Kontroler z pinned trust i weryfikacją DNS, brak insecure. Po TLS klient otwiera Connect(stream AgentMessage) returns (stream HubMessage); pierwszy frame Hello w 10 s (propozycja). Hello: agent_id, protocol major/minor, agent version, build digest, boot_id, connection_nonce, obsługiwane action/version/adapter capabilities, resume summary ograniczone. ServerHello: negotiated major/minor, connection_epoch, heartbeat interval, max bytes, server_time, status. Niekompatybilny = reject i czytelna przyczyna w rejestrze. Dwa równoczesne streamy dla jednego certu -> zamrożenie nowych zadań i review (nie wypieranie starego na ślepo). Odzyskiwanie (decyzja właściciela 2026-11-30, ADR-0003, docs/dev/gateway.md): ten sam klucz (SPKI), inny boot_id i stary stream, który nie odpowiada na LivenessProbe w limicie (domyślnie 3 s), jest zamykany i fencowany, a nowy przyjmowany z wyższym epoch bez zamrożenia; stary stream odpowiadający = klon = zamrożenie `duplicate_stream`; inny klucz dla tego samego agent_id = zamrożenie `key_conflict`; stream, którego nie da się udowodnić jako martwy (inna instancja gateway, minor 0), zamraża. Zamrożenia nigdy nie zdejmuje automat: operator robi `clear-freeze` tylko gdy żaden stream nie jest żywy (inaczej 409 `stream_live`) albo unieważnia tożsamość i rejestruje agenta od nowa. Epoch/fencing zapobiega delivery z nieaktualnego kanału.

**Status (NEXT-017a).** Zaimplementowane: profil certyfikatu (CN `agent:<id>`, dokładnie dwa URI SAN `urn:sakuraops:agent:<id>` i `urn:sakuraops:host:<id>`, EKU tylko clientAuth, ECDSA P-256, ważność <= 30 dni, serial 128 bit), `internal/agentident` (weryfikacja profilu i łańcucha do przypiętego CA, wspólna dla gateway i agenta), `RevocationChecker` (`internal/gateway/revocation`, źródło prawdy: PostgreSQL, bez cache domyślnie, fail closed; nieznany certyfikat = odrzucony) oraz trwałe revoke (migracja 00012). Szczegóły: docs/dev/issuer.md.

**Status (NEXT-017b).** Zaimplementowane: gateway jako osobny proces (`sakuraops-gateway`, rola `sakuraops_gateway`, migracja 00013), gRPC/mTLS TLS 1.3 z ALPN h2 na dedykowanym porcie (TLS kończy gateway, L7 przed nim nieobsługiwany), Hello w 10 s z walidacją i zgodnością z certyfikatem (pole `Hello.host_id`, additive), negocjacja wersji, heartbeat 30 s z jitterem i offline po 90 s, epoch/fencing w PostgreSQL, wykrywanie dwóch streamów (nowy zamknięty, agent zamrożony, operator czyści), zamykanie streamów przy revoke/retire/wygaśnięciu certyfikatu (rekontrola co <= 30 s), limity (256 KiB, strumienie, połączenia, kolejka), klient agenta z reconnectem 2–60 s z jitterem. **Jeszcze nie:** wysyłka komend z kolejki i zapis wyników (P07; sink bez ResultAck w produkcji), typowane schematy wyników (NEXT-022), prawdziwy reverse proxy (NEXT-047). Szczegóły i dowody: docs/dev/gateway.md.

## Komunikaty (pola wymagane, draft)

| Kierunek | Typ | Pola / semantyka |
| --- | --- | --- |
| A->H | Hello | identity, wersje, boot_id, nonce, capabilities |
| H->A | ServerHello | epoch, wersja, limity, server_time |
| A->H | Heartbeat | epoch, seq, boot_id, active_command_ids (bounded), sent_at |
| H->A | CommandOffer | envelope canonical bytes, signature, key_id, epoch |
| A->H | CommandAck | command_id, accepted/rejected/duplicate, code; nie wynik |
| A->H | CommandEvent | command_id, event_seq, kind, bounded typed metadata |
| A->H | CommandResult | command_id, event_seq, outcome, typed result, changed/unknown, observed_at |
| H->A | CancelRequest | podpisane scope command_id, TTL/nonce, reason code; best effort |
| H->A | ResultAck | command_id, highest_committed_seq; dopiero po durable zapisie |
| H->A | Drain | brak nowych offerów, dokończ zgodnie z polityką |
| H->A | LivenessProbe (minor 1) | nonce 16 B; wysyłany tylko na stream z negocjowanym minor >= 1, gdy drugie połączenie tego samego certyfikatu czeka na decyzję |
| A->H | LivenessReply (minor 1) | echo nonce, natychmiast z pętli odczytu, bez udziału rdzenia poleceń |
| obie | ProtocolError | stable code, correlation_id, bez sekretów |

Message outer envelope ma version i oneof; unknown typ w negocjowanej wersji fail closed. Max frame 256 KiB, bounded queues, liczby i stringi walidowane. Limit wyników/logów na akcję, event_seq monotonic per command, powtórzone eventy dedup unique(command_id, seq). UTC, daty w protobuf Timestamp lub uzgodnionym RFC3339; TTL i clock skew max proponowane 30 s, niesynchronizowany czas blokuje wykonanie. Heartbeat 30 s z jitter, offline po 90 s od uwierzytelnionego kontaktu; reconnect 2–60 s jitter. Zmiana wersji i polityki unieważnia plan.

## Podpisane zlecenie

Signed bytes: canonical JSON wg kontraktu z 10/14, ograniczone typy liczb i dokładna wersja; SHA256 digest, podpis asymetryczny ze standardowej biblioteki (proponowane Ed25519; FIPS/środowisko może wymagać innego ADR), key_id i domain separator. Nie używać wspólnego HMAC klucza na wszystkich hostach. Signer odrębny od API/issuer; agent posiada wyłącznie przypięte klucze publiczne. Pola: protocol_version, command_id, run_id, step_id, agent_id, host_id, action_id/version, adapter_id/version, params, params_digest, plan_digest, policy_revision, issued_at, expires_at, nonce, approval_class, timeout_seconds. Dla mutacji dokładny effect_plan_digest i zatwierdzone ograniczenia. Agent ponownie waliduje wszystkie pola, capabilities, lokalną politykę i signature, nie wykonuje dowolnego kodu. Dane podpisane nie mogą mieć dodatkowych pól interpretowanych przez helper. Cancel podpisany odrębnie, nie pozwala uruchomić nowej akcji.

**Format podpisu (normatywny od NEXT-015b).** Ed25519 (stdlib) nad `"sakuraops-command-v1\x00"` || kanoniczny JSON RFC 8785 (cancel: `"sakuraops-cancel-v1\x00"`); `key_id` = `ed25519:` + 32 pierwsze znaki hex SHA-256 klucza publicznego, wewnątrz podpisanych bajtów; nonce 128 bit (hex); TTL <= 300 s, skew <= 30 s; dokładnie pola z docs/dev/signing.md, nieznane pole, duplikat klucza, liczba zmiennoprzecinkowa i niekanoniczne bajty są odrzucane. Fixtures: `api/fixtures/signing/vectors.json`. Signer (`sakuraops-signer`) jest odrębnym procesem, sam wyprowadza parametry z zamrożonego planu i zapisuje journal (migracja 00011). Szczegóły: docs/dev/signing.md.

## Journal, retry i awarie

Hub tworzy trwały run/step/command z unikalnym ID i lease. Agent przed ack accepted atomowo utrwala ID/nonce/manifest hash oraz state accepted. Ta sama komenda + hash -> zwróć zapamiętany stan/wynik; identyczne ID z innym hashem -> reject tamper. Expiry przed startem = expired; po starcie deadline i lokalny timeout. Utrwal running przed efektem, końcowy wynik przed wysłaniem. Crash w trakcie mutacji = unknown, blokada kolejnych zmian do reconciliation; nie claimować exactly-once na OS. Ponów ten sam command ID tylko jako dostarczenie/odczyt statusu, nie nowe wykonanie. Nowa próba D0 wymaga odrębnego planu/polityki retry. ResultAck zwalnia bounded spool po durable commit, tombstone i nonce zostają co najmniej przez maks. okres akceptacji podpisu i recovery. Nie usuwaj niepotwierdzonych wyników po cichu. Wygaśnięcie/revoke/wymiana certyfikatu zamyka stream, nie ufa starym epochs; brak heartbeat nie dowodzi wyłączenia VM.

**Stan implementacji (NEXT-016).** Rdzeń agenta bez transportu: weryfikacja, polityka lokalna, trwały journal, outbox z ResultAck, akcja symulatora, cancel. Journal, stany i zachowanie po crashu: docs/dev/agent.md. Brak gRPC/mTLS (NEXT-017), tożsamości agenta (P08) i prawdziwych adapterów (NEXT-018/P10).

**Status (NEXT-018b, część 1).** Zaimplementowane: dostarczanie komend `ready` przez gateway (CommandOffer z bajtami, podpisem i key_id; stan `offered` z epoch i licznikiem prób, fencing w SQL), CommandAck (accepted/duplicate -> `acked`, rejected -> krok `failed` z kodem agenta, bez ponowień; `busy` i inne chwilowe kody -> te same bajty ponownie z back-off), trwały zapis CommandEvent/CommandResult (`command_events`, unique(command_id, seq)) i zmiany stanu w JEDNEJ transakcji, **ResultAck dopiero po commicie** (`highest_committed_seq` bez luk), `run_id` w podpisanej kopercie, CancelRequest (podpisany cancel od signera), timeout/wygaśnięcie. Stany, tabele decyzyjne i ograniczenia: docs/dev/runs.md, docs/dev/gateway.md. **Jeszcze nie:** SSE, UI runów, komendy skr (część 2), typowane schematy wyników (NEXT-022), Drain z huba.

## Testy

Fixtures dobrych/złych canonical bytes, zła CA/serial/ID, expiry/clock skew, replay, ten sam ID inny hash, reconnect i result ack lost, journal crash w każdym przejściu, dwa streamy, fencing, oversized frame, backpressure, nieznany typ, niespójny adapter, cancel/timeout, odwołanie cert i rotacja kluczy. Test protokołu na dwóch niezależnych procesach, potem VM; brak produkcyjnych hostów. Go race/fuzz parsera i protokołu. Protobuf field numbers i wire spec zatwierdzić i wygenerować w etapie 006, nie traktować tabeli jako gotowego .proto.

Wire format: `proto/sakuraops/agent/v1/agent.proto` (normative from NEXT-006, see docs/dev/contracts.md).

**Status (NEXT-022).** Protokół bez zmian (`result_schema` nadal `sakuraops.agent.core-result/draft1`). Agent zgłasza wynik `agent.version` z `protocol_compatible` pochodzącym z negocjacji wersji bieżącej sesji (nieznane = brak pola, nigdy domyślne `true`). Hub zapisuje i pokazuje wyniki typowane kontraktem akcji (docs/dev/facts.md).
