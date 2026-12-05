# 15. Uprawnienia i zasady zgód

RBAC + scope grup + akcja/host + lokalna polityka agenta. Default deny. Rola to zbiór uprawnień, a nie hierarchia pozwalająca ominąć zatwierdzenia. Admin panelu nie ma automatycznie dostępu root ani SSH. Model jednej instancji organizacyjnej; multi-tenant poza zakresem.

| Operacja | Viewer | Operator | Approver | Admin | RemoteAccess |
| --- | --- | --- | --- | --- | --- |
| Odczyt hosta/runu w scope | tak | tak | tak | tak w scope | tylko jeśli ma odczyt |
| Plan/uruchom D0 | nie | tak | z Operator | z Operator | nie |
| Plan D1/Z1/Z2 | nie | tak po aktywacji | z Operator | z Operator | nie |
| Approve zmianę | nie | nie bez roli | tak w scope | z Approver | nie |
| Cancel własny run | nie | tak | z Operator | tak w scope | nie |
| Import draft zadania | nie | osobne task.write | osobne task.write | tak w scope | nie |
| Publish wersję custom | nie | osobne task.publish | osobne task.publish | tak | nie |
| Enrollment / revoke / profile policy / RBAC | nie | nie | nie | tak z reauth | nie |
| SSH WWW | nie | nie domyślnie | nie domyślnie | nie domyślnie | tak tylko konkretny host, konto i grant |
| Zarządzanie sekretami integracji | nie | nie | nie | osobne secret.manage, reauth | nie |

User może mieć kilka ról; scope jest listą grup lub jawnie nadanym globalnym uprawnieniem. Host w wielu grupach nie dziedziczy automatycznie uprawnień innego operatora; ocena po zasobie i akcji, deny ma pierwszeństwo. Widoczność list i agregatów filtrowana przed paginacją/liczeniem. Scope target group musi być dostępny, każdy host autoryzowany niezależnie, brak silent partial execution; nieautoryzowany target -> błąd bez ujawniania hosta. Zmiana członkostwa powoduje revision i unieważnia plany/granty; istniejące streamy SSE/SSH recheck i revoke. Uprawnienia w GUI i skr są identyczne, UI jedynie prezentuje wynik.

## Klasy akcji

D0 diagnostyka nie-root: operator uruchamia jawnie, harmonogram tylko po scoped grant. D1 dodatkowy odczyt uprzywilejowany/refresh cache: wymaga włączonego profilu i jawnej zgody zgodnie z polityką. Z1 ograniczona zmiana bez planowanego przestoju: explicit plan i approve. Z2 możliwy przestój/duży wpływ: drugi niezależny approver, okno, canary, backup/health i scope. Produkcja i ryzykowne operacje nie mogą używać self-approval; requester != approver, service account nie approver, zmiana aktora/target/parametrów/digest/okna/polityki = nowy plan. Domyślne instalacje nie mają D1/Z1/Z2 aktywnych; pojedynczy administrator w lab nie może fikcyjnie zatwierdzić ryzykownego zadania drugim kontem bez realnego odbioru. Break-glass lokalny dla odzyskania panelu nie omija polityki akcji (runbook: docs/dev/auth.md, „Break-glass”).

## Sesje, tożsamość i sekrety

Cookie HttpOnly/Secure/SameSite, server-side sessions, rotation po login/role change, CSRF dla mutacji, logout/revoke, idle i absolute TTL ustalić w lab. Stan NEXT-007: SameSite=Strict, `__Host-` prefix, idle 30 min i absolute 12 h jako konfigurowalne domyślne, CSRF wyprowadzany z tokenu sesji, Origin/Sec-Fetch-Site na każdej mutacji `/api/`, Argon2id 64 MiB/3/2 (benchmark w docs/dev/auth.md); szczegóły i ograniczenia w docs/dev/auth.md. Hasła Argon2id z parametrami benchmarkowanymi, throttle bez enumeracji kont. Stan NEXT-012: zmiana własnego hasła (`POST /api/v1/auth/password`: tylko sesja, CSRF, weryfikacja obecnego hasła z tym samym throttle co login, polityka nowego hasła) unieważnia wszystkie sesje i tokeny API użytkownika i obraca bieżącą sesję; reset hasła przez administratora (`POST /api/v1/users/{id}/password`, `rbac.manage` globalnie, reauth, recheck i audit w transakcji, nie na sobie) kończy sesje i tokeny celu i domyślnie wymusza zmianę hasła tymczasowego (`must_change_password`: tylko session/logout/password do czasu zmiany). Ekrany `/account` i `/admin/users` tylko wyświetlają to, co zwraca serwer; link administracyjny to podpowiedź UI, serwer egzekwuje uprawnienia. Keycloak opcjonalny OIDC PKCE z issuer/sub binding, brak automatycznego linkowania email; awaria IdP nie blokuje lokalnego loginu. CLI token hash, scope, expiry, revoke, last used; nie bearer w localStorage, URL lub historii. Agent cert nie jest user tokenem. Sekrety integracji w chronionych plikach/secret store, master key poza DB i backupem DB; UI write-only, pokaż stan i rotację, bez odzyskania wartości. SSH indywidualne konto OS i niezależny grant, nie agent ani wspólne hasło.

## Testy

Macierz każda rola × operacja × własny/obcy host × aktywny/revoked, brak sesji/CSRF, IDOR, zmiana grupy między plan/approve/start/dispatch, self-approval, service-account expiry, stale revisions, SSE reconnect i revoke, SSH grant i origin, audit redaction. Negatywny test ważniejszy od ukrytego przycisku. Wszystkie mutacje recheck w transakcji i audit. Policy decision ma code/reason i revision. Użytkownik bez scope nie widzi sekretów ani liczników obcych zasobów.

## Stan implementacji (NEXT-008)

Szczegóły operacyjne w docs/dev/auth.md. Silnik: `internal/authz` (czysty, test macierzowy rola × operacja × własna/obca grupa × aktywny/revoked grant).

- **Słownik uprawnień** (kod, lustro w OpenAPI): `host.read`, `run.plan`, `run.plan.change`, `run.approve`, `run.cancel.own`, `run.cancel.any`, `task.write`, `task.publish`, `enrollment.manage`, `policy.manage`, `rbac.manage`, `ssh.session`. Role to stałe zestawy bez dziedziczenia: Viewer {host.read}; Operator {host.read, run.plan, run.plan.change, run.cancel.own}; Approver {host.read, run.approve}; Admin {host.read, run.cancel.any, task.write, task.publish, enrollment.manage, policy.manage, rbac.manage}; RemoteAccess {ssh.session}. Admin nie ma `run.plan`, `run.approve` ani `ssh.session` ("z Operator", "z Approver" = ten sam użytkownik musi mieć też tę rolę). `secret.manage` i "osobne" `task.write`/`task.publish` dla Operatora/Approvera (uprawnienie bez roli) nie są jeszcze zaimplementowane.
- **Scope**: grant globalny (jawny) lub na jedną grupę. `rbac.manage`, `task.publish`, `enrollment.manage`, `policy.manage` są *global-only*: grant grupowy ich nie spełnia. Zasób w kilku grupach jest dozwolony, gdy którakolwiek jego grupa ma grant allow i żadna nie ma deny; zasób bez grupy tylko dla grantu globalnego.
- **Deny** istnieje (effect=deny) i zawsze wygrywa; deny roli `admin` jest odrzucane (nie można zablokować wszystkich adminów). Domyślnie deny.
- **Decision**: `{Allow, Code, Reason, Revision}`; kody `ok`, `no_grant`, `explicit_deny`, `token_scope`, `unknown_permission`, `subject_invalid`, `stale_revision`, `reauth_required`. Revision = `users.revision` użytkownika.
- **Egzekwowanie**: każda trasa `/api/v1` deklaruje wymaganie (`Public`/`Self`/`Needs(permission)`), rejestracja bez deklaracji panikuje, a test przechodzi po tablicy tras prawdziwego handlera. Pierwsza decyzja w middleware, druga (ponowne wczytanie aktora, revision, grantów, świeżości reauth pod blokadą advisory) w transakcji mutacji, razem z audytem.
- **Listy**: filtr widoczności (`authz.Visible`) jest częścią zapytania SQL, przed sortowaniem, paginacją i kursorem. Obce id zwracają 404 jak brakujące.
- **Reauth**: `POST /api/v1/auth/reauth` zapisuje `reauth_at` na sesji; mutacje administracyjne wymagają go w ostatnich 5 minutach (flaga `-reauth-window`, 1-15 min). Zmiana grantów, disable i enable podnoszą `users.revision`, co unieważnia sesje użytkownika.
- **Lock-out**: ostatniego aktywnego globalnego admina nie można wyłączyć ani pozbawić grantu (409 `last_admin`, serializacja advisory lock). Odzyskanie: `sakuraops-server admin restore-admin` z dostępem do hosta, audytowane, nie nadaje żadnej innej roli.
- **Ustawienia instancji (NEXT-010)**: odczyt `GET /api/v1/settings` wymaga `host.read` w dowolnym scope (jak lista grup), zapis `PATCH` wymaga `rbac.manage` globalnie i reauth, recheck i audit w transakcji; tokeny CLI ich nie obejmują. Status `GET /api/v1/status` dla każdego zalogowanego. Szczegóły: docs/dev/auth.md.
- **Tokeny CLI**: hash, uprawnienia ⊆ własne w chwili utworzenia, wygaśnięcie 1-90 dni, `last_used_at`, revoke; skuteczne prawa = przecięcie uprawnień tokenu z bieżącymi grantami przy każdym żądaniu; wyłączenie użytkownika lub zmiana `revision` unieważnia token. Tylko nagłówek `Authorization: Bearer`, nigdy query string; cookie + bearer w jednym żądaniu = 400. Administracja i zarządzanie tokenami tylko sesją.

## Historia audytu (NEXT-019)

Bez nowego uprawnienia: `GET /audit` i `GET /audit/denied` wymagają `rbac.manage` globalnie (historia zawiera nazwy użytkowników i sieci), tylko sesja, token CLI i administrator grupowy dostają 403. Czytelnik grupowy nie widzi historii serwerów (nie zaimplementowano; wymagałoby filtra SQL po `details.host_id` i decyzji o pokazywaniu wykonawców). Sekcja „Historia” na karcie serwera i polecenie skr `audit` są widoczne tylko dla tego samego administratora; serwer egzekwuje to niezależnie od GUI.

## Rejestr hostów (NEXT-013a)

Bez nowych ról i uprawnień; mapowanie operacji na istniejący słownik (więcej w docs/dev/auth.md, „Host registry”):

| Operacja | Uprawnienie i scope | Reauth | Token CLI |
| --- | --- | --- | --- |
| Lista i karta hosta (`GET /hosts`, `GET /hosts/{id}`) | `host.read`, scope per host: globalny widzi wszystkie (także host bez grupy), grant grupowy tylko członków tej grupy; deny którejkolwiek grupy hosta ukrywa go (zgodnie z `authz.Decide`); filtr w SQL przed sortowaniem, paginacją i kursorem, brak sumy; ukryty = 404 | nie | tak (przecięcie z grantami) |
| Rejestracja, edycja aliasu/opisu/tagów (`POST /hosts`, `PATCH /hosts/{id}`) | `enrollment.manage`, tylko globalnie; PATCH wymaga `If-Match` | nie | nie |
| Zmiana środowiska (`PUT /hosts/{id}/env`), suspend, resume, retire | `enrollment.manage`, tylko globalnie; PUT env wymaga `If-Match` | tak | nie |
| Dodanie/usunięcie z grupy (`PUT/DELETE /hosts/{id}/groups/{group_id}`) | `rbac.manage`, tylko globalnie (zmienia widoczność) | tak | nie |

Profile (NEXT-013c), mapowanie na ten sam słownik:

| Operacja | Uprawnienie i scope | Reauth | Token CLI |
| --- | --- | --- | --- |
| Katalog i wersje profili (`GET /profiles`, `/profiles/{slug}`, `/profiles/{slug}/versions/{n}`) | `host.read` w dowolnym scope (katalog globalny jak katalog zadań) | nie | tak |
| Efektywna konfiguracja (`GET /hosts/{id}/effective-config`) | `host.read` na tym hoście (ukryty lub brak = 404) | nie | tak (przecięcie z grantami) |
| Przypięcie wersji profilu do hosta (`PUT /hosts/{id}/profile`) | `policy.manage` tylko globalnie + widoczność hosta; `If-Match`; host retired i profil retired = 409 | tak | nie |

Profil nic nie nadaje: nie zmienia środowiska, RBAC ani lokalnych capabilities, a zadanie z profilu jest `runnable` wyłącznie wtedy, gdy `task.Availability` je dopuszcza i host jest `active`. Wybór przy niejednoznaczności: przypisanie wymaga reauth (zmienia politykę hosta), tokeny go nie wykonują.

Każda mutacja ponownie sprawdza w transakcji: revision aktora, uprawnienie, reauth (gdzie wymagany) i **własną widoczność hosta** (aktor z deny na grupę hosta dostaje 404 jak dla nieistniejącego), a audyt zapisuje w tej samej transakcji (błąd audytu = brak zmiany). Wybory tam, gdzie dokumentacja nie rozstrzyga: tabela wyżej wiąże „Enrollment / revoke” z reauth, a rejestracja i edycja metadanych hosta nie jest enrollmentem ani revoke, więc nie wymagają reauth (decyzja koordynatora, do potwierdzenia przez właściciela), natomiast środowisko, cykl życia i członkostwo tak; brak członkostwa przy rejestracji (host bez grupy widzi tylko czytelnik globalny); powód suspend/retire to kod z zamkniętego słownika, nie wolny tekst.

## Stan implementacji (NEXT-014b): katalog zadań

| Operacja | Wymaganie | Uwagi |
| --- | --- | --- |
| Lista i odczyt katalogu (`GET /tasks`, `/tasks/{slug}`, `/tasks/{slug}/versions/{n}`) | `host.read` w dowolnym scope | katalog jest globalny, więc bramka jak dla ustawień; tokeny CLI z `host.read` mogą czytać |
| Walidacja bez zapisu, szkice (lista, import, odczyt, zamiana, usunięcie), kopia | `task.write` globalnie | tylko sesja; własne szkice (cudze = 404, także dla admina); recheck i audyt w transakcji |
| Publish wersji custom, retire zadania custom | `task.publish` globalnie + reauth | tylko sesja; recheck uprawnienia, rewizji i reauth w transakcji; retire nie dotyczy builtin |

Viewer, Operator i Approver (bez osobnego `task.write`/`task.publish`, które nadal nie istnieje jako uprawnienie bez roli) przeglądają katalog, ale nie piszą. Builtin nigdy nie jest edytowalny: „Copy as custom” tworzy szkic pod nowym slugiem bez dziedziczenia czegokolwiek.

## Stan implementacji (NEXT-015a): plany

| Operacja | Wymaganie | Uwagi |
| --- | --- | --- |
| `POST /plans` | `run.plan` **i** `host.read` na KAŻDYM celu, w transakcji; bramka trasy: `run.plan` w dowolnym scope | tylko sesja. Cel nieistniejący lub nieczytelny (brak `host.read`, deny dowolnej grupy hosta) = 404 `not_found` dla całego żądania, bez wskazania którego; widoczny cel bez `run.plan` = 403; zawsze wszystko albo nic. Viewer i Admin (bez roli Operator) odpadają na bramce. D0 nie wymaga reauth ani approvala. Limit 50 gotowych (niewygasłych) planów na użytkownika i 100 celów na plan |
| `GET /plans` | `host.read` w dowolnym scope | tylko własne plany; plan jest widoczny dopóki twórca czyta KAŻDY cel (filtr w SQL przed paginacją) |
| `GET /plans/{id}`, `GET /plans/{id}/check` | `host.read` na każdym celu **i** (twórca albo `run.cancel.any` na każdym celu) | w przeciwnym razie 404 jak dla nieistniejącego. Twórca, który utracił odczyt choćby jednego celu, przestaje widzieć plan (inaczej wyciekłby host). Recheck ocenia uprawnienia **twórcy planu teraz**, nie wywołującego |
| `POST /plans/{id}/cancel` | widoczność jak wyżej, potem twórca: `run.cancel.own`, inny użytkownik: `run.cancel.any`, na każdym celu | tylko sesja; brak uprawnienia = 403 (po sprawdzeniu widoczności); idempotentne; audyt `plan.cancel` tylko przy realnej zmianie |

## Stan implementacji (NEXT-018a): runy

| Trasa | Uprawnienie | Uwagi |
| --- | --- | --- |
| `POST /plans/{id}/runs` | bramka: `run.plan` w dowolnym scope; w transakcji: plan widoczny (jak `GET /plans/{id}`), wywołujący = twórca planu, `run.plan` **na każdym celu**, recheck planu z blokadą hostów | tylko sesja; `Idempotency-Key` wymagany; plan niewidoczny = 404, nie-twórca albo brak `run.plan` = 403; stale = 409 `plan_stale`; audyt `run.create` (także odmowy). Viewer i Admin bez roli Operator odpadają na bramce |
| `GET /runs` | `host.read` w dowolnym scope | tylko własne runy, dopóki twórca czyta KAŻDY cel |
| `GET /runs/{id}` | `host.read` na każdym celu **i** (twórca albo `run.cancel.any` na każdym celu) | inaczej 404; bez bajtów koperty i podpisu |
| `GET /runs/{id}/export` | jak `GET /runs/{id}` | NEXT-034; tylko sesja; plik budowany i oczyszczany przez serwer; audyt `run.export` |
| `POST /runs/{id}/retry` | brama `run.plan` w jakimś zakresie, widoczność jak `GET /runs/{id}`, potem `run.plan` na każdym ponawianym serwerze (zwykłe tworzenie planu i runu) | NEXT-034; tylko sesja; tylko zakończony run zadania D0, tylko serwery `failed`/`unknown`/`blocked`; audyt `run.retry` |

Anulowanie runu (`run.cancel.own`/`run.cancel.any`, audyt `run.cancel`) dochodzi w NEXT-018b; akcja jest już w słowniku audytu. Tokeny API nie mają dostępu do tras runów (`token_not_allowed`). Rola bazy `sakuraops_worker` nie jest użytkownikiem: nie ma dostępu do `audit_events`, `signer_journal`, haseł ani zapisu planów i hostów (docs/dev/runs.md).

Tokeny API nie mają dostępu do żadnej trasy planów (`token_not_allowed`), choć `run.plan` jest w słowniku tokenów: plan to krok przed wykonaniem, a podpis i run jeszcze nie istnieją (decyzja restrykcyjna do czasu NEXT-015b). Zmiana członkostwa, środowiska, stanu, profilu hosta, wycofanie zadania i utrata uprawnienia przez twórcę czynią plan stale (docs/dev/plans.md).
