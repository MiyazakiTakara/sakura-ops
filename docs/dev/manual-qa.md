# Ręczny odbiór UI (właściciel)

Lista do odbioru na fizycznych urządzeniach. Automatyczne testy (Playwright Chromium, Firefox, WebKit, axe, 360 px, emulowany zoom) jej nie zastępują. Każdy punkt ma status **NOT RUN**, dopóki ktoś go faktycznie nie przetestuje i nie zapisze wyniku w issue #26 (data, urządzenie, przeglądarka, wersja SHA, PASS/FAIL z opisem). Dane wyłącznie fikcyjne (np. `lab-web-01`); nie wpisywać prawdziwych hostów ani haseł do zgłoszeń ani zrzutów ekranu.

## Dostęp do preview

Hub nie terminuje TLS sam (w produkcji robi to reverse proxy), a logowanie poza loopback wymaga HTTPS i ciasteczka `__Host-` z `Secure`. Dlatego preview z logowaniem działa tylko na `127.0.0.1` i jest dostępne przez tunel SSH:

```sh
ssh -N -L 18090:127.0.0.1:18090 <użytkownik>@<host-dev>
# przeglądarka: http://127.0.0.1:18090
```

Hasło tymczasowego admina leży na hoście dev w pliku z prawami 0600 (ścieżka podana w komentarzu #26); nie wysyłać go przez czat ani issue. Na telefonie: tunel z aplikacji SSH (np. port forwarding w kliencie SSH) albo test na laptopie w trybie dotykowym. Wystawienie preview z logowaniem w LAN po zwykłym HTTP jest celowo niemożliwe.

## Lista kontrolna

| # | Obszar | Kroki | Urządzenia |
| --- | --- | --- | --- |
| 1 | Czytnik ekranu: shell i logowanie | Logowanie, skip link, nawigacja, wymuszona zmiana hasła, wylogowanie; nazwy kontrolek i komunikaty błędów odczytane poprawnie | NVDA + Firefox/Chrome (Windows), Orca + Firefox (Linux), VoiceOver + Safari (macOS, iOS) |
| 2 | Czytnik ekranu: terminal skr | Otwarcie Ctrl+], `help`, `whoami`, `hosts`, `tasks`; region na żywo czyta podsumowania, nie cały log; pytanie potwierdzenia przy `logout` | jak wyżej |
| 3 | Czytnik ekranu: serwery | Lista z filtrami, karta serwera, okna: dodaj, edytuj, środowisko, wstrzymaj/wznów, wycofaj (wpisanie aliasu), grupy; konflikt 412 | jak wyżej |
| 4 | Czytnik ekranu: zadania | Katalog, szczegóły wersji, Kopiuj jako własne, edytor CodeMirror (wyjście z edytora klawiaturą, lista błędów z linią), zapis, publikacja z ponownym hasłem, podgląd formularza | jak wyżej |
| 5 | Czytnik ekranu: audyt i admin | /admin/users, /admin/audit (filtry, Pokaż więcej) — po scaleniu NEXT-019 | jak wyżej |
| 6 | Zoom 200% i reflow 400% | Wszystkie trasy, okno skr, dialogi, edytor; brak poziomego przewijania strony, nic nie ucieka poza ekran | Chrome, Firefox, Safari na desktopie (prawdziwy zoom przeglądarki) |
| 7 | Dotyk i klawiatura ekranowa | Logowanie, Menu, filtry serwerów (wpisywanie z klawiaturą ekranową), okno skr na pełnym ekranie z otwartą klawiaturą (`100dvh`), przeciąganie i zmiana rozmiaru okna na tablecie, długie przytrzymanie i zaznaczanie w terminalu, pisanie w CodeMirror | telefon Android (Chrome), iPhone (Safari), tablet |
| 8 | Safari | Pełna ścieżka 1–7 w prawdziwym Safari (testy CI używają Playwright WebKit, nie Safari) | macOS, iOS |
| 9 | Wysoki kontrast | Tryby forced-colors / wysoki kontrast: widoczny fokus, ramki przycisków, stany błędów, przycisk zamknięcia okna skr | Windows (kontrast), macOS (zwiększony kontrast) |
| 10 | skr type-ahead | Szybkie pisanie zaraz po `go serwery`; znaki nie giną; `logout` + szybkie `tak` nie wylogowuje (pytanie czeka) | dowolne |
| 11 | Czytnik ekranu: kreator „Dodaj serwer” | `/servers/add` do końca na labowym hubie: ogłoszenia zmian etapu (zgłoszenie serwera, licznik błędnych odcisków, zatwierdzenie, agent połączony), fokus na nagłówku nowego etapu, token odczytany raz i niedostępny po odświeżeniu, polecenia jako pola tekstowe, sekcja weryfikacji wydania | NVDA + Firefox/Chrome (Windows), VoiceOver + Safari (macOS, iOS) |
| 12 | Kreator na prawdziwym hoście | Świeża VM Ubuntu 24.04 i Oracle Linux 8 (SELinux enforcing): kreator, polecenie `--check` i instalacja wklejone z panelu, odcisk przepisany z konsoli, host aktywny i online; błędny odcisk, wygasłe zaproszenie, zły CA. Czas od zaproszenia do online (NEXT-029; protokół i tabela: [manual-qa-add-host-timing.md](manual-qa-add-host-timing.md)) | VM w homelabie |

## Zapis wyniku

Komentarz w #26 według wzoru:

```
QA <nr> <obszar>: PASS|FAIL
Urządzenie/przeglądarka/czytnik: ...
SHA preview: ...
Uwagi / kroki do odtworzenia: ...
```

FAIL otwiera osobne issue z kategorią a11y; poprawka wraca do tej listy.

## Lista odbioru MVP D0 (NEXT-036)

Dla właściciela: kryteria z [docs/11-mvp.md](../11-mvp.md) (sekcja „Ścieżka odbioru”) przypisane do dowodu automatycznego i do kroków ręcznych. **Automatyka to symulator i lab lokalny, nie rzeczywiste VM**: żaden wiersz ręczny nie jest wykonany ani zaliczony, dopóki nie zapisze się wyniku (data, SHA, środowisko, PASS/FAIL) w #33 według wzoru powyżej. Dowód automatyczny ważny tylko dla SHA, na którym przeszedł CI (link do runu w PR). Dane wyłącznie fikcyjne.

Skróty dowodów: **E2E** = Playwright na prawdziwym hubie z PostgreSQL, zapis stanu wykonawcy symuluje właściciel bazy (`frontend/e2e/runs-support.ts`); **LAB** = `make lab-test` (prawdziwe procesy hub/gateway/signer/issuer/worker i trzy prawdziwe agenty nie-root, bez VM); **IT** = `go test -tags integration ./test/integration/...`; **UNIT** = testy jednostkowe.

| Kryterium (docs/11-mvp.md) | Dowód automatyczny | Krok ręczny | Status ręczny |
| --- | --- | --- | --- |
| Utwórz admina, fresh install, HTTPS, health | IT (`auth_test`, `readyz_test`), `scripts/lab-bootstrap-admin.sh` (testy w `internal/labdeploy`), E2E logowanie (`auth.spec.ts`) | Świeża VM hub: `lab-install.sh`, bootstrap admina przez TTY, HTTPS za reverse proxy ([lab-deploy.md](lab-deploy.md)) | **NOT RUN** |
| Dodaj hosty z kreatora, zatwierdź fingerprint | E2E `enroll-wizard-auth.spec.ts` (kreator do aktywacji, host symulowany), E2E `mvp-journey-auth.spec.ts` (do zaproszenia, klawiatura), LAB `enroll_test.go` (prawdziwe agenty), IT `enroll_*` | QA 11 i 12 powyżej: kreator na prawdziwych VM Ubuntu 24.04 i Oracle Linux 8 (SELinux enforcing), odcisk przepisany z konsoli, czas do online ([manual-qa-add-host-timing.md](manual-qa-add-host-timing.md)) | **NOT RUN** |
| Heartbeat i system | E2E `results-auth.spec.ts` (fakty), `dashboard-auth.spec.ts`, LAB `builtin_d0_adapters_linux_facts_and_agent_version_…` | Heartbeat i fakty z prawdziwych VM obu rodzin OS | **NOT RUN** |
| Grupa i profil | E2E `hosts-auth.spec.ts`, IT `profiles_test`, `hosts_test` | Grupa i profil na hubie z VM | **NOT RUN** |
| Ta sama definicja audytu na obu hostach, ujednolicone wyniki, przyczyny unsupported/stale | E2E `mvp-journey-auth.spec.ts` (plan D0 → uruchomienie → wynik), `results-auth.spec.ts`, `resources-auth.spec.ts` (stale, partial); LAB: `linux-facts`, `linux-resources@2`, `agent-ping`, `agent-version` na trzech prawdziwych agentach; `test/lab/d0_coverage_test.go` pilnuje, żeby każda zarejestrowana akcja miała scenariusz LAB | Uruchomienie tego samego zadania na Ubuntu 24.04 i Oracle Linux 8, porównanie wyników i powodów unsupported | **NOT RUN** |
| Powtórz przez skr | E2E `mvp-journey-auth.spec.ts` (`plan`, `run-status`), `runs-auth.spec.ts` (`plan`/`run`/`run-watch`/`run-cancel`), `skr.spec.ts`, UNIT `runCommands.test.ts` | QA 2 powyżej (czytnik ekranu, terminal) | **NOT RUN** |
| Anuluj odczyt | E2E `runs-auth.spec.ts` (anulowanie), IT `delivery_cancel_test` | Anulowanie odczytu trwającego na prawdziwym hoście | **NOT RUN** |
| Rozłącz host, sprawdź stan | E2E `dashboard-auth.spec.ts` (offline), LAB `kill9_*`, `gateway_down_*` | Odłączenie sieci prawdziwej VM i obserwacja stanu na Pulpicie i karcie serwera | **NOT RUN** |
| Revoke | LAB `revoke_identity_mid_lab`, IT `cert_lifecycle_test` | Revoke certyfikatu agenta prawdziwej VM i próba połączenia | **NOT RUN** |
| Viewer nie zmienia stanu; operator nie widzi hosta spoza scope | E2E `dashboard-auth.spec.ts` (viewer), `results-auth.spec.ts` (brak roli), `hosts-auth.spec.ts`; LAB `rbac_negatives`; IT `rbac_test`, `grants_matrix_test` | Przejście po UI jako viewer i operator z ograniczonym scope | **NOT RUN** |
| Negatywne: replay, błędny certyfikat, dowolne polecenie, fałszywy wynik, restart huba | LAB `replay_tamper_and_foreign_envelope_rejected_by_the_real_agent`; IT `cert_lifecycle_test`, `gateway_*`, `signer_test`; E2E `results-auth.spec.ts` (wynik odrzucony przez bramkę nie pokazuje wartości); UNIT: rejestr agenta tylko D0 (`internal/agent/action/d0_only_test.go`); restart huba: LAB `gateway_down_*`, `issuer_down_*`, `signer_down_*` (restart całego huba na VM: ręcznie) | Restart huba i agenta na VM w trakcie uruchomienia | **NOT RUN** |
| Zero zmian na hoście (brak instalacji pakietów, restartów) | UNIT `d0_only_test.go`: rejestr agenta zawiera wyłącznie akcje D0 bez uprawnień zapisu, hub planuje tylko D0 (`plans.MaxRunnableRisk`); IT `TestPlanRefusals` (zadanie D1 → `risk_not_allowed`, akcja bez adaptera → `action_unavailable`) i CHECK bazy na `plans.risk`; E2E `mvp-journey-auth.spec.ts` (zadanie D1: API 422, brak formularza planu, skr odmawia, w bazie nie powstaje plan ani uruchomienie); LAB `network_boundary_and_no_root_real_processes` | Obserwacja prawdziwej VM: brak nowych pakietów, brak restartu, `journalctl`/audyt pakietów przed i po | **NOT RUN** |
| Zero połączeń produkcyjnych | Konfiguracja lab (loopback), brak sekretów (`check-no-secrets.mjs`, gitleaks w CI) | Potwierdzenie izolacji sieci lab (VLAN/egress allowlist, [17-testing.md](../17-testing.md)) | **NOT RUN** |
| Klawiatura i mobilny widok | E2E `mvp-journey-auth.spec.ts` (cała ścieżka klawiaturą), `journey-auth.spec.ts`, `keyboard.spec.ts`, `a11y.spec.ts` (axe); `mobile.spec.ts` (360 px: Pulpit, Serwery, wynik uruchomienia; Chromium i WebKit iPhone SE jako emulacja) | QA 1–11 powyżej: czytniki ekranu (NVDA, Orca, VoiceOver), prawdziwe urządzenie dotykowe i klawiatura ekranowa, prawdziwy zoom 200%, Safari | **NOT RUN** |
| Odbudowa i recovery | `scripts/lab-upgrade-drill.sh` i testy `internal/labdeploy` (backup, restore, upgrade), IT `migrate_test` | Drill backup/restore i upgrade na VM hub | **NOT RUN** |

Czego ta lista nie obejmuje: harmonogramy, SMTP, SSH, helper i zmiany pakietów/usług (poza MVP, [docs/11-mvp.md](../11-mvp.md)); akcje `linux.status@1` i `linux.updates.status@1` trafiają z osobnym PR (#132), a po scaleniu pilnuje ich `d0_coverage_test.go` (wymaga scenariusza LAB). Odbiór produkcyjny jest osobną decyzją właściciela.
