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
