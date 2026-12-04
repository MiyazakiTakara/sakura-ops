# Protokół pomiaru czasu dodania serwera (NEXT-029, issue #31)

Cel: zmierzyć **czas do pierwszego serwera online** na prawdziwej maszynie, według instrukcji [docs/user/dodawanie-serwera.md](../user/dodawanie-serwera.md), i zapisać, gdzie czas ucieka.
Wykonuje właściciel w labie (świeża jednorazowa VM). Dane wyłącznie fikcyjne w zgłoszeniach; nie zapisuj tokenów, odcisków ani adresów z sieci domowej w wynikach.
**Wszystkie wyniki poniżej to NOT RUN, dopóki ktoś ich nie wpisze.** Nie uzupełniaj tabeli szacunkami.

## Warunki wstępne (poza pomiarem, zapisz je osobno)

* Hub labu działa i jest zweryfikowany (`scripts/lab-install.sh verify ...`), nazwy w certyfikatach i opt-in LAN zrobione (sekcja 1 instrukcji), administrator zalogowany.
* Podpisane wydanie, klucz publiczny, weryfikator i oba pliki CA leżą już na stacji roboczej. **Przygotowanie wydania i ceremonia klucza nie wchodzą do pomiaru**, ale zapisz, ile trwały.
* VM: Ubuntu 24.04 albo Oracle Linux 8.x (amd64), dostęp `sudo`, sieć do hubu na portach 8443 i 8444. Jedna VM na pomiar; zrzut/snapshot przed pomiarem.
* Zegar: stoper w telefonie albo `date +%T` w terminalu. Zapisuj czas każdego znacznika, nie ocenę.
* Osoba mierzona zna instrukcję (to pomiar czasu ścieżki, nie nauki). Jeśli czytasz instrukcję pierwszy raz, zaznacz to w uwagach.

## Znaczniki (T0 do T9)

| Znacznik | Zdarzenie | Gdzie to widać |
| --- | --- | --- |
| T0 | Klikam „Dodaj serwer” | panel |
| T1 | Serwer zapisany (etap 2 widoczny) | panel |
| T2 | Token pokazany (zaproszenie wystawione, hasło potwierdzone) | panel |
| T3 | Pliki w `/root/sakuraops/` na VM (po `scp` i `install`) | VM |
| T4 | `--check` zakończony kodem 0 | VM (`echo $?`) |
| T5 | Polecenie rejestracji uruchomione (po wklejeniu tokenu) | VM |
| T6 | Skrypt wypisał odcisk klucza | VM |
| T7 | Odcisk wpisany i zatwierdzony | panel (etap 5) |
| T8 | Skrypt zakończony (kod 0) | VM |
| T9 | Panel: „Serwer jest aktywny”, agent online | panel |

**Wynik główny: T9 minus T0** (czas od otwarcia kreatora do online), oraz osobno **T9 minus T2** (od wystawienia tokenu; token ma ważność 5 minut do 1 godziny, więc ten odcinek musi się w niej mieścić).

## Kroki

1. Zrób snapshot VM i zanotuj: dystrybucja, wersja, SELinux (`getenforce`), SHA hubu (`git rev-parse HEAD` na hubie), SHA instrukcji (SHA tego repozytorium), data.
2. Stoper start przy T0. Przejdź instrukcję sekcje 2 do 5 bez skrótów: kreator, `--check`, rejestracja, zatwierdzenie.
3. Notuj każdy znacznik. Nie poprawiaj wyniku po fakcie.
4. Po T9 sprawdź kryteria sukcesu (sekcja 5 instrukcji): `systemctl status sakuraops-agent`, `ps -o user,uid -C sakuraops-agent` (nie root), `ss -ltnup` (brak nasłuchu agenta), na Oracle Linux z SELinux enforcing
   `sudo ausearch -m avc -ts recent` (ma być pusty).
5. Zapisz **tarcia**: każde miejsce, gdzie się zatrzymałeś, czytałeś ponownie albo zgadywałeś (z numerem sekcji instrukcji i krokiem kreatora), każdy komunikat, który nie wystarczył do decyzji, każdy plik, którego brakowało.
6. Przywróć snapshot. Powtórz na drugiej dystrybucji. Opcjonalnie powtórz na tej samej drugi raz (efekt wprawy): zaznacz to w kolumnie „próba”.
7. Negatywne warianty (osobno, poza pomiarem czasu głównego): zły CA, wygasłe zaproszenie, zły odcisk, `--check` na hoście bez sieci do hubu. Dla każdego: czy komunikat wskazał, co zrobić (tak/nie, cytat kodu błędu).

## Tabela wyników

Jeden wiersz na pomiar. Puste komórki = nie wykonano.

| Data | Dystrybucja / SELinux | Próba | T0→T1 | T1→T2 | T2→T4 | T4→T6 | T6→T7 | T7→T9 | **T0→T9** | Wynik kryteriów | Tarcia / nr zgłoszeń |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| NOT RUN | Ubuntu 24.04 | 1 | | | | | | | | | |
| NOT RUN | Ubuntu 24.04 | 2 | | | | | | | | | |
| NOT RUN | Oracle Linux 8.x, enforcing | 1 | | | | | | | | | |
| NOT RUN | Oracle Linux 8.x, enforcing | 2 | | | | | | | | | |

Wzór wpisu do #31 (komentarz): `QA add-host <dystrybucja>: T0→T9 = mm:ss; tarcia: ...; SHA hubu: ...; SHA instrukcji: ...; PASS|FAIL`.

## Dolna granica z testów automatycznych (to NIE jest pomiar UX)

Test `e2e/enroll-wizard-auth.spec.ts`, „host, invite, command, claim, wrong then right fingerprint, activation” (Playwright, Chromium, prawdziwy hub i PostgreSQL na localhost) przeszedł **ścieżkę kreatora
w 13,1 s** (jedno uruchomienie, 2026-12-04, HEAD tej gałęzi; wynik zależy od maszyny, nie jest średnią). Ten czas obejmuje także sześć skanów axe, dwa przeładowania strony i 4-sekundowe czekanie na brak zapytań,
więc to **górna granica kosztu samego kreatora i dolna granica całości**, nie czas operatora. Czego tam nie ma: człowieka, czytania instrukcji, kopiowania plików na VM, weryfikacji wydania, instalacji paczki
(`apt`/`dnf`), przepisania odcisku z konsoli, sieci, systemd i SELinux. Host jest symulowany bezpośrednio w bazie (zgłoszenie i pierwsze połączenie), nie przez agenta. Ten wynik mówi tylko, że sam panel
nie jest wąskim gardłem; **czas widziany przez człowieka pozostaje NOT RUN** do czasu wypełnienia tabeli powyżej.
