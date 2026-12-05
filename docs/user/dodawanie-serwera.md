# Dodawanie serwera (instrukcja operatora, lab)

Dla właściciela labu SakuraOps. **Tylko lab**: ta ścieżka nie jest procedurą produkcyjną (docs/dev/lab-deploy.md). Wszystkie nazwy i adresy w tym dokumencie są
fikcyjne (`lab-hub.example.internal`, `lab-web-01`, `192.0.2.10`); podstaw własne. Żaden token, hasło ani klucz prywatny nie należy do żadnego polecenia ani do
zgłoszenia/issue. Każde polecenie poniżej odpowiada skryptowi `deployment/enroll/sakuraops-enroll.sh` (`--help`) i temu, co generuje kreator
(`frontend/src/lib/enroll/model.ts`).

**Status sprawdzenia:** ścieżka była uruchamiana w CI (kontenery Ubuntu 24.04 i Oracle Linux 8, skrypt ze stubami, prawdziwy agent i hub w labie
automatycznym). **Na prawdziwej maszynie, pod systemd i z SELinux enforcing: NOT RUN** (docs/dev/lab-qa-onboarding.md). Pomiar czasu: NOT RUN
(docs/dev/manual-qa-add-host-timing.md). Jeśli coś w tej instrukcji nie zgadza się z tym, co widzisz, zatrzymaj się i zgłoś rozbieżność, zamiast improwizować.

## Co się dzieje (w skrócie)

1. W panelu rejestrujesz serwer (kreator „Dodaj serwer”) i wystawiasz jednorazowe **zaproszenie** z tokenem (token jest pokazany raz).
2. Na serwerze, jako root, uruchamiasz skrypt instalacyjny: sprawdza podpisane wydanie, instaluje paczkę agenta, wpisuje token na terminalu i zgłasza serwer do hubu.
3. Skrypt wypisuje na konsoli **odcisk klucza serwera**. Przepisujesz go do panelu i zatwierdzasz.
4. Agent dostaje certyfikat, łączy się z bramą i serwer staje się aktywny. Agent działa jako zwykły użytkownik (`sakuraops-agent`), nie jako root, i nie otwiera żadnego portu.

Kreator niczego nie instaluje i nie uruchamia na serwerze; robisz to ty, a hub egzekwuje wszystkie uprawnienia.

## 1. Wymagania na hubie (lab Compose)

Hub działa według docs/dev/lab-deploy.md (`scripts/lab-install.sh install ...`, pierwszy administrator `scripts/lab-bootstrap-admin.sh --username TWOJA_NAZWA`). Jeśli hub już działa na starszym wydaniu (np. `99142e7`), zaktualizuj go według sekcji „Upgrading from 99142e7” w docs/dev/lab-deploy.md.
Dla dodawania serwera z innej maszyny potrzebujesz dodatkowo (decyzje właściciela, podejmowane **przed** utworzeniem sekretów):

| Co | Gdzie | Uwaga |
| --- | --- | --- |
| Nazwy w certyfikatach bramy i endpointu rejestracji | `sudo scripts/lab-secrets.sh --tag REL --state-dir "$SAKURAOPS_LAB_STATE_DIR" --gateway-name lab-hub.example.internal,192.0.2.10 --enroll-name lab-hub.example.internal,192.0.2.10 --front-name lab-hub.example.internal,192.0.2.10 /srv/sakuraops-lab/secrets` | Certyfikatu **nie da się edytować**. Nazwa, której agent używa w `--controller` i `--gateway-address`, musi być w certyfikacie. Domyślnie (bez opcji): `enroll.lab.invalid` i `127.0.0.1`, czyli tylko ta maszyna |
| Wystawienie portów w LAN (jawna zgoda) | zmienne `SAKURAOPS_LAB_GATEWAY_BIND`, `SAKURAOPS_LAB_ENROLL_BIND` (i `SAKURAOPS_LAB_FRONT_BIND` dla UI) ustawione na **jeden adres IPv4 tej maszyny**, np. `192.0.2.10`; porty domyślnie 8443 (brama) i 8444 (rejestracja) | Domyślnie loopback. Bez `0.0.0.0`. Wyeksportuj je w **każdej** powłoce przed `scripts/lab-install.sh`. Dla UI w LAN także `SAKURAOPS_LAB_PUBLIC_ORIGIN=https://lab-hub.example.internal:9443` i `SAKURAOPS_LAB_PUBLIC_HOST=lab-hub.example.internal:9443` |
| Zapora | decyzja właściciela | Żaden skrypt nie zmienia zapory. Port rejestracji (8444) to jedyna nieuwierzytelniona powierzchnia: otwieraj go tylko na czas dodawania serwera i trzymaj zaproszenia krótkie |

**Zmiana nazw w certyfikatach po instalacji.** Jeśli zapomniałeś dodać nazwę, wygeneruj nowe certyfikaty bramy i rejestracji poleceniem
`sudo -E scripts/lab-install.sh rekey-server-tls --secrets-dir "$SAKURAOPS_LAB_SECRETS_DIR" --state-dir "$SAKURAOPS_LAB_STATE_DIR" --gateway-name NAZWA,IP --enroll-name NAZWA,IP`
(szczegóły: docs/dev/lab-deploy.md, „Changing the names in the server certificates”). Zmieniają się wtedy też pliki CA w `public/`, więc **każdy już dodany serwer trzeba zarejestrować od nowa**
(polecenie odmawia, dopóki jest aktywna tożsamość agenta, chyba że dodasz `--i-know-agents-must-repin`); klucza podpisu, CA wystawcy ani haseł nie rusza.

Pliki publiczne, które potem kopiujesz na serwer, leżą w `/srv/sakuraops-lab/secrets/public/` (nie są tajne):
`enroll-server-ca.crt` (CA endpointu rejestracji) i `gateway-server-ca.crt` (CA bramy).

**Polecenie dla serwera składa za ciebie kreator.** `scripts/lab-install.sh` (`install`, `update`, `start`) zapisuje przed startem hubu publiczny plik
`/srv/sakuraops-lab/secrets/public/enrollment-info.json` z wartości, które instalacja już zna, a hub czyta go przy starcie. Nie wymaga to żadnego ręcznego kroku, także po
aktualizacji z `99142e7`. Skąd co pochodzi (szczegóły: docs/dev/lab-deploy.md, „Enrollment information for the wizard”):

* **Adres rejestracji** `https://ADRES:8444` i **adres bramy** `ADRES:8443`: ADRES to `SAKURAOPS_LAB_AGENT_HOST`, jeśli go ustawisz (nazwa, która jest w **obu** certyfikatach, np. `lab-hub.example.internal`),
  w przeciwnym razie adres z `SAKURAOPS_LAB_ENROLL_BIND` / `SAKURAOPS_LAB_GATEWAY_BIND`, a bez LAN opt-in `127.0.0.1`. Ustaw go w tej samej powłoce, w której uruchamiasz `lab-install.sh`:
  `export SAKURAOPS_LAB_AGENT_HOST=lab-hub.example.internal`.
* **Nazwa TLS bramy** (`--gateway-server-name`): pierwsza nazwa DNS z certyfikatu bramy (`public/gateway-server.crt`).
* **Klucz podpisu poleceń** (`--trust-key ID=HEX`): `public/signer-public-key.txt` (linie `key_id=` i `public_key_hex=`). W nowej instalacji zapisuje go `lab-secrets.sh`; przy
  aktualizacji starej instalacji `lab-install.sh` odczytuje go z **istniejącego** klucza (klucza nie zmienia ani nie kopiuje). Do wglądu: `cat /srv/sakuraops-lab/secrets/public/signer-public-key.txt`.
* **Najniższa wersja** `--min-version`: domyślnie `0.2.0-alpha.1` (dolna granica przeciw cofnięciu wersji; twoje podpisane wydanie musi być nie niższe). Zmiana: `export SAKURAOPS_LAB_MIN_VERSION=0.2.0`.
* **Klucz wydania i skrót weryfikatora** (`--release-key-id`, `--verifier-sha256`): zostaną dodane do polecenia, gdy je podasz raz:
  `export SAKURAOPS_LAB_RELEASE_KEY_ID=rel-ed25519:...` i `export SAKURAOPS_LAB_VERIFIER_SHA256=...` przy kolejnym `lab-install.sh update`/`start`; później plik je zachowuje.
  Bez nich polecenie ich nie zawiera, a instalator tylko wypisze, co znalazł (porównaj z kopią właściciela wydania).

Jeśli czegoś nie dało się ustalić (np. brak `openssl` na hubie), kreator pokaże listę brakujących wartości zamiast polecenia „na pół” oraz identyfikatory `--host-id` i `--invite-id`, a
resztę wpisz ręcznie według sekcji 5. Pełny plik zobaczysz przez `cat /srv/sakuraops-lab/secrets/public/enrollment-info.json` (same wartości publiczne). Nazwa w adresie musi być w certyfikatach:
gdy kreator podaje adres, którego certyfikat nie zawiera, rejestracja skończy się błędem TLS (sekcja 6, „zły CA”), a rozwiązaniem jest `SAKURAOPS_LAB_AGENT_HOST` z nazwą z certyfikatu.

## 2. Kreator „Dodaj serwer”

W panelu: **Serwery → Dodaj serwer** (`/servers/add`). Wymaga uprawnienia `enrollment.manage`; bez niego kreator pokaże stan „brak dostępu”, a hub i tak odrzuci każde wywołanie.
Klawiatura wystarcza do całej ścieżki; po każdym kroku fokus trafia na nagłówek nowego etapu.

| Etap | Co robisz | Czego oczekiwać |
| --- | --- | --- |
| 1 Serwer | Alias (litery ASCII, cyfry, kropka, myślnik; unikalny bez względu na wielkość liter i zajęty na stałe), opis, środowisko `lab`, tagi. „Zapisz serwer i dalej” | Serwer w stanie „oczekuje na agenta”, profil `linux-basic@1` (jedyny istniejący) |
| 2 Zaproszenie | Wybierz ważność (5 minut do 1 godziny; domyślnie 15 minut), „Wystaw zaproszenie”, potwierdź hasło konta | Token `enr_...` pokazany **tylko teraz**, przycisk Kopiuj i termin ważności. Po skopiowaniu tokenu „Mam token, pokaż polecenie” (po tym kroku token znika z ekranu) |
| 3 Polecenie | Dwa polecenia: `--check` i instalacja. Strona sama sprawdza hub i czeka na zgłoszenie serwera | „Czekam na zgłoszenie serwera”. Odświeżenie strony **nie odzyska tokenu**: przycisk „Unieważnij zaproszenie i wystaw nowe” |
| 4 Zatwierdzenie | Wpisz odcisk klucza **z konsoli serwera** (`SHA256:` i grupy po cztery cyfry; panel celowo go nie pokazuje), „Zatwierdź” i hasło | Widać adres, z którego przyszło zgłoszenie, i licznik błędnych prób `n z 3`; trzecia pomyłka odrzuca zgłoszenie |
| 5 Aktywacja | Nic | „Klucz zatwierdzony”, potem „Serwer jest aktywny” i „Agent jest połączony”. Brak informacji o systemie to normalne: kreator niczego nie uruchamia |

Token: skopiowany trafia do schowka systemu; po wklejeniu na serwerze wyczyść schowek. Nie wklejaj tokenu do czatu, issue ani notatek.

## 3. Pliki na serwerze (`/root/sakuraops/`)

Wszystko leży w katalogu root-owym i przychodzi **kanałem niezależnym od panelu** (skrypt odmawia plików z prawem zapisu dla grupy/innych i dowiązań symbolicznych, także w ścieżce katalogów).
Skrypt niczego nie pobiera z sieci.

```sh
# na serwerze, jako root
install -d -m 0700 /root/sakuraops
# ze stacji roboczej (scp lub nośnik); nazwy plików takie, jakich oczekuje polecenie z kreatora:
#   sakuraops-enroll.sh        deployment/enroll/sakuraops-enroll.sh z TEGO SAMEGO commita co hub
#   release/                   katalog z manifest.json, manifest.json.sig i paczką (.deb albo .rpm)
#   release.pub                przypięty klucz publiczny wydania (PEM), z kanału właściciela wydania
#   sakuraops-release          weryfikator (make release-tool, statyczny binarny)
#   controller-ca.crt          = public/enroll-server-ca.crt z hubu
#   gateway-ca.crt             = public/gateway-server-ca.crt z hubu
scp sakuraops-enroll.sh release.pub sakuraops-release controller-ca.crt gateway-ca.crt admin@lab-web-01.example.internal:/tmp/
scp -r release admin@lab-web-01.example.internal:/tmp/
# na serwerze:
sudo install -m 0700 -o root -g root /tmp/sakuraops-enroll.sh /root/sakuraops/sakuraops-enroll.sh
sudo install -m 0600 -o root -g root /tmp/release.pub /tmp/controller-ca.crt /tmp/gateway-ca.crt /root/sakuraops/
sudo install -m 0700 -o root -g root /tmp/sakuraops-release /root/sakuraops/sakuraops-release
sudo cp -r /tmp/release /root/sakuraops/release && sudo chown -R root:root /root/sakuraops/release && sudo chmod -R go-w /root/sakuraops/release
sudo rm -rf /tmp/sakuraops-enroll.sh /tmp/release.pub /tmp/sakuraops-release /tmp/controller-ca.crt /tmp/gateway-ca.crt /tmp/release
```

Wydanie (podpisane paczki) powstaje i jest podpisywane według docs/dev/release.md (sekcja „LAB release key”, procedura offline właściciela). Dopóki klucz wydania nie istnieje,
nie masz czego zweryfikować i **ścieżka dodawania serwera jest zablokowana po twojej stronie** (kreator mówi wtedy „Nie skonfigurowano klucza wydania”).

## 4. Weryfikacja wydania przed instalacją

Weryfikatorowi ufasz tylko tak, jak go przypiąłeś, dlatego wartości do porównania (skrót weryfikatora, identyfikator klucza wydania) bierzesz z **kanału niezależnego**
(notatki z ceremonii klucza, papier, menedżer haseł), nie z ekranu panelu: panel pokazuje wyłącznie konfigurację hubu. Nie uruchamiaj weryfikatora ręcznie jako root bez przypięcia
skrótu; skrypt w trybie `--check` uruchamia go jako użytkownik `nobody` i sprawdza przypięcia.

```sh
# 1. skrót weryfikatora ma być taki, jak zapisałeś przy jego budowie (make release-tool, sha256sum bin/sakuraops-release)
sha256sum /root/sakuraops/sakuraops-release
```

```sh
# 2. pełne sprawdzenie skryptu: NICZEGO nie zmienia. --verifier-sha256 przypina weryfikator, --release-key-id przypina klucz wydania
sudo sh /root/sakuraops/sakuraops-enroll.sh --check \
  --release-dir /root/sakuraops/release --public-key /root/sakuraops/release.pub --min-version 0.2.0 \
  --verifier /root/sakuraops/sakuraops-release --verifier-sha256 SKROT_WERYFIKATORA_64_HEX --release-key-id rel-ed25519:IDENTYFIKATOR_32_HEX \
  --controller https://lab-hub.example.internal:8444 --controller-ca /root/sakuraops/controller-ca.crt
echo "kod wyjscia: $?"
```

Standard to `--verifier-sha256` razem z `--release-key-id`. Bez nich skrypt tylko wypisze skrót weryfikatora i identyfikator klucza i poprosi o porównanie: zrób je ręcznie z kopią właściciela
wydania. Kod `0` oznacza, że wszystkie wymagania są spełnione; `3` że czegoś brakuje (dystrybucja, miejsce, zła CA, TLS do endpointu, SELinux...). Wynik przeczytaj w całości, zanim
przejdziesz dalej. `--check` bez roota działa, ale wie mniej (nie czyta konfiguracji).

Obsługiwane: Ubuntu 24.04 (deb) i Oracle Linux 8.x (rpm), amd64. Inna dystrybucja lub arm64 kończy się kodem 3 z powodem.

## 5. Uruchomienie polecenia rejestracji

Kopiuj polecenie z etapu 3 kreatora (gdy hub zna wartości). Ręczna postać (identyczne opcje, to samo, co składa `buildCommands`):

```sh
sudo sh /root/sakuraops/sakuraops-enroll.sh \
  --release-dir /root/sakuraops/release --public-key /root/sakuraops/release.pub --min-version 0.2.0 \
  --verifier /root/sakuraops/sakuraops-release --verifier-sha256 SKROT_WERYFIKATORA_64_HEX --release-key-id rel-ed25519:IDENTYFIKATOR_32_HEX \
  --host-id ID_SERWERA_UUID --trust-key ed25519:IDENTYFIKATOR_KLUCZA=KLUCZ_PUBLICZNY_64_HEX \
  --controller https://lab-hub.example.internal:8444 --controller-ca /root/sakuraops/controller-ca.crt --invite-id ID_ZAPROSZENIA_UUID \
  --gateway-address lab-hub.example.internal:8443 --gateway-server-name lab-hub.example.internal --gateway-ca /root/sakuraops/gateway-ca.crt
```

1. Skrypt wypisze plan i poprosi o potwierdzenie.
2. Poprosi o **token** na terminalu (bez echa): wklej token z etapu 2. Token nigdy nie jest argumentem ani zmienną środowiskową. Automatyzacja: zapisz token w pliku `/root/sakuraops/token` (root, tryb `0600`, jedna linia) i dodaj `--yes --token-file /root/sakuraops/token`; plik usuń po użyciu.
3. Skrypt zainstaluje paczkę (`apt-get install` lub `dnf install --disablerepo='*'` z **lokalnego** pliku), wpisze konfigurację, skopiuje CA, zarejestruje agenta i dopiero po sukcesie włączy usługę.
4. **Na końcu na konsoli pojawi się odcisk klucza** (`SHA256:...`) oraz identyfikator klucza wydania i skrót paczki. Odcisk przepisz do kreatora (etap 4). Nie kopiuj go z wiadomości ani z panelu.
5. Identyfikator klucza wydania porównaj z kopią właściciela wydania.

### Jak wygląda sukces

* Kod wyjścia `0`, komunikat o włączeniu usługi `sakuraops-agent.service`.
* Panel: etap 5 „Serwer jest aktywny”, „Agent jest połączony z bramą (wersja ...)”, na karcie serwera sekcja „Agent” z certyfikatem (numer seryjny, ważność).
* Na serwerze (opcjonalnie, tylko odczyt):

```sh
systemctl status sakuraops-agent.service --no-pager
ps -o user,uid,cmd -C sakuraops-agent       # użytkownik sakuraops-agent, nie root
ss -ltnup | grep -i sakuraops || echo "agent nie nasluchuje"   # agent nie otwiera portów; widać tylko połączenie wychodzące do bramy (ss -tnp)
```

Ponowne uruchomienie tego samego polecenia na zarejestrowanym serwerze nic nie zmienia („already enrolled ... nothing changed”, kod 0).

### Serwer dodany wcześniej: dopisanie nowych akcji odczytu

Nowa instalacja zezwala agentowi na sześć akcji tylko do odczytu (bez roota): `agent.ping`, `agent.version`, `linux.facts`, `linux.resources` (zasoby), `linux.status` (usługi, pakiety, restart) i `linux.updates.status` (aktualizacje). Skrypt **nie zmienia** istniejącego `/etc/sakuraops/agent.json` – lokalna polityka należy do właściciela serwera. Jeśli serwer został dodany wcześniej, a karty zasobów i statusu są puste, dopisz trzy wpisy ręcznie:

1. Jako root edytuj `/etc/sakuraops/agent.json` i dopisz na końcu listy `allow` (pamiętaj o przecinku po poprzednim wpisie):

```json
    { "action_id": "linux.resources", "version": 2 },
    { "action_id": "linux.status", "version": 1 },
    { "action_id": "linux.updates.status", "version": 1 }
```

2. Sprawdź plik jako użytkownik usługi: `sudo -u sakuraops-agent /usr/lib/sakuraops/agent/sakuraops-agent check -config /etc/sakuraops/agent.json`
3. Uruchom agenta ponownie: `sudo systemctl restart sakuraops-agent`

Nie dopisuj nic poza tymi trzema wpisami.

## 6. Rozwiązywanie problemów (po typie błędu)

Każda odmowa przed uruchomieniem agenta nic nie zmienia na serwerze; skrypt wycofuje pakiet, który sam zainstalował. Kody wyjścia: `0` gotowe, `1` błąd (komunikat mówi, czy wycofano),
`2` błędne użycie (też: brak terminala i brak `--token-file`), `3` brak wymagania, `4` błąd TLS/API rejestracji, `5` konflikt z istniejącym stanem, `6` zaproszenie odrzucone/wygasło/zużyte,
`7` wycofanie niepełne, `8` weryfikacja wydania nie powiodła się.

| Objaw | Przyczyna | Co zrobić |
| --- | --- | --- |
| Kod `8`: „release verification FAILED” albo „does not match --verifier-sha256” albo „signed by X, not by the --release-key-id you gave” | Zły klucz publiczny, naruszony katalog wydania, wersja poniżej `--min-version`, zły weryfikator | Nic nie zainstalowano. Skopiuj pliki od nowa z kanału niezależnego; **nie** poluzowuj `--min-version` ani nie pomijaj pinów |
| Kod `4`, błąd TLS przy `--check` lub rejestracji: **zły CA** (certyfikat endpointu z innego CA lub nazwy nie ma w certyfikacie) | `controller-ca.crt` to nie `public/enroll-server-ca.crt` tego hubu, albo `--controller` używa nazwy spoza certyfikatu (np. IP, którego nie podano przy `--enroll-name`) | Zaproszenie **nie** jest zużyte. Skopiuj właściwy CA albo użyj nazwy z certyfikatu. Nazw w certyfikacie nie edytuje się: nowe nazwy to nowa generacja sekretów (docs/dev/lab-deploy.md), czyli decyzja właściciela |
| Kod `4`, „connection refused”/timeout: **kontroler nieosiągalny** | Port 8444 niewystawiony w LAN (domyślnie loopback), zapora, zła nazwa lub port | Zaproszenie zostaje „wystawione”, nic się nie zużywa. Sprawdź `SAKURAOPS_LAB_ENROLL_BIND` na hubie i zaporę; z serwera `--check` z `--controller` i `--controller-ca` mówi, czy endpoint odpowiada |
| Kod `6`, **zaproszenie wygasło** („expired, revoked or rejected”) | Minął czas ważności (5 min do 1 h) albo zaproszenie unieważniono/odrzucono (3 błędne odciski) | W kreatorze etap 2: wystaw nowe zaproszenie (nowy token). Starego nie da się wskrzesić |
| Kod `6`, **token zużyty** (`invite_consumed`) | Token użyto już raz (ponowny `enroll`, rozkopiowane polecenie) | Jak wyżej: nowe zaproszenie. Jeśli to ty uruchomiłeś pierwsze zgłoszenie i przerwało się w trakcie, najpierw `--resume` (poniżej) |
| Kod `5` „a saved enrollment attempt exists” | Poprzedni przebieg doszedł do rejestracji i przerwał się; zaproszenie mogło być zużyte | `sudo sh /root/sakuraops/sakuraops-enroll.sh --resume` z tymi samymi opcjami (bez tokenu: agent kontynuuje poświadczeniem próby). Albo od zera: purge (sekcja 7) i nowe zaproszenie |
| Odcisk odrzucony („nie zgadza się”) | Błędnie przepisany odcisk albo **to nie ten serwer** | Licznik `n z 3`. Przepisz ponownie z konsoli **tego** serwera. Po trzech błędach zgłoszenie jest odrzucone: nowe zaproszenie. Odcisk niebędący 64 cyframi hex jest odrzucany lokalnie i nie liczy się jako błąd |
| **SELinux** (Oracle Linux, Enforcing): „SELinux denied the agent (AVC records mention sakuraops)” | Polityka hosta blokuje agenta | Skrypt **nie** ustawia permissive i nie buduje modułu polityki. Zbierz `sudo ausearch -m avc -ts recent` i zgłoś; decyzja o polityce należy do właściciela. Tryb sprawdza `getenforce`. Nieczytelny tryb SELinux to błąd `3`, nie „pass”. To jest ścieżka **NOT RUN** na prawdziwym hoście |
| Kod `3`, „run as root” / brak `sudo` | Skrypt wymaga roota (jednorazowo, instalacja paczki i konta). Agent po instalacji działa bez roota | Uruchom przez `sudo`. `--check` działa bez |
| Kod `3`, „no terminal” / kod `2` | Brak TTY dla tokenu | Uruchom z terminala albo użyj `--yes --token-file` |
| Kod `5`, konflikt: skonfigurowany inny host, istnieje `agent.key` bez próby, zmieniona binarka | Serwer ma już stan innej rejestracji | Skrypt niczego nie nadpisuje. Droga wyjścia: sekcja 7 (purge), po wyrejestrowaniu w panelu |
| Na kreatorze „Czekam na zgłoszenie serwera” bez końca | Polecenie nie uruchomiono lub nie doszło do endpointu | Sprawdź `--check` na serwerze; ekran odświeża się sam, a po terminie zaproszenia powie „wygasło” |
| Panel: odmowa hubu (403, 409, 422) z kodem | Odmowa hubu (`forbidden`, `invite_exists`, `identity_exists`, `invalid_state`, `fingerprint_mismatch`, `enrollment_rejected`, `enrollment_expired`) | Komunikat ma zdanie i kod; kod podaj w zgłoszeniu razem z identyfikatorem żądania. Nie wklejaj tokenów ani odcisków |

Przy odłączonej sieci po rejestracji agent sam ponawia połączenie i certyfikat odnawia się automatycznie (w labie Compose). Jeśli przez dłużej niż ważność certyfikatu (domyślnie 7 dni) nie
było łączności, certyfikat wygasa i serwer trzeba zarejestrować od nowa (sekcja 7).

## 7. Odwołanie, wyrejestrowanie, ponowna instalacja, odinstalowanie

Kolejność dla wycofywanego serwera: **najpierw hub, potem host** (docs/dev/cert-lifecycle.md). Odinstalowanie przed wyrejestrowaniem zostawia ważną tożsamość na maszynie, którą nikt nie zarządza.

| Cel | Panel | Efekt |
| --- | --- | --- |
| Zaproszenie niepotrzebne lub token zgubiony | Etap 2/3 kreatora: „Unieważnij zaproszenie i wystaw nowe” | Zaproszenie zamknięte; czekający agent kończy |
| Wstrzymaj serwer (bez usuwania) | Karta serwera: „Wstrzymaj serwer” / „Wznów serwer” | Brak planów i uruchomień; agent zostaje połączony i bez ponownej rejestracji można wznowić |
| Odwołaj certyfikat (podejrzenie wycieku) | Karta serwera, sekcja „Agent”: **Unieważnij** (hasło) | Odwołuje certyfikaty tego klucza. Agent traci jedyne poświadczenie: dalej **wyrejestruj** i zainstaluj od nowa |
| Wyrejestruj (dezaktywacja agenta) | Karta serwera: **Wyrejestruj agenta** (przepisz alias, hasło) | Tożsamość odwołana, strumień zamknięty w ciągu kilku sekund. Serwer zostaje w rejestrze |
| Wycofaj serwer na stałe | Karta serwera: „Wycofaj serwer” | Terminalne; alias pozostaje zajęty. Gdy maszyna ma wrócić, wyrejestruj zamiast wycofywać |

W terminalu skr: `agent revoke <agent-id> [--reason R]` i `agent cert-revoke <agent-id> <serial> [--reason R]`. Oba proszą o potwierdzenie.

**Ponowna instalacja** (po wyrejestrowaniu): na serwerze najpierw oczyść stary stan, bo stary klucz i konfiguracja z tożsamością blokują nową rejestrację (kod `5`):

```sh
sudo sh /root/sakuraops/sakuraops-enroll.sh --uninstall --purge --confirm-purge purge-ID_SERWERA_UUID
```

Fraza zawiera identyfikator serwera odczytany z konfiguracji, więc skopiowane polecenie nie wyczyści innego serwera; na terminalu jest wpisywana. Potem w kreatorze (`/servers/add?host=ID`)
wystaw **nowe zaproszenie** i powtórz sekcje 5 i 6 (nowy klucz, nowa tożsamość, nowe zatwierdzenie odcisku; stara tożsamość pozostaje odwołana).

**Odinstalowanie bez usuwania danych:**

```sh
sudo sh /root/sakuraops/sakuraops-enroll.sh --uninstall
```

Wyłącza i usuwa pakiet i usługę, **zostawia** konfigurację, stan (klucz, certyfikat), kopie CA i konto, oraz przypomina, że serwer jest nadal zarejestrowany w hubie i trzeba go wyrejestrować w panelu.
`--uninstall --purge --confirm-purge purge-ID` usuwa także `/etc/sakuraops`, `/var/lib/sakuraops-agent` (w tym klucz prywatny) i konto. Jeśli serwer jest nieosiągalny, samo wyrejestrowanie w panelu
unieważnia dostęp centralnie (klucz na maszynie jest bezużyteczny), a lokalne usunięcie jest „niepotwierdzone”.

## 8. Czego ta instrukcja nie obiecuje

* Czasu dodania serwera: pomiar na prawdziwej maszynie jest **NOT RUN** (docs/dev/manual-qa-add-host-timing.md).
* Działania na Oracle Linux z SELinux enforcing, pod prawdziwym systemd, na fizycznym sprzęcie i z czytnikiem ekranu: **NOT RUN**.
* Produkcji. CA, klucz wydania i endpoint rejestracji są labowe.
