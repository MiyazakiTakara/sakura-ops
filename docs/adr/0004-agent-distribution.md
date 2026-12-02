# ADR-0004: Dystrybucja agenta, podpis wydań i układ plików na hoście

- Status: **Accepted** (zaakceptowane przez właściciela 2026-12-02, zapisane w issue #30). Decyzja obejmuje: format dystrybucji, podpis Ed25519 detached nad kanonicznym manifestem, anti-downgrade, układ plików, konto bez uprawnień, szkielet konfiguracji odrzucany do czasu enrollmentu (fail-closed) oraz niezależny bootstrap zaufania. Szczegół narzędzia pakującego (sekcja 1) zmienia się wyłącznie przez review (zmiana z nfpm na własny zapis deb i natywny `rpmbuild`: ten PR).
- Data: 2026-12-02
- Decydent: właściciel projektu
- Zakres NEXT: NEXT-024 (issue #30, P08, odroczona Gate 5c: „podpisany pakiet agenta i weryfikacja podpisu zgodnie z 19-release-plan.md”). Zależy od: [ADR-0001](0001-agent-hub-linux-browser-only.md), [ADR-0002](0002-stack-go-svelte-postgres.md); odrębne od [ADR-0003](0003-production-ca-and-agent-identity-recovery.md) (CA agentów).
- Szczegóły techniczne: [release.md](../dev/release.md), [05-enrollment.md](../05-enrollment.md), [16-linux-compatibility.md](../16-linux-compatibility.md), [19-release-plan.md](../19-release-plan.md), [20-threat-model.md](../20-threat-model.md), [agent.md](../dev/agent.md).

## Zakres i granica (przeczytaj najpierw)

To jest **rekord decyzji i implementacja formatu**, nie wydanie. **Nie utworzono żadnego klucza wydania** (ani produkcyjnego, ani długowiecznego), **nie opublikowano żadnego artefaktu**, nie ma tagu, GitHub release ani repozytorium pakietów. Testy i CI generują efemeryczny klucz w czasie działania i go wyrzucają. Klucz wydania LAB (sekcja 5) i ceremonia klucza produkcyjnego ([ADR-0005](0005-release-key-ceremony.md)) są **wyłącznie polityką i procedurą**: żaden klucz nie został wygenerowany. Pakiet nie jest instalowany na żadnym rzeczywistym hoście; instalacja w kontenerach jednorazowych na runnerze CI to nie VM (sekcja 9).

## Kontekst

docs/05 mówi o „zweryfikowanym pakiecie z release”, a docs/19 o „podpisanym pakiecie deb/rpm lub sprawdzonym installerze/manifeście, checksum, SBOM, provenance”, kluczach wydania odrębnych od CA i command signera, reproducible build i weryfikacji podpisu i arch przed modyfikacją. docs/05 zostawia „ostateczny layout w ADR dystrybucji”. Instalator (NEXT-025) musi mieć co zweryfikować, zanim cokolwiek zmieni. Agent jest statyczną binarką Go bez cgo, bez `os/exec`, nie-root (NEXT-016).

## Decyzja

### 1. Format artefaktu: deb i rpm z jednego źródła, plus podpisany manifest

| Element | Decyzja |
| --- | --- |
| Pakiety | `.deb` (Ubuntu/Debian) i `.rpm` (Oracle Linux/RHEL) z **jednego opisu układu** (`internal/release/layout.go`: ścieżki, tryby, właściciele, skryptlety, metadane). **deb:** mały, zrecenzowany, powtarzalny zapis w Go (`sakuraops-release deb`: `archive/tar`, `compress/gzip`, kontener `ar` w kilkudziesięciu liniach). `dpkg-deb --root-owner-group` nie nadaje się, bo wymusza właściciela root:root, a układ wymaga nazw `sakuraops-agent` (`/var/lib/sakuraops-agent`, grupa `/etc/sakuraops`), których konta nie istnieje na maszynie budującej. **rpm:** natywny `rpmbuild` z wygenerowanego speca (`sakuraops-release rpmspec`; `%attr` po nazwach, bez konta na builderze), instalowany na runnerze CI (`apt-get install rpm`). Skrypt budujący startuje kompilator i `rpmbuild`; kod Go nie uruchamia procesów. **nfpm usunięty** (wcześniej przypięty v2.49.0): jego zależność `github.com/blakesmith/ar` ma GHSA-8r27-mm5g-38ww bez poprawki; właściciel wykluczył wyjątek bezpieczeństwa i osłabienie Dependency review. Żadne narzędzie pakujące firm trzecich nie jest już w grafie zależności. |
| Architektury | `amd64` (lab, P0) i `arm64` (budowane, **oznaczone `build-only-untested`**: weryfikator odrzuca manifest, który dla arm64 deklaruje cokolwiek więcej; zgodnie z docs/16 arm64 dopiero po osobnym teście). |
| Manifest | `manifest.json`: kanoniczny JSON (zwarty, kolejność pól jak w strukturze, bez HTML-escape, bez końcowego newline), pola: `schema`, `product`, `version`, `source_date_epoch`, `commit`, `go_version`, `key_id`, `artefacts[]` (`file`, `format`, `os_family`, `arch`, `size`, `sha256`, `min_protocol`, `maturity`). Artefakty posortowane po nazwie; para format/arch jednoznaczna. |
| Co nie jest dostarczane | Tarball, skrypt instalacyjny pobierany z sieci, repozytorium APT/DNF, sygnatury PGP pakietów. Powody w „Rozważone alternatywy”. Instalator NEXT-025 pobiera plik z panelu, weryfikuje manifest i dopiero wtedy wywołuje `dpkg`/`rpm` na zweryfikowanej ścieżce. |

Uzasadnienie względem docs/05 i docs/19: deb/rpm daje własność plików, konto, jednostkę i odinstalowanie rozumiane przez menedżer pakietów; jedno źródło (`deployment/package/agent`) i jeden manifest dla obu rodzin; instalator weryfikuje podpis i arch przed modyfikacją (docs/19).

### 2. Schemat podpisu: Ed25519 detached nad surowymi bajtami manifestu

- `manifest.json.sig` = 64 surowe bajty podpisu Ed25519 (RFC 8032, bez prehash, bez kontekstu) nad **dokładnymi bajtami** `manifest.json`. Brak koperty, brak dopisywanego prefiksu: te same bajty weryfikuje `openssl pkeyutl -verify -rawin` i weryfikator Go. Separacja domen wynika z `schema` na początku podpisywanych bajtów i z odrębnego klucza (nie istnieje klucz, który podpisuje i wydania, i polecenia).
- Klucze: prywatny PKCS#8 PEM, publiczny SPKI PEM (formaty czytane przez `openssl pkey`). `key_id` = `rel-ed25519:` + pierwsze 16 bajtów SHA-256 surowego klucza w hex; prefiks `rel-` odróżnia go od `ed25519:` command signera.
- Weryfikacja (`sakuraops-release verify`) w kolejności: (1) długość podpisu = 64; (2) podpis z **przypiętym** kluczem **przed** jakimkolwiek parsowaniem manifestu; (3) ścisłe dekodowanie: nieznane pola, powtórzone klucze, inna wielkość liter, białe znaki, brakujące pola, każda różnica względem postaci kanonicznej, rozmiar ≤ 64 KiB; (4) `key_id` w manifeście = przypięty klucz; (5) wersja >= wymagane minimum; (6) wymagana arch; (7) rozmiar i SHA-256 każdego pliku (plik regularny, bez symlinku, rozmiar ograniczony do zadeklarowanego, ≤ 256 MiB); (8) odmowa dla `.deb`/`.rpm` w katalogu, którego manifest nie wymienia.
- **Minimalna wersja OpenSSL: 3.0** dla `pkeyutl -verify -rawin` z Ed25519. Zmierzone w jobie CI `Package` (run dla PR #100): kontener `ubuntu:24.04` z OpenSSL 3.0.13 weryfikuje podpis i odrzuca zmieniony manifest. **Oracle Linux 8 ma OpenSSL 1.1.1k: nie ma `-rawin`** (zmierzone: polecenie nie weryfikuje poprawnego podpisu), więc tam ścieżką weryfikacji jest **statyczny weryfikator Go** (`sakuraops-release verify`), a nie `openssl`. Test w CI zakłada to wprost i padnie, jeśli kiedyś zadziała, żeby poprawić dokument. To pomiar w kontenerze, nie na VM.
- Wspólne bajty: golden fixture `internal/release/testdata/manifest.golden.json` (+ `.sig`) przypina postać kanoniczną i podpis (Ed25519 jest deterministyczny); zmiana któregokolwiek bajtu wymaga świadomej decyzji, bo zmienia każdy zainstalowany weryfikator.

### 3. Bootstrap zaufania

Klucz publiczny wydania **nie pochodzi z pobranego katalogu** (tam leży tylko manifest i podpis). Źródła: (a) panel/hub (konfiguracja kontrolera, pokazana przy tworzeniu zaproszenia, razem z odciskiem `key_id`), (b) niezależny kanał (dokumentacja projektu i strona, którą operator porównuje z odciskiem w panelu). Weryfikator dostaje klucz jako plik podany jawnie (`-public-key`) i minimum wersji jako **wymagany** argument (`0.0.0-0` oznacza „dowolna” i trzeba je wpisać). Sam weryfikator: statyczna binarka budowana z tego samego źródła, reprodukowalnie; jej dystrybucja (z panelu) i weryfikacja digestu poza pasmem to zadanie NEXT-025. Weryfikacja i instalacja muszą działać na tej samej kopii: `Verify` zwraca ścieżki, więc między sprawdzeniem a użyciem istnieje okno (TOCTOU) dla lokalnego użytkownika z prawem zapisu do katalogu. **Wymaganie dla instalatora (NEXT-025):** skopiować pobrane pliki do katalogu root:root 0700 (nowy, `mktemp -d`), zweryfikować w tej kopii i instalować `dpkg`/`rpm` z tej samej kopii; nigdy ze ścieżki zapisywalnej dla innych. Ryzyko, którego ten ADR nie usuwa: operator, który zaufa kluczowi z tego samego, skompromitowanego kanału, co pakiet.

### 4. Anti-downgrade

1. Weryfikator odmawia wersji < `-min-version` (SemVer 2.0 bez build metadata; prerelease < release; `ErrDowngrade`). Instalator podaje **zainstalowaną** wersję (lub próg z panelu) jako minimum.
2. Stary, **poprawnie podpisany** manifest nie przejdzie pod nowym minimum: to jest właściwy mechanizm przeciw podstawieniu starego wydania.
3. Menedżery pakietów dostają wersje porównywalne: deb `0.2.0~alpha.1-1`, rpm z równoważną relacją prerelease.
4. **Nie rozwiązane w v1 (jawne ograniczenie):** atak „freeze” (serwowanie starego, ale >= minimum manifestu zamiast nowszej poprawki) i brak unieważniania. Propozycja na później: pole `valid_until` lub monotoniczny `sequence` w manifeście i próg z panelu; wymaga zmiany `schema` (v2), więc osobnej decyzji.

### 5. Klucze wydania: klucz LAB offline, produkcja osobno

Żaden klucz nie istnieje ani nie został wygenerowany. Decyzja właściciela (2026-12-02, #30): **osobny klucz wydania wyłącznie LAB**, przechowywany offline przez właściciela; nigdy w repozytorium, CI, panelu, wdrożonym hubie ani w logach. **CI używa wyłącznie kluczy efemerycznych** (generowanych w jobie i usuwanych; sprawdzone w kodzie i workflow: brak sekretu i brak klucza długowiecznego w `.github/workflows`, `scripts/package-ci.sh`, testach). Procedura właściciela krok po kroku: [release.md](../dev/release.md), sekcja „LAB release key”. Rozdział zaufania: klucz LAB jest zaufany **wyłącznie** przez hosty lab (jego odcisk `key_id` jest przypięty tylko tam); hosty produkcyjne przypinają inny klucz z ceremonii z [ADR-0005](0005-release-key-ceremony.md), więc paczka podpisana kluczem LAB nie przejdzie weryfikacji produkcyjnej i odwrotnie. Poniżej plan ogólny, wspólny dla obu kluczy.

- **Odrębność:** klucz wydania ≠ klucz CA agentów (ADR-0003) ≠ klucz command signera (docs/dev/signing.md): inny algorytm lub co najmniej inny klucz, inny proces, inny użytkownik systemu, inna ceremonia, inna rotacja. Nie ma kodu, który użyłby jednego klucza do dwóch celów (inne `key_id`, inny prefiks, inny format).
- **Generacja i przechowywanie:** ceremonia offline z dwiema osobami i protokołem; klucz na nośniku offline lub tokenie sprzętowym; kopia zapasowa szyfrowana, w drugiej lokalizacji. Nigdy w repozytorium, sekretach CI, obrazie, logu ani na runnerze.
- **Podpisywanie:** budowa na CI jest bez klucza (daje katalog niepodpisany z digestami); podpisuje człowiek offline po porównaniu digestów z niezależną, reprodukowalną przebudową (drugi builder), po ręcznej akceptacji wydania (docs/19: protected release/manual approval). CI nigdy nie dostaje klucza i nic nie publikuje.
- **Rotacja:** nowy klucz jest dodawany do zestawu przypiętych kluczy (panel) przed pierwszym użyciem, z nakładką obu kluczy; zestaw zmienia się komunikatem podpisanym poprzednim kluczem lub ręcznie (docs/05, rotacja kluczy kontrolera). `key_id` w manifeście wskazuje klucz.
- **Kompromitacja:** kolejność ma znaczenie. (1) **Najpierw** usunąć lub odpiąć stary klucz na każdym hoście i w panelu (przypięty klucz decyduje o zaufaniu; zmiana `key_id` w manifeście niczego nie chroni, a podpisany skradzionym kluczem manifest 999.0.0 przejdzie weryfikację dopóki klucz jest przypięty). (2) Dopiero potem ogłosić nowy `key_id` niezależnym kanałem i przypiąć nowy klucz. **Podniesienie minimum wersji nie jest odwołaniem klucza**: napastnik podpisze wyższą wersję, a zainstalowana staje się progiem, który zablokuje prawowite wydania. (3) **Host zatruty wysoką wersją:** jego próg (zainstalowana wersja) jest za wysoki dla prawowitych wydań. Instalator uruchamia się wtedy świadomie z `-min-version 0.0.0-0` na pakiecie podpisanym nowym kluczem i z flagą obniżenia menedżera pakietów (`dpkg -i --force-downgrade`, `rpm -U --oldpackage`), a kod napastnika działał jako root przy instalacji, więc host traktuje się jako skompromitowany: usunąć pakiet, wyczyścić `/var/lib/sakuraops-agent`, de-enroll i ponowny enrollment (docs/05). Koszt braku PKI jest jawny.

### 6. Układ plików

| Ścieżka | Właściciel i tryb | Uwagi |
| --- | --- | --- |
| `/usr/lib/sakuraops/agent/sakuraops-agent` | root:root 0755 | statyczna binarka; agent nie ma uprawnień do jej zmiany (docs/05) |
| `/usr/lib/systemd/system/sakuraops-agent.service` | root:root 0644 | utwardzona jednostka (pkt 8); nie włączona, nie uruchomiona |
| `/usr/lib/sysusers.d/sakuraops-agent.conf` | root:root 0644 | deklaratywny bliźniak konta; test utrzymuje zgodność ze skryptem |
| `/etc/sakuraops/` | root:sakuraops-agent 0750 | |
| `/etc/sakuraops/agent.json` | root:sakuraops-agent 0640, **conffile (noreplace)** | **JSON, nie TOML**: to istniejący format `internal/agent/config` (docs/dev/agent.md); drugi format byłby błędem. Bez tokenu i sekretu. |
| `/var/lib/sakuraops-agent/` | sakuraops-agent:sakuraops-agent 0700 | katalog stanu (klucz, dziennik); dokładnie to, czego wymaga agent |

`/var/lib/sakuraops-enroll` (stan instalatora, root-only, docs/05) **nie jest częścią pakietu**: należy do NEXT-025. **Brak tmpfiles.d:** katalog stanu jest własnością pakietu (tworzony z właścicielem i trybem 0700 przy rozpakowaniu) oraz `StateDirectory=`/`StateDirectoryMode=0700` w jednostce; drugi mechanizm tworzenia tego samego katalogu byłby źródłem rozjazdu.

`agent.json` w pakiecie jest **szkieletem** zgodnie z decyzją koordynatora (issue #97): `allow` = dokładnie `agent.ping`, `agent.version`, `linux.facts` (v1), `host_id` = UUID zerowy, `trust_keys` = `[]`. Agent **odmawia** takiej konfiguracji (`trust_keys needs 1 to 8 entries`), dopóki instalator (NEXT-025) nie wpisze prawdziwego `host_id` (agent odrzuca UUID zerowy) i kluczy zaufania; samo `sakuraops-agent enroll` (NEXT-023) wymaga takiej wstępnie przygotowanej konfiguracji (docs/dev/enrollment.md) i dopisuje tylko `agent_id`, certyfikat i bramę. Nie da się go uruchomić „na pół”. Domyślna konfiguracja wbudowana w binarkę (tylko symulator) pozostaje bez zmian.

### 7. Konto systemowe

`sakuraops-agent` (UID systemowy < 1000, własna grupa), powłoka `/usr/sbin/nologin`, katalog domowy `/var/lib/sakuraops-agent` (nie tworzony przez useradd), zablokowane hasło, **bez sudo** (pakiet nie instaluje wpisów sudoers, konto nie należy do grup uprzywilejowanych; kontener-test to sprawdza). Skrypt `preinstall` tworzy konto tylko gdy go brak; **istniejące** konto powoduje odmowę instalacji bez zmian w systemie, jeśli ma UID 0 lub spoza 1..999, GID główny 0, jakąkolwiek grupę dodatkową (systemd stosuje je przez initgroups: `docker`, `sudo`, `wheel`, `adm` są równoważne rootowi) albo powłokę logowania; to samo dla istniejącej grupy `sakuraops-agent` o GID 0 (nie przejmujemy cudzych kont). Konto i stan **nie są usuwane** przy `remove`/`purge`: usunięcie tożsamości agenta jest jawnym krokiem de-enroll (docs/05), nie skutkiem ubocznym pakietu.

### 8. Skrypty maintainera i jednostka

- Skrypty: `preinstall` (konto), `postinstall` (komunikat; nic nie zmienia), `preremove` (przy usuwaniu, nie przy upgrade: `systemctl disable --now` gdy systemd działa). Minimalne, idempotentne, POSIX `sh`, ShellCheck czysty; **brak `curl`, `eval`, `set -x`, `sudo`; nic nie włącza ani nie uruchamia usługi** (robi to enrollment, NEXT-025); upgrade nie restartuje agenta. Brak `postrm`: nic, co kasuje stan lub konto.
- Jednostka: `User=Group=sakuraops-agent`, `NoNewPrivileges`, `ProtectSystem=strict` + `ReadWritePaths=/var/lib/sakuraops-agent`, `ProtectHome`, `PrivateTmp`, `PrivateDevices`, `ProtectKernel{Tunables,Modules,Logs}`, `ProtectControlGroups`, `ProtectHostname`, `ProtectProc=invisible`, `CapabilityBoundingSet=` i `AmbientCapabilities=` puste, `RestrictSUIDSGID`, `LockPersonality`, `MemoryDenyWriteExecute=true`, `RestrictRealtime`, `RestrictNamespaces`, `RemoveIPC`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`, `SystemCallFilter=@system-service` bez `@privileged @resources`, `StateDirectory=sakuraops-agent`, `StateDirectoryMode=0700`, `UMask=0077`, `LimitCORE=0`, `RestartPreventExitStatus=2 3`; brak gniazd nasłuchujących (agent tylko wychodzi, brak `.socket`).
- **Trzy zweryfikowane poprawki względem przykładu z NEXT-016** (przykład zostaje usunięty; szczegóły i dowody w release.md): (1) agent czyta stan zegara przez `adjtimex`, którego nie ma w `@system-service`, a `@privileged` zawiera `@clock`; przykład zabiłby agenta SIGSYS przy pierwszym sprawdzeniu zegara; jednostka dopuszcza `adjtimex` **po** listą zakazów (systemd stosuje linie po kolei); zmiana zegara nadal wymaga `CAP_SYS_TIME`, którego nie ma; (2) `ProtectClock=true` blokuje `adjtimex` w całości, więc go nie ustawiamy; (3) `ProcSubset=pid` ukrywa `/proc/uptime` i `/proc/sys/kernel/random/boot_id`, które czyta `linux.facts`, więc go nie ustawiamy. `MemoryDenyWriteExecute=true` jest zgodne z agentem Go: test uruchamia prawdziwą binarkę pod `PR_SET_MDWE` i `NoNewPrivileges` (po dowodzie, że ograniczenie działa).
- Nie dodajemy `SocketBindDeny=` ani `PrivateUsers=`: nie da się ich zweryfikować bez systemd na hoście (NOT RUN), a mogłyby zepsuć połączenia wychodzące.
- `systemd` 239 (Oracle Linux 8) ignoruje dyrektywy, których nie zna (m.in. `ProtectKernelLogs`, `ProtectProc`, `RestrictSUIDSGID`, `ProtectHostname`); jednostka na OL8 jest więc mniej utwardzona niż na Ubuntu 24.04 (systemd 255). **Niezmierzone na VM.**

### 9. SELinux

Nie wyłączamy i nie przełączamy w permissive; pakiet nie instaluje modułu polityki i nie wywołuje `semanage`/`restorecon`. Pliki dostają domyślne konteksty (`usr_t`/`lib_t` pod `/usr/lib`, `etc_t`, `var_lib_t`); oczekiwany efekt to uruchomienie jako `unconfined_service_t` (**oczekiwanie, niezweryfikowane**). Własny moduł polityki (`sakuraops_agent_t`, dostęp tylko do stanu, konfiguracji i wychodzącego TLS) jest **planowany** po powstaniu prawdziwej VM Oracle Linux w trybie enforcing. **Oracle Linux 8 enforcing: NOT RUN.** Kontener nie ma SELinux w trybie enforcing; jego wynik nie jest dowodem.

### 10. Powtarzalność

Build jest funkcją źródła, toolchainu Go, wersji `rpmbuild` i `SOURCE_DATE_EPOCH`: `-trimpath`, `-buildvcs=false`, `-buildid=`, `CGO_ENABLED=0`, `GOAMD64=v1`, stały czas dla wszystkich plików pakietu, stała kolejność, gzip bez nazwy i czasu; w specu `use_source_date_epoch_as_buildtime`, `clamp_mtime_to_source_date_epoch`, stały `_buildhost`, `HOME` pusty (bez `~/.rpmmacros`). Dwa buildy (inny katalog wyjściowy i TMPDIR) dają identyczne bajty obu formatów; sprawdza to test i `package-ci.sh` (budowa dwukrotna i porównanie sha256). Powtarzalność jest zmierzona na jednym toolchainie (Go z `go.mod`, `GOTOOLCHAIN=local`) i jednej wersji `rpmbuild` (ta z runnera ubuntu-24.04); na innym toolchainie lub innym `rpmbuild` digesty mogą być inne, co manifest zapisuje w `go_version`. Równoważność z poprzednim pakietem nfpm: lista plików, tryby, właściciele, skrypty, `conffiles` i `md5sums` deb identyczne (zmierzone na tym samym wejściu), nowe tylko pole `License: MIT`, wpis katalogu `./` i `Installed-Size` (+1 KiB).

## Rozważone alternatywy

| Alternatywa | Powód odrzucenia |
| --- | --- |
| Tarball z manifestem i własnym skryptem instalacyjnym | Własny instalator musiałby powtórzyć własność plików, konto, jednostkę i odinstalowanie; skrypt pobierany z sieci jest dokładnie tym, czego AGENTS.md zabrania. |
| Natywne podpisy pakietów (rpm PGP, dpkg-sig) | Dwa różne mechanizmy i łańcuchy zaufania, GnuPG jako zależność, brak wspólnej weryfikacji przed instalacją; deb nie ma standardowego podpisu pliku. |
| Repozytoria APT/DNF z podpisanymi metadanymi | Wymaga hostingu i publikacji (zabronione tu); to możliwa przyszła warstwa nad tym samym manifestem. |
| cosign/minisign/sigstore | Nowe narzędzie na hoście, brak w bazowych systemach, sigstore wymaga sieci i logu przejrzystości; Ed25519 + openssl/Go używa tego, co już jest. |
| ECDSA/RSA przez `openssl dgst` (działa na OpenSSL 1.1.1) | Rozwiązałoby OL8, ale to kolejny algorytm obok Ed25519 command signera; wybieramy jeden algorytm i statyczny weryfikator Go jako ścieżkę dla OpenSSL 1.1.1. |
| Podpisywanie koperty z prefiksem domeny (jak polecenia) | Uniemożliwia `openssl pkeyutl -verify -rawin` na tym samym pliku; domenę daje `schema` wewnątrz podpisanych bajtów. |
| nfpm (poprzedni wybór) | Zależność `blakesmith/ar` z GHSA-8r27-mm5g-38ww bez poprawki; brak wyjątku bezpieczeństwa (decyzja właściciela). Usunięty. |
| Własny zapis rpm w Go | Format rpm jest rozległy (nagłówki, tagi, cpio); natywny `rpmbuild` jest mniejszy, zrecenzowany przez dystrybucję i daje ten sam wynik. Własny zapis wybrano tylko dla deb (tar+ar są proste, a `dpkg-deb` nie zapisuje właścicieli po nazwie). |
| `dpkg-deb --root-owner-group --build` dla deb | Nie potrafi zapisać właściciela `sakuraops-agent` bez konta na maszynie budującej; zmieniałby też układ (chown w `postinst`), czyli inne metadane niż zaakceptowane. |

## Konsekwencje i ryzyka

- Operator, który zaufa złemu kluczowi publicznemu, zweryfikuje złośliwy pakiet: stąd bootstrap z dwóch kanałów (pkt 3). Podpis nie zastępuje dyscypliny kanału.
- Weryfikator Go musi być dostarczony na hosta niezależnie od pakietu (NEXT-025); bez niego na OL8 nie ma weryfikacji bazowymi narzędziami.
- Skrypt `preinstall` zakłada `useradd` i `getent` (pakiety `passwd`/`shadow-utils`, zadeklarowane jako zależności).
- Konto i stan zostają po usunięciu pakietu (celowo); sprzątanie wymaga de-enroll.
- Własny zapis deb to kod, który trzeba utrzymać; ograniczają go testy (czytnik niezależny od dpkg, `dpkg-deb` jako drugi czytnik, porównanie z manifestem zawartości, powtarzalność) i to, że czyta wyłącznie plik regularny z katalogu stage, bez symlinków.
- Powtarzalność rpm zależy od wersji `rpmbuild` (4.18 na ubuntu-24.04); zmiana runnera może zmienić digesty, co wykryje test powtarzalności, ale nie zachowanie.
- Licencja pakietów: **MIT** (decyzja właściciela, #30). Plik LICENSE (MIT) jest w repozytorium (commit e584536); zawiadomienia stron trzecich: issue #107.
- Testy w kontenerze nie dowodzą zachowania pod systemd, SELinux ani na prawdziwym hoście.

## Decyzje właściciela (2026-12-02, #30)

1. ADR-0004 **Accepted**: format dystrybucji, Ed25519 detached nad kanonicznym manifestem, anti-downgrade, układ plików, konto bez uprawnień, szkielet fail-closed, niezależny bootstrap zaufania.
2. Wyjątki detekcji licencji: tylko dwa wąskie, na dokładną wersję, z dowodem hasha. Wyjątek, który staje się zbędny, jest usuwany: po usunięciu nfpm oba (`mergo`, `nfpm`) zostały usunięte.
3. GHSA-8r27-mm5g-38ww: bez wyjątku bezpieczeństwa i bez osłabienia Dependency review; zależność usunięta (ten PR).
4. Licencja MIT dla oryginalnego kodu; metadane pakietu `MIT`; LICENSE w repozytorium (e584536; zawiadomienia stron trzecich: #107).
5. Klucz LAB offline u właściciela, CI tylko efemeryczne, ceremonia klucza produkcyjnego w [ADR-0005](0005-release-key-ceremony.md); żaden klucz ani wydanie jeszcze nie istnieją.
6. `Agent package` jako wymagany check ustawia koordynator po scaleniu; VM (Ubuntu 24.04, Oracle Linux 8 enforcing) na Proxmoxie właściciela zatwierdzone, ale bez dostępu: **NOT RUN**. Test w kontenerze nie jest dowodem VM.
