# 16. Macierz kompatybilności Linux

Plan testowy, nie deklaracja wsparcia. Zarządzane hosty wyłącznie Linux z systemd; przeglądarka administratora niezależna od OS.

| Dystrybucja | Backend pakietów | Priorytet | Stan |
| --- | --- | --- | --- |
| Ubuntu 22.04 | APT/dpkg | P1 | do testu |
| Ubuntu 24.04 | APT/dpkg | P0 lab | do testu |
| Ubuntu 26.04 | APT/dpkg | P1 | do testu |
| Oracle Linux 8 | DNF/RPM | P0 lab | do testu |
| Oracle Linux 9 | DNF/RPM | P1 | do testu |
| Debian 12/13 | APT/dpkg | P2 | do testu |
| Rocky/Alma | DNF/RPM | później | poza pierwszym odbiorem |

P0 to dwie reprezentatywne rodziny w pierwszym laboratorium; P1 przed deklaracją wsparcia pozostałych wersji. amd64 pierwsze, arm64 po osobnym build/test; nie obiecywać wsparcia EOL ani architektury bez matrycy. Wersje OS i dostępność narzędzi zweryfikować podczas spike, nie zakładać zachowania na podstawie nazwy dystrybucji. OS detection przez bezpieczne parsowanie os-release, systemd capabilities, wersję menedżera i adapter; nie source pliku, nie fallback do losowej komendy.

## Wspólny kontrakt

Agent binary: dedykowany UID, systemd, ograniczone katalogi i uprawnienia, brak Python/Node i SSH do automatyzacji. D0 bez roota; helper opt-in osobno. APT/dpkg i DNF/RPM zwracają ujednolicone typowane pola, source/cache timestamp, security_classification known/unknown, adapter/version, status, error_code. D0 nie odświeża cache i nie uruchamia niejawnej sieci; gdy backend nie gwarantuje cache-only, odmowa z przyczyną. D1 refresh jawny. Kod DNF 100 może oznaczać aktualizacje, test adaptera normalizuje; nie klasyfikować security po nazwie. Brak advisory = unknown. Reboot indicator unknown jeśli brak wiarygodnej metody. Pakiety i zależności są typowane, brak shell/argv injection.

systemd: zatwierdzone unit IDs, mapowanie do lokalnych jednostek, odczyt statusu; restart/reload tylko po helper i pre/post health. Certyfikaty: wyłącznie zatwierdzone publiczne pliki, nie key. /proc/sysfs i statfs: jednostki i limity, brak env/proc cudzych danych. Docker profile nie wymaga docker.sock, nie używać członkostwa docker jako obejścia root. Jeśli brak bezpiecznego adaptera, funkcja niedostępna.

**NEXT-016:** agent odmawia uruchomienia jako root (brak override), wymaga katalogu stanu 0700 należącego do jego UID, bez symlinku; jednostka systemd z utwardzeniem jest teraz częścią pakietu (NEXT-024, poniżej). Test na VM: NOT RUN.

## Odbiór per system × arch × akcja

Fresh install, reinstall, upgrade/uninstall, cert rotation/revoke, heartbeat/reboot/reconnect, SELinux enforcing na Oracle, brak inbound listener i sudo dla D0, ścisły TLS, cache stale/missing, locale/encoding, pakiety locked, brak narzędzia, full disk, timeout, wynik unknown. Mutacje wyłącznie disposable snapshot VM po osobnym review, weryfikacja skutków i recovery. Build/release nie deklaruje wspieranej akcji bez wykonanych testów na danej kombinacji; publikować macierz PASS/FAIL/NOT RUN z SHA i datą.

**NEXT-022 (stan testów, bez deklaracji wsparcia):** adaptery `linux.facts` (os-release jako dane, `/proc`, `uname`), `agent.version` i `agent.ping` mają testy jednostkowe na fikcyjnych, realistycznych próbkach os-release (Ubuntu 24.04, Oracle Linux 8) i przypadkach błędnych, oraz test labu na maszynie, na której działa test (amd64, jedna dystrybucja). Macierz PASS/FAIL/NOT RUN: Ubuntu 22.04 NOT RUN, Ubuntu 24.04 NOT RUN (na VM), Ubuntu 26.04 NOT RUN, Oracle Linux 8 NOT RUN (na VM), Oracle Linux 9 NOT RUN, Debian 12/13 NOT RUN, arm64 NOT RUN, SELinux enforcing NOT RUN. Próbka z labu nie zastępuje testu na VM. Szczegóły: docs/dev/facts.md.

**NEXT-030 (stan testów, bez deklaracji wsparcia):** adapter `linux.resources` (`/proc/meminfo`, `loadavg`, `stat`, `cpuinfo`, `uptime`, `/proc/self/mountinfo` i `statfs` tylko dla lokalnych systemów plików z jawnej listy typów: ext2/3/4, xfs, btrfs, f2fs, zfs, jfs, vfat, exfat) ma testy jednostkowe na fikcyjnych drzewach `/proc` (odczyt pełny, częściowy, brakujące i błędne pliki, odmowa dostępu, ogromna tablica montowań, pseudo-systemy plików pominięte), test integracyjny z prawdziwym procesem agenta i test labu na maszynie testu (amd64, jedna dystrybucja; w kontenerze z rootem overlay odczyt dysków jest częściowy `no_local_filesystems`). Macierz PASS/FAIL/NOT RUN jak przy NEXT-022: wszystkie dystrybucje na VM, arm64 i SELinux enforcing NOT RUN; dodatkowo NOT RUN: prawdziwy btrfs (identyfikator montowania, nie `st_dev`), systemd 239 na Oracle Linux 8. Szczegóły: docs/dev/resources.md.

**NEXT-031/032 (stan testów, bez deklaracji wsparcia):** `linux.status` i `linux.updates.status` mają testy jednostkowe na fikcyjnych plikach (dpkg status, listy apt, reboot-required, cache dnf), test integracyjny z prawdziwym procesem agenta na maszynie testu. NOT RUN: prawdziwe Ubuntu 22.04/24.04 i Oracle Linux 8/9 na VM. Szczegóły: docs/dev/status.md.

**NEXT-025 (skrypt `sakuraops-enroll.sh`, stan testów, bez deklaracji wsparcia):** obsługuje wyłącznie Ubuntu 24.04 (deb) i Oracle Linux 8 (rpm) na amd64, inne kombinacje odmawia z kodem 3; testy na stubach i w kontenerach CI (rzeczywisty apt/dnf, weryfikator, agent `check`, `enroll` do zamkniętego endpointu, uninstall, purge). **NOT RUN: VM Ubuntu 24.04 i Oracle Linux 8, systemd, SELinux enforcing (restorecon na prawdziwych etykietach, domena usługi, AVC), udane enrollment skryptem.** Szczegóły: docs/dev/enroll-script.md.

**NEXT-024 (pakiet agenta, stan testów, bez deklaracji wsparcia; ADR-0004 Accepted, szczegóły docs/dev/release.md):** deb (własny zapis w Go) i rpm (natywny `rpmbuild` ze speca) z jednego opisu układu, bez nfpm, podpisany manifest (Ed25519), układ `/usr/lib/sakuraops/agent`, `/etc/sakuraops/agent.json` (root:sakuraops-agent 0640, szkielet z zerowym host_id i bez kluczy zaufania (agent go odrzuca do czasu provisioningu przez instalator)), `/var/lib/sakuraops-agent` (0700), konto `sakuraops-agent` (nologin, bez sudo), jednostka bez automatycznego włączenia. Zmierzone lokalnie (Ubuntu, amd64, kernel 7.0, systemd 259, OpenSSL 3.5): powtarzalny build, podpis i digesty weryfikowane przez weryfikator Go i `openssl`, inspekcja zawartości deb, `systemd-analyze verify` bez uwag, `systemd-analyze security --offline` 1.3-1.6, każdy syscall agenta (strace: 71) w filtrze jednostki, agent działa pod `MemoryDenyWriteExecute` i `NoNewPrivileges`; skrypty maintainera na stubach. Przykład jednostki z NEXT-016 miał trzy błędy (adjtimex poza `@system-service`, `ProtectClock`, `ProcSubset=pid`), usunięty. Instalacja deb/rpm w jednorazowych kontenerach `ubuntu:24.04` i `oraclelinux:8` jest w jobie CI `Package`: **lokalnie NOT RUN (brak docker); w CI przeszło (job `Agent package`, PR #100): instalacja, konto, tryby, reinstall, usunięcie, wrogie konto, deb na Ubuntu 24.04.5 i rpm na Oracle Linux 8.10 (rpm 4.14) z rpm zbudowanym przez rpmbuild 4.18; to kontenery, nie VM**. Macierz: Ubuntu 24.04 deb: kontener tylko w CI, VM NOT RUN; Oracle Linux 8 rpm: kontener tylko w CI, VM NOT RUN; Ubuntu 22.04/26.04, Debian 12/13, Oracle Linux 9, Rocky/Alma NOT RUN; arm64: zbudowany, nigdy uruchomiony (NOT RUN, oznaczony `build-only-untested`). **NOT RUN: uruchomienie jednostki pod prawdziwym systemd z utwardzeniem, SELinux enforcing (Oracle Linux), systemd 239 z Oracle Linux 8, rzeczywista VM, reboot.** Kontener nie jest VM: nie ma w nim systemd ani SELinux enforcing.
