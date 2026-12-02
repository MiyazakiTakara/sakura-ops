# ADR-0005: Ceremonia klucza wydania (produkcja, offline)

- Status: **Accepted (polityka)**; **ceremonia nie została wykonana**. Żaden klucz wydania, produkcyjny ani LAB, nie istnieje; nie ma wydania, tagu ani publikacji. Akceptacja dotyczy zasad poniżej, nie istnienia klucza.
- Data: 2026-12-02
- Decydent: właściciel projektu (decyzja zapisana w issue #30, 2026-12-02)
- Zakres NEXT: NEXT-024 (#30, Gate 5c). Rozwija sekcję 5 [ADR-0004](0004-agent-distribution.md). Odrębne od [ADR-0003](0003-production-ca-and-agent-identity-recovery.md) (CA agentów) i od klucza podpisującego polecenia (docs/dev/signing.md).
- Szczegóły techniczne i procedura klucza LAB: [release.md](../dev/release.md); plan wydań: [19-release-plan.md](../19-release-plan.md); model zagrożeń: [20-threat-model.md](../20-threat-model.md).

## Kontekst

Pakiet agenta jest podpisywany Ed25519 nad kanonicznym manifestem (ADR-0004). Klucz, który to robi, jest najcenniejszym sekretem dystrybucji: kto go ma, może podać hostowi dowolny agent, który zostanie zainstalowany z uprawnieniami root przy instalacji. Właściciel ustalił: dla lab osobny klucz LAB offline, CI wyłącznie efemeryczne klucze, dla produkcji ceremonia offline opisana w tym ADR. Ten dokument jest polityką; nie wykonuje niczego.

## Decyzja

### 1. Dwa klucze, dwie strefy zaufania

| Klucz | Gdzie zaufany | Kto trzyma | Stan |
| --- | --- | --- | --- |
| **LAB** | wyłącznie hosty i panel/hub lab | właściciel, offline (procedura w release.md) | nie istnieje |
| **Produkcja** | wyłącznie hosty produkcyjne | właściciel i drugi powiernik (pkt 3), offline | nie istnieje; ceremonia niewykonana |

Klucze mają różne `key_id` (`rel-ed25519:` + odcisk), nie są podpisem krzyżowym jednego przez drugi i nie ma ścieżki „awansu” artefaktu z lab do produkcji przez ponowne podpisanie: wydanie produkcyjne jest budowane od nowa (reprodukowalnie, ADR-0004 sekcja 10) i podpisywane kluczem produkcyjnym po ceremonii. Hosty lab nie przypinają klucza produkcyjnego i odwrotnie, więc pakiet podpisany nie tym kluczem nie przejdzie weryfikacji (`key_id` w manifeście ≠ przypięty). Klucz wydania jest też odrębny od CA agentów (ADR-0003) i od klucza poleceń.

### 2. Zakazy bezwzględne

Żaden klucz wydania (LAB ani produkcyjny) nie występuje w repozytorium, sekretach CI, runnerze, obrazie, panelu, wdrożonym hubie, logu, issue, PR, zrzucie ekranu ani kopii zapasowej w chmurze. CI używa wyłącznie kluczy efemerycznych (generowanych w jobie, usuwanych przy wyjściu) i niczego nie publikuje. Plik klucza prywatnego ma tryb 0400/0600 i nigdy nie jest argumentem wiersza poleceń ani zmienną środowiska; narzędzie podpisujące odmawia klucza o złym trybie, właścicielu, typie lub rozmiarze (ADR-0004).

### 3. Ceremonia generowania klucza produkcyjnego (do wykonania po osobnej zgodzie właściciela)

Warunki wstępne: wersja narzędzia `sakuraops-release` zbudowana reprodukowalnie z zatwierdzonego commita, jej sha256 porównany z drugą, niezależną budową; plan ceremonii podpisany przez właściciela; zapis z przebiegu prowadzony na papierze.

1. **Uczestnicy:** właściciel (wykonawca) i drugi powiernik (świadek; trzymający drugą kopię). Brak sesji zdalnych.
2. **Środowisko:** komputer offline, bez sieci i radia, uruchomiony z czystego nośnika; OpenSSL >= 3.0; po zakończeniu wyczyszczony. Dwa zaszyfrowane nośniki wymienne (hasła osobne, nie zapisane na maszynie).
3. **Generacja:** `openssl genpkey -algorithm ed25519` z `umask 077`, na nośniku; klucz publiczny wyprowadzony `openssl pkey -pubout`.
4. **Odcisk:** `key_id` (`rel-ed25519:` + 32 znaki hex z SHA-256 surowego klucza publicznego) i pełny SHA-256 SPKI zapisane na papierze przez obu uczestników i podpisane; świadek niezależnie przelicza odcisk.
5. **Kopie:** zaszyfrowana kopia klucza prywatnego dla właściciela i dla powiernika, w dwóch osobnych miejscach fizycznych; test odtworzenia (podpis katalogu próbnego z kopii i weryfikacja kluczem publicznym) przed zamknięciem ceremonii.
6. **Publikacja klucza publicznego:** wyłącznie klucz publiczny i odcisk, dwoma niezależnymi kanałami (panel/konfiguracja kontrolera oraz dokumentacja projektu), po porównaniu odcisków przez obu uczestników. Hosty produkcyjne przypinają go przez kanał niezależny od pobrania pakietu (ADR-0004 sekcja 3).
7. **Protokół:** data, uczestnicy, wersja narzędzia i jej sha256, `key_id`, lokalizacje kopii (bez haseł), wynik testu odtworzenia; przechowywany osobno od klucza. Protokół (bez sekretów) może być dodany do repozytorium jako dowód wykonania; sam klucz nigdy.

### 4. Użycie klucza (podpisywanie wydania)

Podpisuje człowiek offline, po ręcznej akceptacji wydania (docs/19: protected release / manual approval), po porównaniu digestów niepodpisanego katalogu z niezależną przebudową na drugim builderze i po `sakuraops-release verify` oraz `openssl pkeyutl -verify -rawin` na tej samej maszynie. Na stronę sieciową wraca wyłącznie `manifest.json.sig`. Każde użycie jest odnotowane w dzienniku wydań (data, wersja, `key_id`, sha256 manifestu).

### 5. Rotacja, wygaśnięcie i kompromitacja

- **Rotacja planowa:** nowy klucz (nowa ceremonia) jest dodawany do zestawu przypiętych kluczy hostów przed pierwszym użyciem, z nakładką obu; stary jest usuwany po przejściu hostów.
- **Kompromitacja lub utrata:** (1) najpierw usunąć lub odpiąć stary klucz na każdym hoście i w panelu, zanim zrobi się cokolwiek innego (dopóki jest przypięty, napastnik podpisze np. 999.0.0 i ta wersja zostanie przyjęta); (2) potem ogłosić nowy `key_id` niezależnym kanałem i przypiąć nowy klucz z nowej ceremonii. **Podniesienie minimum wersji nie chroni**: napastnik podpisze wyższą wersję, a po jej instalacji staje się ona progiem, który zablokuje prawowite wydania. (3) Host zatruty wysoką wersją: świadomy powrót przez `-min-version 0.0.0-0` na pakiecie podpisanym nowym kluczem z obniżeniem w menedżerze pakietów (`dpkg -i --force-downgrade`, `rpm -U --oldpackage`); ponieważ kod napastnika działał jako root przy instalacji, host uznaje się za skompromitowany (usunięcie pakietu, wyczyszczenie stanu, de-enroll i ponowny enrollment). Ograniczenie „freeze” i brak unieważnień z ADR-0004 sekcja 4 pozostają.
- **Pierwsze wydanie produkcyjne** wymaga: wykonanej ceremonii, istniejących SBOM i provenance pakietów (docs/19), wyniku testów na prawdziwych VM (obecnie NOT RUN) i osobnej zgody właściciela. Żadne z tych nie jest spełnione.

## Rozważone alternatywy

| Alternatywa | Powód odrzucenia |
| --- | --- |
| Jeden klucz dla lab i produkcji | Kompromitacja lab (słabsze środowisko) kompromituje produkcję. |
| Klucz w sekretach CI / KMS chmury | Złamałoby zasadę „nigdy w CI” i wymagałoby chmury (AGENTS.md: zero obowiązkowej chmury). |
| Podpis w CI kluczem długowiecznym | Każdy z dostępem do workflow lub runnera mógłby podpisać dowolny pakiet. |
| Sigstore / podpis bezkluczowy | Wymaga sieci i logu przejrzystości; na hoście OL8 brak narzędzi (ADR-0004). |
| Jedna osoba bez świadka | Brak niezależnej kontroli odcisku i brak drugiej kopii. |

## Konsekwencje i ryzyka

- Do czasu ceremonii nie ma żadnego wydania; testy i CI dowodzą formatu, nie procesu wydania.
- Utrata wszystkich kopii klucza oznacza nowe wydanie pod nowym kluczem i ręczną wymianę przypiętych kluczy na hostach.
- Ceremonia zależy od dyscypliny ludzi; ADR jej nie wymusza technicznie poza odmową narzędzia dla złych plików kluczy.
- Klucz LAB nie daje żadnej gwarancji dla produkcji, co jest zamierzone.

## Kryteria akceptacji

1. Polityka zaakceptowana przez właściciela (2026-12-02, #30): spełnione.
2. Ceremonia: **niewykonana**; wymaga osobnej zgody i terminu właściciela.
3. Klucz LAB: procedura w release.md; **niewygenerowany**.
