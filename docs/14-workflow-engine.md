# 14. Sakura Task v1: jednolity język zadań

Status: kontrakt + biblioteka Go `internal/task` (NEXT-014a): ścisły parser YAML/JSON, walidacja schema Draft 2020-12, walidacja semantyczna względem rejestru ActionContract, canonical JSON (RFC 8785) i digest SHA-256. NEXT-014b dodaje zapis zadań i niezmiennych TaskVersion (import → draft → validate → publish), ładowanie 18 builtin jako opublikowanych wersji przy starcie hubu i API katalogu (docs/dev/tasks.md, „Storage and publishing”). NEXT-014c dodaje UI: katalog, szczegóły wersji, edytor CodeMirror z walidacją po stronie serwera, szkice, publikację i podgląd formularza z inputów (bez wysyłania; docs/dev/ux-shell.md, „Task screens”). Nie ma jeszcze planów, workera, silnika wykonania ani działających adapterów; przestrzeń nazw builtin jest zarezerwowana: id zadania własnego nie może zaczynać się od `linux-`, `agent-`, `sakura-` ani `builtin-` (409 `slug_reserved`, CHECK w bazie), a każdy builtin musi mieć jedno z tych id (test); nic z tego, co przechodzi walidację lub jest opublikowane, nie jest wykonywalne (`availability.runnable=false`, powód `adapter_not_accepted`, dla każdej wersji z akcją bez zaakceptowanego adaptera; dziś tylko `sakura.simulator.echo`). Linux-only, Go + Svelte, bez Ansible. Wszystkie 18 planowanych zadań wbudowanych ma własny manifest w ../builtin/tasks/; wszystkie zadania użytkownika i wbudowane używają identycznego formatu, walidacji, planowania, kolejki, polityki, wykonania i historii. Nie tworzyć osobnych runnerów dla builtin.

## Format

YAML 1.2 w ścisłym podzbiorze JSON albo JSON, jeden dokument, apiVersion=sakuraops/v1, kind=Task. metadata: stabilny slug id, dodatnia wersja definicji, name, opcjonalne description. inputs: mapa typowanych parametrów (string, integer, boolean, string_list), label, opcjonalny default i enum dla skalarów; brak default oznacza wymagany parametr. Typ default/enum musi odpowiadać typowi input; string_list nie ma enum w v1. Bez sekretów w definicji. steps: sekwencja 1..32 kroków z unikalnym id, action ID i version kontraktu akcji, opcjonalnym with i when.

with: literal skalarny albo lista skalarów, lub referencja {input: nazwa}, {output: {step: id, field: nazwa}}. Nie ma interpolacji, eval, template execution, arbitralnych obiektów, zmiennych środowiskowych, pętli, DAG, include ani dowolnego shell. Referencje muszą prowadzić do wcześniejszych kroków i istniejących pól; walidacja zgodności typów. when: left referencja, op eq/ne/gt/gte/lt/lte, right skalar. Bez konwersji typów; porównania porządkowe tylko integer; eq/ne dla zgodnych skalarów. Null, brak danych, unknown i wynik pominiętego kroku nie są false/zero: nierozstrzygnięty warunek blokuje host, false daje skipped. Nie korzystać z outputu innego hosta.

Nie przyjmować hosts, risk, sudo, become, command, executable, adapter, credential, approval lub disable_validation z manifestu. Cele, zgody, ryzyko i okna wynikają z planu i rejestru, nie z dowolnej deklaracji.

## Jedna akcja, wiele adapterów

| Akcja                           | Ubuntu/Debian                     | Oracle Linux/RHEL                 |
| ------------------------------- | --------------------------------- | --------------------------------- |
| linux.facts                     | wspólny Linux                     | wspólny Linux                     |
| linux.resources                 | proc/sysfs/API                    | proc/sysfs/API                    |
| linux.packages.info             | APT/dpkg                          | DNF/RPM                           |
| linux.updates.audit             | adapter APT (cache)               | adapter DNF (cache)               |
| linux.updates.refresh           | adapter APT                       | adapter DNF                       |
| linux.updates.security/selected | zatwierdzony plan APT             | zatwierdzony plan DNF             |
| linux.services.*                | systemd                           | systemd                           |
| linux.certificates.audit        | odczyt dopuszczonych certyfikatów | odczyt dopuszczonych certyfikatów |

ActionContract jest zaufanym, wersjonowanym kontraktem dostarczanym z release (Go): ID, version, typed parameter/output schema, efekty, risk, role, capabilities, timeout i dozwolone adaptery. Adapter wybierany na podstawie zweryfikowanych faktów OS, menedżera pakietów, wersji i capabilities, lokalnie sprawdzany przez agenta. Nie wymuszać dowolnego adaptera, nie zgadywać systemu i nie stosować losowego fallback. Brak kompatybilnego adaptera = unsupported przed startem; brak klasyfikacji security = unknown, nie zero. Wspólny output zawiera znormalizowane pola, jednostki, observed_at, adapter_id/version, status, error_code i changed. Klasy i warunki zgodne z 04-task-catalog.md. Wersje i szczegółowe parametry adapterów w przyszłych kontraktach i testach.

## Walidacja

Parser ma limity wejścia (propozycja 64 KiB, głębokość 16, 32 kroki i inputy), UTF-8, jeden dokument, odrzucenie duplicate keys, aliases/anchors/merge, tagów niestandardowych, nie-string keys, floatów, NaN/Inf, timestamp coercion, niejawnych niestandardowych typów. JSON także odrzuca duplicate keys. Zwykłe stringi Unicode bez normalizacji zmieniającej wartości. Schema Draft 2020-12 sprawdza strukturę; Go sprawdza semantykę (unikalne ID, references, typy, akcje z rejestru, required params, constraints, enum, limits, brak sekretów). Nie pobierać zdalnych $ref. Błędy z path/line dla YAML, JSON pointer i czytelnym kodem. Nie uruchamiać części definicji po błędzie.

Normatywny model danych to JSON; canonicalizacja po ścisłym parsowaniu, ujednoliceniu opcjonalnych brakujących map i weryfikacji typu. Nie wstawiać defaultów niejawnie na różnych warstwach: binding inputów i defaultów odbywa się raz podczas tworzenia planu. Canonical JSON (np. RFC 8785 dla ograniczonych liczb po spike), SHA-256, nie hash tekstu YAML. Równoważny YAML/JSON ma ten sam digest definicji; wersja, kolejność kroków i wartości znaczą. Nie deklarować canonical Protobuf. Zdecydowane i zaimplementowane w NEXT-014a, patrz niżej.

## Implementacja parsera i walidatora (NEXT-014a)

Pakiet `internal/task`, bez I/O i bazy; opis dla deweloperów i tabela kodów błędów: [dev/tasks.md](dev/tasks.md). Wejście: `Compiler.Compile(bytes, FormatAuto|FormatYAML|FormatJSON)` zwraca `*Definition` (typowany model, canonical JSON, digest, agregowane ryzyko i capabilities) albo `*Error`; po jakimkolwiek błędzie nie powstaje żaden częściowy wynik.

Limity: 64 KiB wejścia, głębokość 16 (korzeń = 1), 32 kroki, 32 inputy, 128 elementów listy, string literału do 4096 znaków, liczby całkowite w przedziale +/-(2^53-1), do 20 zgłoszeń na odrzucony dokument. Format auto: pierwszy znak niebiały `{` = JSON, inaczej YAML.

Decyzje ścisłego parsera:

- JSON czytany własnym czytnikiem (encoding/json akceptuje duplikaty i zamienia pojedyncze surogaty). YAML czytany na poziomie `yaml.Node` (go.yaml.in/yaml/v4); model drzewa to wyłącznie null, bool, int64, string, lista, mapa o kluczach string.
- BOM na początku jest odrzucany (`bom_not_allowed`): definicja jest bajtowo dokładnymi danymi, a niewidoczny prefiks to zwykle wypadek edytora. Niepoprawny UTF-8, NUL i pojedyncze surogaty odrzucone. Stringi Unicode zachowane bajt w bajt, bez normalizacji NFC/NFD (różne postaci dają różny digest).
- Odrzucane: duplicate keys (YAML i JSON, także po dekodowaniu escape), aliasy, kotwice, merge `<<`, każdy jawny tag (`!foo`, `!!python/...`, także `!!str`), klucze nie-string, floaty (`1.0`, `1e3`), NaN/Inf, timestampy, liczby w innej postaci niż dziesiętna (`0x`, `0o`, `017`, `1_0`, `+1`, `-0`), integery poza zakresem.
- Niejednoznaczne skalary YAML (decyzja udokumentowana): zwykłe (niecytowane) `y`, `yes`, `n`, `no`, `on`, `off` w dowolnej wielkości liter, `True`/`NULL` itp. niebędące dokładnie `true`/`false`/`null`, `~`, pusta wartość oraz zapis typu `1:30` dają `ambiguous_scalar`. Nie są po cichu stringiem ani boolem; należy je ująć w cudzysłów. Dotyczy także kluczy (input o nazwie `y` trzeba zapisać `"y"`).
- Schema (`schemas/sakura-task-v1.schema.json`, osadzony przez pakiet `schemas`) kompilowana bez ładowania zdalnych zasobów. Schema NEXT-014a nie została zmieniona: `additionalProperties:false` odrzuca `hosts`, `risk`, `sudo`, `become`, `command`, `executable`, `adapter`, `credential`, `approval`, `disable_validation` na każdym poziomie, a Go nadaje im kod `forbidden_field`.
- Semantyka w Go: unikalne ID kroków, akcja i wersja w rejestrze, parametry (istnienie, wymagane, typ, enum, zakresy, długości), spójność default/enum inputu z jego typem i z kontraktem akcji, referencje `{input}` i `{output}` tylko do wcześniejszych kroków i istniejących pól o zgodnym typie, `when`: left referencja, porządkowe op tylko dla integer, eq/ne dla identycznych typów skalarnych, bez konwersji. Heurystyka sekretów jest celowo wąska (nazwy inputów z tokenem password/secret/token/key/credential oraz literały w znanych formatach: klucz prywatny PEM, JWT, Bearer, tokeny GitHub, AWS access key).
- Rejestr ActionContract jest wartością niemutowalną zwracaną przez konstruktor (bez stanu globalnego); `Lookup` zwraca kopie. Zawiera kontrakty dla wszystkich akcji z builtin/tasks i examples/tasks oraz testową akcję `sakura.simulator.echo` v1 (D0, tylko symulator). Klasy ryzyka z katalogu; gdy katalog podaje dwie (reboot.status D0/D1, services.reload Z1/Z2) rejestr trzyma wyższą. Opis akcji w rejestrze nie czyni jej wykonywalną: wykonanie wymaga późniejszych bramek (polityka, capability agenta, adapter, zgoda). Ryzyko i capabilities są agregowane z WSZYSTKICH kroków, także warunkowych.
- Canonical form: po walidacji brakujące `inputs` i `with` stają się `{}`; żadne defaulty nie są wstawiane. Serializacja RFC 8785 (JCS) w ograniczonym podzbiorze (obiekty, tablice, stringi, bezpieczne integery, bool, null) zaimplementowana lokalnie, klucze sortowane po jednostkach UTF-16, escaping minimalny. Digest = `sha256:` + hex SHA-256 bajtów canonical. Równoważny YAML i JSON mają ten sam digest (test na examples/tasks/system-health); kolejność kroków, wersja, ID, wartości i nazwa zmieniają digest. Złote digesty wszystkich 18 builtin i przykładów: `internal/task/testdata/digests.golden`.

Nie zrobione w NEXT-014a (NEXT-014b i dalej): zapis draftów, publikacja niezmiennej TaskVersion, API, UI/CodeMirror, kreator blokowy, import z Git, wiązanie inputów i plan, wykonanie.

## Wykonanie

Import -> draft -> validate -> publish immutable TaskVersion -> plan. Publikowanie nie uruchamia zadań. Plan wiąże digest definicji, wersje akcji/adapterów, frozen host IDs, inputy, politykę, okno i zatwierdzenia. Risk/efekty/capabilities agregowane konserwatywnie z całej sekwencji, także kroków warunkowych. Każdy host osobna sekwencja, kolejne kroki dopiero po wyniku poprzedniego, domyślnie stop on failure. Worker orkiestruje kroki; agent otrzymuje wyłącznie podpisaną typowaną akcję i lokalnie weryfikuje tożsamość, TTL, nonce, schema, politykę oraz adapter. Agent nie interpretuje YAML ani workflow. D0 nie-root, D1/Z1/Z2 tylko po odrębnym odbiorze i zgodzie; deklaracja nie uruchamia helpera.

Akcja zmieniająca: przed wykonaniem niezależny dokładny efekt plan (np. pakiety, wersje, zależności, usunięcia), freeze i approval; wynik wcześniejszego kroku nie może rozszerzyć zatwierdzonego zakresu. Jeśli effect plan nie jest możliwy przed zgodą, zatrzymaj i poproś o nowy preflight. Unknown po awarii blokuje dalsze zmiany; brak automatycznego retry mutacji lub obietnicy rollback. Reboot i agent upgrade oddzielne zadania, ich sekwencje wymagają odrębnej obsługi reconnect. Wyniki per host/krok, skipped/failed/unknown i zmiany czytelne w GUI i skr.

## Plan (NEXT-015a)

Plan to zamrożony zamiar, nie wykonanie. `POST /api/v1/plans` w jednej transakcji: sprawdza twórcę (`run.plan` i `host.read` na każdym celu), blokuje cele i wiersz zadania, wiąże inputy, zapisuje snapshot hostów, liczy digest i dopisuje audyt `plan.create`. Po zapisie plan się nie zmienia (tylko adnotacja anulowania); wygasa czasem (domyślnie 15 min, 1 min–24 h).

- **Wiązanie inputów (jedno miejsce, raz).** Wartości z żądania są wiązane z deklaracjami zadania (`task.Compiler.BindInputs`): nieznana nazwa odrzucona, brakujący input bez defaultu odrzucony, typ (string, integer w zakresie bezpiecznym, boolean, lista stringów), enum, heurystyka sekretów, limity (1024 znaki, 64 elementy), a następnie każdy parametr kroku z `{input: x}` jest sprawdzany względem ograniczeń ActionContract **z wartością związaną** (także kroki za `when`, konserwatywnie). Defaulty są nakładane tu i tylko tu: kanoniczny dokument zadania ich nie zawiera, a plan zapisuje kompletny, kanoniczny zbiór wartości z własnym digestem.
- **Ryzyko.** W MVP plan przyjmuje wyłącznie D0 (422 `risk_not_allowed`, CHECK na `plans.risk`). D1/Z1/Z2 potrzebują ścieżki approval, której nie ma.
- **Dostępność.** Każda akcja zadania musi mieć zaakceptowany adapter (`task.Availability`), inaczej 422 `action_unavailable` z nazwą akcji. Dziś jest nią tylko `sakura.simulator.echo`.
- **Cele.** Tylko jawne `host_ids` (selektor grupy nie jest zaimplementowany i nie jest po cichu ignorowany). Host musi być `active` (pending, suspended, retired odpadają: 422 `host_not_active`). Środowisko hosta jest zapisywane w snapshotcie; D0 na `prod` jest dozwolone (odczyt zatwierdzony polityką).
- **Reguła symulatora.** Zadanie z akcją `sakura.simulator.*` może wskazywać wyłącznie hosty `lab` (422 `simulator_lab_only`) i nie wymaga członkostwa w profilu (nie ma profilu lab, który by je przypinał). Zadanie z akcją rzeczywistą (nie-symulatorową) wymaga profilu hosta, który przypina dokładnie tę wersję zadania (slug, wersja, digest): bez profilu 422 `host_without_profile`, bez przypięcia 422 `task_not_in_profile`. Zadanie mieszane podlega obu regułom. Dziś żadna akcja rzeczywista nie ma adaptera, więc ścieżka członkostwa jest testowana przez wstrzyknięty w konstruktorze serwisu predykat dostępności (nie istnieje żadna flaga ani konfiguracja zewnętrzna).
- **Recheck.** Przed każdym użyciem plan jest porównywany z żywym stanem (docs/dev/plans.md): wygaśnięcie, anulowanie, wycofanie zadania, zmiana digestu zadania, dostępność akcji, utrata uprawnień przez twórcę, zmiana stanu/środowiska/polityki hosta, profilu i członkostwa. Każda zmiana to nowy plan, nigdy ciche „nadal ważny”.

## Wbudowane i własne

Wszystkie manifesty builtin/tasks/*.yaml ładowane z podpisanego release, indeks informacyjny, identyczny parser i wykonawca jak dla custom. Podstawowe zadania gotowe do użycia po odbiorze konkretnej akcji; pozostałe niewidoczne jako aktywne lub jednoznacznie oznaczone niedostępne. Wbudowane wersje nieedytowalne; Kopiuj jako własne tworzy draft z nowym ID, bez dziedziczenia zgody. Aktualizacja release dodaje nową wersję, nie zmienia starego planu i nie nadpisuje własnej kopii. Harmonogramy pinują wersję i wymagają review przy zmianie. Git opcjonalny, brak auto-execution po push. Katalog ma wspólne filtry, parametry i historię. GUI generuje formularz z inputów; CodeMirror YAML/JSON, walidacja z błędami; kreator blokowy zapisuje ten sam model, nie osobny format.

Rozróżniamy akcję (kod Go z adapterami) i zadanie (deklaratywna kompozycja). Nowa kompozycja nie wymaga aktualizacji agenta, o ile wszystkie kontrakty już obsługuje. Nowy typ akcji wymaga implementacji, review, testów i podpisanego release. Bez zdalnego pobierania dowolnego kodu.

## Przykłady i testy

- examples/tasks/system-health.yaml i .json to identyczna definicja: fakty, zasoby, audyt security.
- package-audit.yaml: input listy pakietów.
- conditional-audit.yaml: warunek na typowanym wyniku.
- builtin/tasks: wszystkie 18 pozycji katalogu, deklaracje projektowe.

CI: schema i semantyka wszystkich builtin i custom fixtures; równoważność YAML/JSON; błędne pole, duplicate keys, aliases, niestandardowe tagi, przepełnienie, rozmiar, brak parametru, zły typ, unknown action/version, forward ref, skipped output, risk escalation, plan tampering, replay, zmiana adaptera, revoked host, timeout/cancel i crash recovery. Testy VM na każdej zatwierdzonej wersji Ubuntu/Debian/Oracle Linux: identyczna definicja, wspólne wyniki z właściwym adapterem; unsupported i stale cache widoczne. Testy uprzywilejowanych operacji wyłącznie w lab po odrębnym review. GUI, skr i harmonogram ten sam API/plan. Nie oznaczać wsparcia systemu ani zadania bez testu. To kryteria przyszłego odbioru, nie wyniki już wykonane.
