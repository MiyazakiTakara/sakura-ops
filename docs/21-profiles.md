# 21. Grupy, profile i konfiguracja

> **Stan implementacji.** NEXT-013a (migracja 00007, `/api/v1/hosts`): host z aliasem, opisem, środowiskiem lab/prod, tagami, zero lub wieloma grupami, cyklem życia pending/suspended/retired i osobnymi rewizjami `metadata_rev`/`policy_rev`; zmiana środowiska i członkostwa wymaga reauth i podnosi `policy_rev`. **NEXT-013c (migracja 00009)**: wbudowany profil `linux-basic` v1 jako niezmienna opublikowana wersja (typowane niesekretne `defaults`, restrykcyjna `policy.max_risk = D0`, przypięte `tasks` slug+wersja+digest do istniejących TaskVersion D0: agent-ping, linux-facts, linux-resources, linux-updates-audit, agent-version), jawne przypięcie wersji profilu do hosta (`PUT /api/v1/hosts/{id}/profile`, `policy.manage` + reauth + `If-Match`, podbija `policy_rev`, audyt `host.profile_assign`), nowy host dostaje domyślnie najnowszą wersję `linux-basic`, `GET /api/v1/hosts/{id}/effective-config` (global default -> profil, ze źródłem każdego pola), tylko odczyt katalogu `GET /api/v1/profiles...`, filtr `exclude_retired`. Szczegóły: docs/dev/profiles.md. **Odroczone**: tworzenie i publikacja profili własnych (szkic, preview, publish, retire; akcje audytu `profile.publish`/`profile.retire` dojdą z tym etapem), host override, group defaults, sugerowane harmonogramy (nie ma ich do etapu 5), presety Web/Database/Docker (propozycje, nieaktywne), preview zmiany grupy, stan `active` i tożsamość agenta (enrollment). UI rejestru (lista, karta, akcje administratora, skr `hosts`/`host`) wdrożono w NEXT-013b (docs/dev/ux-shell.md). Poniższy opis profili poza zakresem wyżej pozostaje projektem.

Cel: po dołączeniu hosta administrator wybiera profil, a nie ręcznie kilkadziesiąt ustawień. To projekt, nie aktywne polityki.

## Model

Host ma immutable UUID, alias, opis, środowisko lab/prod, tagi, zero lub wiele grup organizacyjnych i dokładnie jeden wersjonowany profil bazowy (domyślnie Linux Basic). Grupa jest przede wszystkim filtrem i zakresem RBAC. Profil opisuje zadania, domyślne inputy, progi diagnostyki, sugerowane harmonogramy i ograniczenia. Środowisko jest osobną właściwością bezpieczeństwa; Production/Development to presety polityki środowiska, nie konkurencyjne profile techniczne. Nie zmieniamy środowiska przez wybór profilu. Agent ma oddzielny lokalny profil capabilities/privilege, diagnostic przy enrollment; centralny profil nie nadaje uprawnień root.

## Dziedziczenie

Konfiguracja niesekretna: global defaults -> profil bazowy -> jawny host override. Grupy w MVP nie nadpisują ustawień, co eliminuje kolejność przy wielu grupach. Jeżeli później potrzeba group defaults, tylko dla pól niesecurity i jawna kolejność/konflikt z preview (osobny ADR). Polityka bezpieczeństwa nie jest last-write-wins: efektywne dozwolone akcje to intersection globalnej polityki, środowiska, profilu, ograniczeń wszystkich grup, hosta, RBAC i lokalnych capabilities. Deny/revoke ma pierwszeństwo. Limity przyjmują najbardziej restrykcyjną wartość; obowiązkowe zgody pozostają; okno serwisowe jest przecięciem dopuszczonych okien. Konflikt lub brak wspólnego okna = blocked. Host override może zaostrzyć, nie poszerzyć uprawnień ani zmienić scope bez admin review. Zmiana grupy może zmienić visibility: preview, explicit approval admin, revision i audyt. Nie przypisuj scope automatycznie na podstawie tagu lub hostname.

## Presety

| Profil | Domyślne odczyty | Uwagi |
| --- | --- | --- |
| Linux Basic | ping, facts, resources, updates.audit, agent.version | MVP; tylko D0 po odbiorze |
| Web Server | Basic + services.status, certificates.audit | wymaga jawnego mapowania service/certificate IDs |
| Database Server | Basic + zatwierdzone usługi, dysk | brak DB credentials/query w MVP |
| Docker Host | Basic + przyszła bezpieczna diagnostyka | brak docker.sock, nie aktywować nieobsługiwanej akcji |
| Production policy | wyłącznie zatwierdzony odczyt, zmiany wyłączone domyślnie | explicit okna, druga osoba dla Z2, canary |
| Development policy | D0, lab-only testy | nie omija podpisów, RBAC ani lokalnej polityki |

Profile zawierają wyłącznie referencje do immutable TaskVersion Sakura Task v1; nie są innym formatem zadania. Sugerowane harmonogramy D0 np. codzienny audyt 07:00, ale nie są aktywowane samym przypisaniem profilu; user potwierdza grant i cele w etapie 5. Zmiany produkcyjne nigdy nie są automatycznie włączane. Profile nie zawierają sekretów, adresów produkcyjnych ani dowolnych skryptów.

## Wersje i UI

Profile(id, version, digest, typed defaults, restrictive policy, pinned task refs); immutable published version. Draft/preview/publish, przypisanie jawnej wersji, rollback konfiguracji jako nowa revision (nie przywracanie revoke). Host effective config pokazuje źródło pola i blokadę, różnice przed zapisaniem. Aktualizacja profilu nie nadpisuje przypisanej wersji bez zgody; nowy plan/approval po zmianie. Plan pin host IDs, profile version, policy revision, group membership digest, adapter/version i lokalne capabilities. Recheck przed wykonaniem. **Zaimplementowane (NEXT-015a):** plan przypina dla każdego celu id hosta, środowisko, stan, `policy_rev`, wersję i digest profilu (albo brak profilu), digest członkostwa w grupach (id grupy + jej revision) oraz — do czasu faktów hosta — pusty adapter; zmiana któregokolwiek pola to powód stale (`host_state_changed`, `host_policy_changed`, `profile_changed`, `membership_changed`). Zadanie z akcją rzeczywistą wymaga, by profil hosta przypinał dokładnie tę wersję zadania (slug, wersja, digest); zadanie symulatorowe działa tylko na hostach `lab` bez wymogu profilu (docs/14, „Plan”). Retired/suspended host nie może otrzymać zadań. Zmiana opisu/tagu bez wpływu na policy nie musi unieważniać planu; revision bezpieczeństwa oddzielna od metadata revision.

## Testy

Host w dwóch grupach z konfliktem ograniczeń, deny precedence, próba poszerzenia host override, środowisko prod -> lab bez zgody, zmiana członkostwa podczas planu, stara wersja profilu, brak adaptera, wygaśnięty grant, przypisanie profilu bez włączenia harmonogramu/SSH/root, profile publish/audit i widoczność scope. D0 na nowym hoście bez ręcznego YAML. W MVP Basic; rozszerzenia wraz z odbiorem działań.
