# Rejestr ADR

Architecture Decision Records dla SakuraOps Next. Rejestr zawiera decyzje, nie plany pracy; roadmapa jest w [08-roadmap.md](../08-roadmap.md), zasady pracy w [18-development-rules.md](../18-development-rules.md).

| ADR | Tytuł | Status |
| --- | --- | --- |
| [0001](0001-agent-hub-linux-browser-only.md) | Własny agent i hub, Linux-only, browser-only | Accepted (2026-11-27) |
| [0002](0002-stack-go-svelte-postgres.md) | Stack Go + Svelte + PostgreSQL | Accepted (2026-11-27) |
| [0003](0003-production-ca-and-agent-identity-recovery.md) | Produkcyjne CA agentów, odzyskiwanie po zamrożeniu, interwał rekontroli revoke | Proposed (2026-11-30; polityka na przyszłość, produkcja niewłączona) |
| [0004](0004-agent-distribution.md) | Dystrybucja agenta, podpis wydań i układ plików na hoście | Accepted (właściciel 2026-12-02, #30; żaden klucz wydania nie istnieje) |
| [0005](0005-release-key-ceremony.md) | Ceremonia klucza wydania (produkcja, offline) | Accepted (polityka, 2026-12-02); ceremonia niewykonana |

## Proces

- Statusy: **Proposed** → **Accepted** → **Superseded**. Status Accepted nadaje wyłącznie właściciel; wykonawca ani reviewer AI nie akceptuje ADR.
- Zmiana przyjętej decyzji wymaga nowego ADR, który wskazuje zastępowany, oraz zgody właściciela (AGENTS.md). Stary ADR dostaje status Superseded i link do następcy, treść zostaje.
- Numeracja kolejna, plik `NNNN-krotki-tytul.md`. ADR zawiera: status i datę, kontekst, decyzję, rozważone alternatywy, konsekwencje i ryzyka, kryteria akceptacji. Szczegóły techniczne zostają w dokumentach 01–25; ADR na nie wskazuje, nie kopiuje.
- Żaden ADR, także Accepted, nie upoważnia sam w sobie do działania na infrastrukturze, produkcji, helperze ani SSH; to wymaga odrębnej zgody właściciela.
