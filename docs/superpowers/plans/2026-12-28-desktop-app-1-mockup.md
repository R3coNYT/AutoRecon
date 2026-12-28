# Desktop App, étape 1 : maquette. Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Une maquette cliquable de tous les écrans, avec de fausses données, à valider avant de brancher le moteur.

**Architecture:** L'interface React définitive, dans `app/`. Elle ne parle qu'à une source d'événements et de rapports ; ici cette source est simulée (`lib/mock.ts`, `lib/simulator.ts`). L'étape 3 remplace la source, pas les écrans.

**Tech Stack:** React, TypeScript, Vite, Vitest, lucide-react, Inter (police locale).

**Spec:** `docs/superpowers/specs/2026-12-28-desktop-app-design.md` (sections 4, 5 et 6)

## Global Constraints

- Interface en anglais. Thèmes sombre et clair.
- Aucun appel réseau, aucune police ou script distant.
- Tout contenu venant d'une cible est rendu comme du texte. `dangerouslySetInnerHTML` est interdit.
- Le niveau de risque est toujours écrit, jamais donné par la seule couleur.
- Fausses données : domaines `.example` et adresses de documentation (`203.0.113.0/24`).
- Fenêtre : 1200×760 par défaut, utilisable à 900×600.

## Review Focus

- Un rapport ancien ou partiel, avec des champs absents ou `null`, s'affiche sans erreur.
- Du HTML dans un titre de page ou une étape reste du texte.
- Un scan arrêté est montré comme arrêté, pas comme terminé, et les étapes en cours ne restent pas « running ».
- Un processus qui meurt sans `finished` donne un échec visible.
- Une cible invalide ou un argument nmap mal formé est refusé avec une explication.

---

### Task 1: Modèle de données et état d'un scan

**Files:** Create `app/src/lib/{types,scanState,validate,findings}.ts`, tests à côté.

**Interfaces, produces:**
- `EngineEvent` : `started | step | log | host_done | finished` (section 4 du design)
- `scanReducer(state: ScanState, event: EngineEvent): ScanState`
- `engineLost(state: ScanState): ScanState`
- `validateTarget(value: string): string | null`, `validateNmapArgs(value: string): string | null`
- `collectFindings(host: HostReport): Finding[]`, triés par gravité

- [x] Tests des cinq cas de Review Focus qui relèvent de la logique, vus en échec
- [x] Implémentation, tests au vert

### Task 2: Écrans

**Files:** Create `app/src/{App,main}.tsx`, `app/src/components/*`, `app/src/screens/{NewScan,LiveScan,Results,Report,Plugins,Settings,Tools}.tsx`, `app/src/styles/*.css`, `app/src/lib/{mock,simulator}.ts`

- [x] Test : HTML hostile affiché comme texte, rapport vide affiché
- [x] Écrans de la section 5, et les états du moteur partagé (réutilisé, ancien, absent) dans Tools
- [x] `npm test` et `npm run build` au vert

### Task 3: Vérification visuelle

- [x] Captures de chaque écran en 1200×760 et 900×600, thèmes sombre et clair
- [x] Correction en un lot, puis une seule nouvelle vérification
- [ ] Validation par l'utilisateur
