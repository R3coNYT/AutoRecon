# Desktop App, étape 3 : scan et résultats. Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Une vraie fenêtre Tauri qui lance, suit et arrête de vrais scans, et affiche les vrais résultats.

**Architecture:** `app/src-tauri/` lance `python -m core.app_bridge` et relaie ses événements. L'interface passe par `lib/backend.ts` : Tauri dans l'app, données d'exemple dans un navigateur (`npm run dev`). Plugins, Settings et Tools restent à brancher à l'étape 4 ; dans l'app ils le disent au lieu d'afficher de fausses données.

**Tech Stack:** Tauri 2, Rust, serde_json, windows-sys / libc ; React existant.

**Spec:** `docs/superpowers/specs/2026-12-28-desktop-app-design.md` (sections 3 à 7 et 9)

## Global Constraints

- L'interface n'appelle que : `engine_status`, `list_results`, `read_report`, `open_item`, `start_scan`, `watch_scan`, `stop_scan`, `quit`.
- Aucun chemin absolu ne vient de l'interface. Un élément est désigné par son chemin relatif dans `results/`.
- Seuls des types de fichiers inertes sont ouverts ; les autres sont montrés dans leur dossier.
- Le moteur par défaut est `C:\Tools\AutoRecon` ou `/opt/autorecon`. `AUTORECON_ENGINE` et `AUTORECON_PYTHON` n'existent qu'en compilation de développement, où le moteur par défaut est le dépôt.
- L'app ne modifie jamais un moteur installé à cette étape.

## Review Focus

- Moteur installé mais ancien : résultats lisibles, scan refusé avec une explication.
- Rapport illisible, ancien (`cvss.score`), sans client, ou scan IA sans `report.json` : listé, jamais masqué.
- `..`, chemin absolu ou lien symbolique dans un identifiant : refusé.
- Rechargement de l'interface pendant un scan : la progression est retrouvée.
- Le moteur plante en laissant un outil actif : échec affiché et outil tué.

---

- [x] **Task 1 : coque Rust.** `engine.rs` (état et version), `results.rs` (liste, lecture, ouverture), `process.rs` (arbre de processus), `scan.rs` (scan unique, historique, arrêt), `lib.rs` (commandes, fermeture). Tests unitaires, puis `tests/bridge.rs` avec le vrai bridge et de faux outils.
- [x] **Task 2 : interface.** `lib/backend.ts`, `useScan`, résultats, nouvelles catégories de failles, états du moteur, confirmation de fermeture.
- [x] **Task 3 : vérification.** App compilée pilotée par le port de débogage WebView2 : vrai scan de `127.0.0.1`, arrêt, fermeture pendant un scan, lecture des anciens résultats en lecture seule.

## Lancer l'app en développement

Une fois : `python -m venv autorecon_env`, puis `autorecon_env/Scripts/python -m pip install -r requirements-dev.txt` à la racine du dépôt. Ensuite, dans `app/` : `npm install`, puis `npx tauri dev`. `npm run dev` seul ouvre l'interface dans un navigateur, avec des données d'exemple.

Tests : `npm test` dans `app/`, `cargo test` dans `app/src-tauri/`, `python -m pytest` à la racine.

## Constats pour la suite

- **Étape 4 :** la liste des outils manquants (New scan, pastille de Tools) n'existe plus que dans les données d'exemple de `Tools.tsx`. Elle revient avec la vraie détection.
- **Étape 5 :** l'écran d'installation du moteur (`Setup.tsx`) ne fait qu'expliquer. Les étapes animées de la maquette sont dans l'historique git.
- **Étape 5 :** Windows Defender signale `impacket` et peut faire échouer `pip install -r requirements.txt`. Aucun code du moteur ne l'importe : à rendre facultatif avant d'écrire l'installateur.
- Linux n'a pas été testé. `process.rs` y a sa propre implémentation, à vérifier dans la CI.
