# Desktop App, étape 2 : moteur. Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Le moteur peut être piloté par l'app (événements, arrêt, rapport partiel, version et verrou) sans que le CLI change de comportement.

**Architecture:** `core/events.py` est un bus d'événements inactif sans abonné. `core/app_bridge.py` s'y abonne, lance `main.main()` comme le CLI et écrit une ligne JSON par événement. L'arrêt passe par l'entrée standard du même processus.

**Tech Stack:** Python 3.10+, pytest (dev), psutil (nouvelle dépendance, utilisée seulement par le bridge).

**Spec:** `docs/superpowers/specs/2026-12-28-desktop-app-design.md` (sections 3, 4 et 9)

## Global Constraints

- Sans abonné : mêmes logs, mêmes questions, mêmes fichiers finaux qu'avant.
- Tout nouveau fichier Python partagé va dans `core/`.
- La sortie standard du bridge ne contient que du JSON, même si un outil externe y écrit.
- Les clés API n'apparaissent pas dans les événements.
- Aucun test n'appelle Internet ni un vrai outil de scan.

## Review Focus

- Un outil externe qui écrit directement sur la sortie standard ne casse pas le flux JSON.
- L'app qui meurt (entrée standard fermée) arrête le scan et tous ses processus.
- Un arrêt entre deux étapes n'en laisse pas démarrer une nouvelle.
- nmap absent ou tous les hôtes en échec : `failed`, jamais « terminé, 0 résultat ».
- Une cible `..` ou commençant par `-` n'archive pas le dossier parent et n'est pas lue comme une option.

---

### Task 1: Figer le comportement du CLI

**Files:** Create `tests/conftest.py`, `tests/fakes.py`, `tests/test_cli.py`, `requirements-dev.txt`

- [x] Tests de `handle_recon` (archive, `target.txt`, arguments), `run_audit` (domaine, IP, CIDR vide, plage invalide, hôte en échec), `step_timer`, `setup_logging`, ping et mapping. Ils passent sur le code non modifié.

### Task 2: Événements, rapport partiel et raison de fin

**Files:** Create `core/events.py` ; Modify `core/utils_timer.py`, `core/orchestrator.py`, `core/logger.py`, `main.py` ; Test `tests/test_events.py`

**Produces:** `events.subscribe(fn | None)`, `events.active() -> bool`, `events.emit(type, **data)` ; `step_timer(text, host=None, step=None)` qui fournit un objet avec `fail(reason)` ; événements `step`, `host_done`, `host_failed`, `ended` ; `main()` renvoie les chemins de `run_audit`.

- [x] Tests, échec, implémentation, succès, commit.

### Task 3: Préparation d'un scan, plugins et sqlmap

**Files:** Create `core/scan_prep.py` ; Modify `AutoRecon.py`, `core/client_folder_select.py`, `core/sqli_scan.py`, `plugins/ping/ping.py`, `plugins/mapping/runner.py` ; Test `tests/test_scan_prep.py`, `tests/test_plugins.py`

**Produces:** `safe_name(text) -> str`, `prepare_output_dir(client_folder, target) -> Path` ; `ping(target, on_line)` ; `map_target(client_folder, target, plugin_base, default_gw=None) -> Path | None` ; `_sqlmap_cmd(path) -> list[str]`.

- [x] Tests, échec, implémentation, succès, commit.

### Task 4: Version et verrou

**Files:** Create `core/VERSION`, `core/engine.py` ; Modify `main.py`, `AutoRecon.py`, `.gitignore` ; Test `tests/test_engine.py`

**Produces:** `engine_version() -> str`, `scan_lock()`, `update_lock()` (gestionnaires de contexte), `EngineBusy`. Plusieurs scans CLI en parallèle restent possibles ; une mise à jour exclut les scans et inversement. Un verrou est libéré si son processus meurt.

- [x] Tests, échec, implémentation, succès, commit.

### Task 5: Bridge et arrêt

**Files:** Create `core/app_bridge.py`, `tests/fake_engine.py` ; Modify `requirements.txt` ; Test `tests/test_app_bridge.py`

**Produces:** `python -m core.app_bridge`, lancé depuis la racine du moteur. Première ligne d'entrée : la demande (`action: "scan"`, `client`, `target`, `nmapMode`, `nmapArgs`, `options`). Ensuite `{"action": "stop"}`, ou la fermeture de l'entrée, arrête le scan.

- [x] Tests, échec, implémentation, succès, commit.

### Task 6: Vérification réelle

- [x] Tous les tests, puis un vrai scan de `127.0.0.1` par le bridge, un arrêt pendant nmap et un scan par `main.py`.

**Fait le 2026-12-28 sous Windows.** Reste à vérifier : les mêmes tests sous Linux (pas de distribution sur la machine de dev), au plus tard avec la CI de l'étape 5.

**À reprendre à l'étape 3 :** `host_failed` et la raison d'un échec d'étape dans `scanState.ts` ; accepter un nom d'hôte sans point dans `validate.ts`, comme le moteur ; relire `report.json` après un court délai si Windows refuse de l'ouvrir pendant son remplacement.
