# Desktop App, étape 4 : Plugins, Settings, Tools. Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Les trois écrans restants utilisent le vrai moteur ; plus aucun écran « pas encore ».

**Architecture:** Les demandes courtes (réglages, listes) passent par `python -m core.app_api` : une demande JSON, une réponse JSON. Les tâches longues (ping, cartographie, installation d'un outil) passent par `core.app_bridge`, comme un scan, dans un second emplacement : une tâche peut tourner pendant un scan. L'interface en mode navigateur garde des données d'exemple.

**Spec:** `docs/superpowers/specs/2026-12-28-desktop-app-design.md` (sections 4 à 7)

## Global Constraints

- L'interface ne reçoit jamais une clé API enregistrée, seulement le fait qu'elle existe.
- Écrire le `.env` conserve les commentaires, l'ordre et les clés inconnues. Le CLI et l'app utilisent la même fonction.
- Rien ne s'installe sans clic. La source et la taille sont affichées avant.
- Un téléchargement a une version fixée et un SHA-256 vérifié avant extraction. Une empreinte fausse n'installe rien.
- Les outils installés par l'app vont dans `<moteur>/bin`, que le CLI trouve aussi.
- Refaire une cartographie efface la précédente : le moteur refuse sans `replace`.

## Review Focus

- Clé ou arguments contenant un retour à la ligne, `#` ou des guillemets : relus à l'identique, ou refusés.
- Plugin au manifeste cassé : signalé, sans masquer les autres.
- Nmap absent : le scan est bloqué avec une explication. Autre outil absent : étape annoncée comme ignorée.
- PDF ouvert dans un lecteur pendant l'ajout d'une carte : erreur claire, PDF intact.
- IA activée sans clé : le scan standard est annoncé, pas l'IA.

---

- [x] **Task 1 : moteur.** `core/settings.py`, `core/tools.py`, `core/app_api.py`, `core/app_jobs.py`, formulaire `app` dans `manifest.json`. Tests Python.
- [x] **Task 2 : coque Rust.** `query.rs`, second emplacement de tâche, commandes, choix d'image. Tests.
- [x] **Task 3 : interface.** Settings, Plugins, Tools, mode nmap par défaut, outils manquants dans New scan, avertissement IA.
- [x] **Task 4 : vérification** dans la vraie fenêtre, avec une copie du moteur.

## Notes pour la suite

- **masscan sous Windows** : instructions au lieu d'un bouton. Son projet ne publie pas d'empreinte ; il faut télécharger l'archive une fois pour la calculer.
- **Redémarrer en administrateur** : reporté à l'étape 5. Seul nmap demande ces droits, et son installateur les demande lui-même. Un dossier du moteur protégé en écriture donne une erreur.
- **`update.ps1` et `update.sh`** doivent conserver `bin/`, où l'app installe les outils.
- **arjun** est installé depuis ses sources : les versions et empreintes du paquet sont fixées, pas celles de l'outil de construction que pip récupère.
- **Non testé** : Linux, les vrais téléchargements (remplacés par un serveur local), le choix d'une image dans la fenêtre de Windows, un scan IA réel.
