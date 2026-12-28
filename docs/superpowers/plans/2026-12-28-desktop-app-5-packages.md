# Desktop App, étape 5 : moteur partagé, paquets, CI. Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Installer l'app sur une machine vide, ou à côté du CLI, sans jamais avoir le moteur en double.

**Architecture:** `core/install.py` (bibliothèque standard seulement) prépare l'environnement Python et remplace le code. Le CLI et l'app l'utilisent tous les deux. La coque Rust ne fait que ce qui doit marcher sans Python : télécharger et vérifier l'archive du moteur, trouver ou télécharger un Python, puis lancer `core.install` depuis l'archive. Les scripts du CLI gardent git.

**Spec:** `docs/superpowers/specs/2026-12-28-desktop-app-design.md` (sections 3, 6, 7, 8, 9)

## Global Constraints

- `.env`, `results/`, `personalize_pdf/`, `bin/`, les plugins ajoutés et leurs résultats ne sont jamais modifiés par une mise à jour.
- Les paquets Python sont installés avant l'échange du code : s'ils échouent, l'ancien moteur reste utilisable.
- L'échange est journalisé dans `.update/`. Une coupure est annulée au lancement suivant de `core.install`.
- Paquets Python réinstallés seulement si `requirements.txt` a changé (empreinte dans `autorecon_env/.requirements`).
- Python accepté : 3.10 à 3.14. Sinon, python-build-standalone 3.14.11, SHA-256 fixé.
- L'adresse et l'empreinte de l'archive du moteur sont inscrites dans l'app à la compilation.
- `engine.json` : `{"programs": ["cli", "app"]}`. Un moteur sans ce fichier vient du CLI.
- `impacket` quitte `requirements.txt` : le moteur ne l'importe pas et Windows Defender le bloque. Le CLI l'installe à part (`requirements-optional.txt`), sans échouer s'il est refusé.
- La version du moteur ne redescend jamais. `core/VERSION` doit augmenter pour que l'app voie une mise à jour.

## Review Focus

- Mise à jour coupée au milieu de l'échange : l'ancien code revient, entier.
- Scan en cours dans le CLI pendant « Update engine » : refus clair, rien n'est touché.
- Dossier du moteur protégé en écriture : explication, et « Restart as administrator » sous Windows.
- Python de la machine désinstallé après coup : moteur signalé incomplet, réparable.
- Installation du CLI dans un moteur posé par l'app (pas de `.git`) : rien n'est réinstallé, réglages intacts.

---

- [x] **Task 1 : masscan.** Bouton Install sous Windows ; l'exécutable change de nom en sortant de l'archive.
- [x] **Task 2 : `core/install.py`.** `env(root, program)`, `apply(source, root, program)`, `register(root, program)`, commande `python -m core.install env|apply|idle|leave`. `app/scripts/build_engine.py` fabrique l'archive. Tests : table des situations de la spec.
- [x] **Task 3 : coque Rust.** `setup.rs` (téléchargement, Python, annulation), états `incomplete` plus fins, `writable`, redémarrage en administrateur, `--leave-engine` et `--remove-engine` pour le désinstalleur. Tests.
- [x] **Task 4 : interface.** Assistant du premier lancement, mise à jour et réparation dans Tools.
- [x] **Task 5 : scripts du CLI.** `install.ps1`, `update.ps1`, `AutoRecon.sh`, `update.sh` acceptent un moteur de l'app. Tests avec un dépôt git local.
- [x] **Task 6 : paquets et CI.** Installeur Windows, `.deb`, AppImage, workflow GitHub, brouillon de release sur un tag `app-v*`, README.
- [x] **Task 7 : vérification** dans la vraie fenêtre, puis installation et désinstallation de l'installeur Windows.

## Notes pour la suite

- **Jamais exécuté :** le workflow GitHub, donc tout Linux (`.deb`, AppImage, `pkexec`, masscan) et le téléchargement du Python autonome. Le workflow les vérifie, sauf `pkexec` et masscan.
- **« Restart as administrator »** : le bouton s'affiche au bon moment, mais la demande de Windows n'a pas été acceptée en test.
- **Avant la première release :** choisir une licence, fusionner dans `main`, puis pousser le tag `app-v0.1.0`. L'app ne peut pas installer le moteur tant que cette release n'est pas publiée.
- **`update.ps1` et `update.sh`** gardent `--upgrade` : l'utilisateur a demandé une mise à jour, les paquets Python suivent. Les scripts d'installation, eux, ne réinstallent rien.
- Les scripts vérifient qu'aucun scan ne tourne avant de commencer, mais ne tiennent pas le verrou pendant l'échange git.
