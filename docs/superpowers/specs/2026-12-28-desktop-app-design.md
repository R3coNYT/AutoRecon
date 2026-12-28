# AutoRecon Desktop : design

Date : 2026-12-28
Statut : validé le 2026-12-28, avec un moteur unique partagé entre le CLI et l'app

## 1. But

Proposer AutoRecon sous deux formes, à télécharger séparément :

- le **CLI**, qui garde son installation et son comportement actuels ;
- une **application** Windows et Linux qui offre les mêmes fonctions dans une vraie interface.

L'application est autonome : elle fonctionne sur une machine où le CLI n'a jamais été installé.

Le moteur n'est présent qu'une fois par machine. Le premier des deux qui est installé l'installe, le second le réutilise, et il n'est remplacé que s'il n'est pas à jour.

### Objectifs

- Tout ce que fait le menu du CLI est faisable dans l'app : scan, résultats, plugins, config.
- Un seul moteur pour les deux, installé une seule fois. Une correction dans `core/` profite au CLI et à l'app.
- L'app apporte ce que le terminal ne permet pas : progression par étape, arrêt propre, résultats lisibles.

### Hors périmètre de la v1

- macOS, ARM64, version mobile ou web.
- Plusieurs scans en même temps.
- Comptes, synchronisation, envoi de données vers un serveur AutoRecon.
- Mise à jour automatique : l'app signale une nouvelle version et ouvre la page de téléchargement.
- Refonte du moteur de scan ou des rapports PDF.

### Ce qui serait un échec

- Le CLI change de comportement ou casse après une mise à jour.
- Installer l'un réinstalle un moteur déjà à jour, ou efface des résultats, un `.env` ou des plugins ajoutés.
- Désinstaller l'un casse l'autre.
- Des processus nmap ou masscan continuent de tourner après un arrêt ou la fermeture de l'app.
- Une page web scannée peut exécuter du code dans l'app.
- L'app affiche « terminé, 0 résultat » alors que le scan a échoué.

## 2. Approches étudiées

| Approche | Pour | Contre |
|---|---|---|
| **Tauri (retenue)** | Interface légère, accès au système fermé par défaut, outils de compilation déjà présents sur la machine de dev | Moteur de rendu différent sous Windows (WebView2) et Linux (WebKitGTK), donc à tester sur les deux |
| Electron | Rendu identique partout | Plus lourd, durcissement à faire soi-même, refuse de tourner en root sans `--no-sandbox` |

| Installation | Pour | Contre |
|---|---|---|
| **Autonome, moteur partagé (retenue)** | Aucune dépendance au CLI, moteur jamais en double, installeur léger | Internet nécessaire au premier lancement si le moteur est absent |
| Autonome, moteur inclus dans l'app | Moteur disponible hors ligne | Moteur en double quand le CLI est installé |
| Compagnon du CLI | Très légère | Inutilisable sans le CLI |

Choix faits par l'utilisateur le 2026-12-28.

## 3. Architecture

```
┌─────────────────────────────┐
│ Interface (React/TypeScript)│  affiche, n'exécute rien
└──────────────┬──────────────┘
               │ commandes nommées + événements
┌──────────────┴──────────────┐
│ Coque Tauri (Rust)          │  lance et arrête le moteur, ouvre les fichiers
└──────────────┬──────────────┘
               │ un processus Python, messages JSON (1 par ligne)
┌──────────────┴──────────────┐
│ core/app_bridge.py          │  traduit les demandes en appels au moteur
│ core/ + plugins/            │  le moteur, partagé avec le CLI
└──────────────┬──────────────┘
               │
   nmap, masscan, httpx, nuclei, sqlmap…
```

### Emplacement du code

- `app/` : interface et coque Tauri. Nouveau dossier, ignoré par le CLI.
- `core/` : tout nouveau fichier Python partagé. Les scripts `update.sh` et `update.ps1` copient une liste fixe de fichiers à la racine, mais tout le dossier `core/` : un nouveau fichier Python placé à la racine ne serait pas mis à jour.

### Moteur partagé

Le moteur garde l'emplacement et l'organisation actuels du CLI :

- Windows : `C:\Tools\AutoRecon`
- Linux : `/opt/autorecon`, appartenant à l'utilisateur

On y trouve le code, l'environnement Python `autorecon_env`, le `.env` et `results/`. Le CLI et l'app partagent donc aussi la configuration et les résultats.

Un fichier `core/VERSION` donne la version du moteur. Un fichier `engine.json`, à la racine, indique quels programmes l'utilisent (`cli`, `app`).

**À l'installation du CLI ou au premier lancement de l'app :**

| Situation | Action |
|---|---|
| Aucun moteur | installation |
| Moteur à jour | réutilisation, rien n'est téléchargé |
| Moteur plus ancien, ou sans `core/VERSION` | mise à jour sur place |
| Moteur plus récent que l'app | conservé ; si l'app ne sait pas lui parler, elle demande sa propre mise à jour |
| Moteur incomplet (Python ou dépendances manquants) | réparation de la partie manquante |

**Règles de mise à jour :**

- Le `.env`, `results/`, `personalize_pdf/`, les plugins ajoutés et leurs résultats ne sont jamais effacés.
- Les dépendances Python ne sont réinstallées que si `requirements.txt` a changé.
- Un verrou empêche de mettre à jour pendant un scan, qu'il vienne du CLI ou de l'app.
- La nouvelle version est préparée à côté puis échangée. En cas d'échec, l'ancienne reste utilisable.
- L'app demande avant de mettre à jour un moteur existant.

**Désinstallation :** chaque programme retire son nom de `engine.json`. Le moteur reste tant que l'autre l'utilise, et les résultats ne sont jamais supprimés sans demande explicite.

**Sans Python ni git :** le CLI les exige aujourd'hui, pas l'app. Elle télécharge le moteur depuis la release GitHub, avec un Python complet et relogeable (python-build-standalone) si la machine n'en a pas de compatible. PyInstaller est écarté : le moteur lance Sublist3r avec `sys.executable`, ce qui relancerait l'app au lieu de Python dans un exécutable figé.

`install.ps1` et `AutoRecon.sh` doivent accepter un moteur installé par l'app : aujourd'hui ils font un `git clone`, qui échoue dans un dossier déjà rempli sans `.git`. Même adaptation pour `update.ps1` et `update.sh`.

## 4. Changements dans le moteur

Ils sont limités à ce dont l'app a besoin. Sans l'app, le CLI se comporte comme avant.

1. **Version et verrou.** Ajout de `core/VERSION`, et d'un verrou posé pendant un scan. Les chemins actuels ne changent pas.
2. **Événements.** Un module `core/events.py` reçoit des événements structurés. Sans abonné, il ne fait rien. `step_timer` y signale le début, la fin et l'échec de chaque étape ; le moteur y ajoute la fin d'analyse de chaque hôte.
3. **Préparation d'un scan.** La création du dossier cible et l'archivage ZIP du scan précédent sont aujourd'hui dans le menu du CLI (`handle_recon`). Ils passent dans une fonction de `core/` appelée par les deux.
4. **Rapport partiel.** `report.json` n'est écrit qu'à la fin. Il sera écrit après chaque hôte terminé, avec `"partial": true` tant que le scan n'est pas complet. Un arrêt conserve donc les hôtes déjà analysés.
5. **Fin sans résultat.** `run_audit` renvoie `None` si aucun hôte ne répond ou si la plage est invalide. L'app doit recevoir la raison et l'afficher.
6. **Plugins sans questions.** Les fonctions de ping et de mapping acceptent leurs paramètres directement. Les menus du CLI appellent ces mêmes fonctions.
7. **Lancement des outils Python.** Un outil trouvé sous forme de script (`sqlmap.py`) est lancé avec `sys.executable`. Aujourd'hui il est exécuté directement, ce qui échoue sous Windows quand la commande `sqlmap` installée par pip n'est pas disponible.

### Messages entre l'app et le moteur

Un processus Python par scan ou exécution de plugin. Demande JSON sur l'entrée standard, événements JSON sur la sortie standard, un par ligne :

| Événement | Contenu |
|---|---|
| `started` | cible, mode, dossier de sortie |
| `step` | hôte, nom de l'étape, état (`running`, `done`, `failed`), raison en cas d'échec |
| `log` | niveau, texte |
| `host_done` | hôte, ports ouverts, nombre de CVE, score de risque |
| `host_failed` | hôte, raison |
| `finished` | état (`completed`, `cancelled`, `failed`, `no_hosts`), raison, chemins des rapports |

Tous les messages après `started` portent `at`, le nombre de secondes depuis le début. Une seconde ligne d'entrée, `{"action": "stop"}`, arrête le scan ; fermer l'entrée standard l'arrête aussi. Si aucun hôte n'a pu être analysé, ou si nmap a échoué sur tous, l'état est `failed`.

La sortie standard est réservée à ces messages. Les `print`, barres de progression et couleurs du moteur sont redirigés vers les logs. Si le processus se termine sans `finished`, l'app affiche un échec avec les dernières lignes de log.

### Arrêt d'un scan

L'arrêt doit terminer **toute la descendance** du processus, pas seulement son groupe : masscan est lancé dans sa propre session sous Linux et survivrait à un arrêt par groupe. Le même nettoyage a lieu à la fermeture de l'app, après confirmation si un scan est en cours. Sous Windows, un Job Object garantit le nettoyage même si l'app plante.

## 5. Écrans

Interface en anglais, comme le CLI. Thème sombre avec l'accent rouge d'AutoRecon, et thème clair.

```
┌────────────┬──────────────────────────────────────────────┐
│ AutoRecon  │  10.0.0.12                Running 04:12 [Stop]│
│            │  client-a · Nmap: full                        │
│ ▸ New scan │ ┌──────────────────┬─────────────────────────┐│
│   Results  │ │ ✔ Masscan    41s │ [12:04:11] ▶ Nmap scan… ││
│   Plugins  │ │ ● Nmap     2m10s │ [12:04:12] …            ││
│   Settings │ │ ○ HTTPX          │                         ││
│   Tools  2 │ │ ○ Nuclei         │                         ││
│            │ └──────────────────┴─────────────────────────┘│
└────────────┴──────────────────────────────────────────────┘
```

**New scan.** Client existant ou nouveau, cible (IP, domaine ou CIDR), mode nmap (Auto, Full, Top 200, Custom). Le mode est prérempli depuis Settings ; le changer ici ne vaut que pour ce scan. Les options avancées reprennent les options de `main.py` (crawl, XSS, SQLi, captures, PDF…) avec les valeurs du menu CLI. Un message prévient si la cible a déjà des résultats : ils seront archivés, comme aujourd'hui.

**Scan en cours.** Étapes par hôte, logs filtrables, durée, bouton Stop. On peut naviguer dans l'app pendant le scan.

**Results.** Clients, puis cibles, puis un rapport par hôte :
- Overview : score de risque, ports, IP, technologies ;
- Vulnerabilities : CVE, nuclei, XSS, SQLi, secrets JS, CORS… ;
- Web : pages, en-têtes, cookies, TLS, captures ;
- Files : tous les fichiers produits, dont les archives.

Boutons : ouvrir le PDF, ouvrir le dossier, relancer le scan. Un rapport ancien ou incomplet s'affiche avec les données disponibles.

**Plugins.** Ping avec sortie en direct. Mapping : lancer, explorer, attacher la cartographie à un rapport PDF. Le mapping efface aujourd'hui l'ancien résultat de la même cible : l'app demande confirmation. Un plugin déclare son formulaire dans son `manifest.json` ; sans formulaire, il est affiché comme « CLI only ».

**Settings.** Mode nmap et arguments, clé Shodan, IA (activation, clé, modèle, langue), personnalisation du PDF. Les valeurs sont écrites dans le `.env` partagé : un réglage changé dans l'app vaut aussi pour le CLI, et inversement.

**Tools.** En tête, le moteur : version, emplacement, programmes qui l'utilisent, mise à jour disponible. Ensuite, chaque outil avec son état, sa version, les fonctions qui en dépendent, et un bouton Install ou des instructions. Un badge dans le menu signale les outils manquants.

## 6. Outils externes

| Outil | Windows | Linux |
|---|---|---|
| nmap (obligatoire) | télécharge et ouvre l'installeur officiel | paquet système, avec demande de mot de passe |
| masscan | téléchargé | paquet système, avec demande de mot de passe |
| httpx, nuclei | téléchargés | téléchargés |
| sqlmap, Sublist3r, arjun | téléchargés | téléchargés |
| gowitness, subfinder, gobuster, amass | téléchargés si un binaire officiel existe | idem |
| theHarvester, sslscan | instructions si non automatisable | paquet système ou instructions |
| Chromium (XSS DOM) | téléchargé via Playwright | idem |

- Au premier lancement, un assistant vérifie le moteur (réutilisé, à mettre à jour ou à installer), puis propose d'installer les outils qui manquent. Une connexion Internet est nécessaire à cette étape.
- Rien n'est installé sans clic. Un outil déjà présent sur la machine est réutilisé.
- Chaque téléchargement a une version fixée et une empreinte SHA-256 vérifiée avant usage.
- Ces outils ne sont pas inclus dans l'installeur, à cause de leurs licences de redistribution.
- Seul nmap bloque le lancement d'un scan. Sans les autres, les étapes concernées sont affichées comme ignorées, avec la raison.

## 7. Droits et sécurité

- L'app tourne en utilisateur normal. Si une opération demande plus de droits, l'app l'explique. Windows : bouton « Restart as administrator ». Linux : masscan reçoit les mêmes capacités réseau qu'avec l'installeur actuel.
- Tout ce qui vient d'une cible (titres, en-têtes, noms, logs) est affiché comme du texte, jamais comme du HTML.
- La politique de contenu interdit les scripts externes et en ligne. Les rapports HTML du mapping s'ouvrent dans le navigateur, pas dans l'app.
- L'interface ne peut appeler que des commandes nommées et validées côté Rust. Elle ne peut pas lancer une commande arbitraire.
- Les arguments nmap personnalisés sont passés en liste, sans shell, comme dans le CLI.
- L'ouverture de fichiers est limitée au dossier des résultats.
- Les clés API restent dans le `.env` local, lisible par le seul utilisateur, et n'apparaissent ni dans les logs ni dans les messages d'erreur.
- **Mode IA :** ChatGPT choisit des commandes qui s'exécutent sur la machine, et la cible scannée peut influencer ses réponses. L'app l'explique à l'activation, exige une confirmation, et affiche chaque commande pendant le scan.

## 8. Installation et publication

- **Windows x64 :** installeur `.exe`, par utilisateur, sans droits administrateur.
- **Linux x64 :** `.deb` et AppImage. Cibles : Ubuntu 22.04+, Debian 12+, Kali.
- **Moteur :** archive publiée avec chaque release, avec son empreinte SHA-256. L'installeur de l'app ne le contient pas.
- **Droits :** sous Linux, créer `/opt/autorecon` demande le mot de passe une fois, comme avec le CLI.
- **CI :** GitHub Actions teste et compile sur Windows et Ubuntu 22.04. Un tag `app-v*` crée une release GitHub en brouillon, publiée à la main.
- **README :** deux sections de téléchargement, CLI et application.
- L'installeur Windows n'est pas signé en v1 : SmartScreen affichera un avertissement. Un certificat payant pourra le supprimer plus tard.
- Le dépôt n'a pas de fichier de licence. À choisir par l'auteur avant la première release publique.

## 9. Tests

- **Python :** événements, rapport partiel, sortie standard limitée au JSON, préparation d'un scan. Les outils externes sont simulés.
- **CLI :** des tests fixent le comportement actuel avant toute modification du moteur.
- **Moteur partagé :** CLI puis app, app puis CLI, moteur ancien, plus récent, incomplet, mise à jour interrompue, désinstallation de l'un. À chaque fois, `.env`, résultats et plugins ajoutés sont intacts.
- **Rust :** arrêt de toute la descendance, moteur qui plante, validation des commandes et des chemins.
- **Interface :** rapports complets, partiels, anciens, et contenant du HTML hostile.
- **Bout en bout :** un vrai scan de `127.0.0.1` sur chaque système, avec une app installée depuis son paquet.

## 10. Étapes de réalisation

1. **Maquette :** les écrans avec de fausses données, à valider visuellement avant de continuer.
2. **Moteur :** version, verrou, événements, arrêt, rapport partiel, et tests du CLI.
3. **Scan et résultats :** la maquette branchée au vrai moteur.
4. **Plugins, Settings et Tools.**
5. **Paquets :** moteur partagé, installeurs de l'app, adaptation des scripts du CLI, CI, README.

Chaque étape laisse le CLI utilisable et peut faire l'objet de sa propre PR.

## 11. Choix faits par Claude, à corriger si besoin

- Interface en anglais, comme le CLI.
- React et TypeScript pour l'interface.
- Un seul scan à la fois.
- Configuration et résultats partagés avec le CLI, conséquence du moteur unique.
- Pas de mise à jour automatique en v1.
- Outils externes installés au premier lancement plutôt qu'inclus.

## 12. Laissé au développeur

Composants visuels, bibliothèque de graphiques éventuelle, noms des commandes internes, format exact du formulaire dans `manifest.json`, méthode de parcours des processus à arrêter.
