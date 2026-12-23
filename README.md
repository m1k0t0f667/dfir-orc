<img src="assets/icon.svg" width="64" height="64" alt="">

# DFIR Lab

Plateforme web (Go + React, PostgreSQL, Docker) pour **générer des collecteurs forensiques** Velociraptor, DFIR-ORC et UAC et **analyser les artefacts** qu'ils produisent (Windows, Linux, macOS), sur les architectures **amd64 et arm64**.

Tout ce dont dépendent la collecte et la détection (binaires, règles, définitions de collecte) est géré comme des **sources versionnées mises à jour automatiquement** : une nouvelle règle Sigma, une nouvelle version de Hayabusa ou un nouvel artefact Velociraptor est pris en compte sans reconstruire l'image ni redémarrer.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/detections-sombre.png">
  <img src="docs/images/detections-clair.png" alt="Détections d'un dossier : les règles à gauche, groupées par sévérité, la preuve et le tri à droite">
</picture>

*Les détections d'un dossier, données fictives. L'interface suit le thème clair ou sombre du système.*

## Démarrage

```sh
cp .env.example .env        # définir POSTGRES_PASSWORD (et ADMIN_PASSWORD)
docker compose up -d --build
open http://localhost:8080  # compte admin / ADMIN_PASSWORD
```

Si `ADMIN_PASSWORD` est vide, un mot de passe aléatoire est affiché dans `docker compose logs app`.

L'image embarque un *seed* hors-ligne de toutes les sources (outils + règles) : la plateforme fonctionne au premier démarrage même sans accès Internet, puis se met à jour dès qu'elle en a un.

### Image multi-architecture

```sh
docker buildx create --use --name dfirlab
make push IMAGE=registry.example.com/dfirlab TAG=1.0   # linux/amd64 + linux/arm64
```

`GITHUB_TOKEN` (optionnel) est passé comme secret de build pour éviter les limites de l'API GitHub.

### Intégration continue

Le workflow [`.github/workflows/ci.yml`](.github/workflows/ci.yml) lance `go vet`, les tests Go (dont les tests d'intégration sur un PostgreSQL 18 jetable), la compilation du serveur MCP pour toutes les plateformes, le build du frontend et ses tests de bout en bout (`npm run e2e`, API simulée et données fictives). Il construit ensuite l'image pour linux/amd64 et linux/arm64 :

- sur une pull request ouverte depuis ce dépôt, l'image est construite sans *seed* et publiée sur `ghcr.io/m1k0t0f667/dfir-orc` sous les tags `pr-<numéro>` et `sha-…` (une pull request venant d'un fork est construite mais pas publiée) ;
- sur `main`, un tag `v*` ou un lancement manuel, l'image complète est publiée (tags `latest`, `main`, `sha-…`, et `1.2.3` / `1.2` pour un tag `v1.2.3`).

Déployer une image publiée, sans build local :

```sh
make deploy                  # latest (main)
make deploy TAG=pr-25        # la pull request n° 25
make deploy TAG=sha-8edd534  # un commit précis
```

La cible récupère l'image (`docker compose pull`) puis remplace le conteneur `app` ; les migrations s'appliquent au démarrage. Elle refuse de redémarrer tant que des jobs sont en attente ou en cours (`FORCE=1` pour passer outre). `PROJECT` (projet compose, `dfir-orc` par défaut) et `ENV_FILE` (`.env`) s'adaptent à une autre installation. Une image de pull request n'embarque pas le *seed* : elle convient à une instance dont le volume de données contient déjà les sources. Si le paquet GHCR est privé, faire d'abord `docker login ghcr.io` avec un jeton qui a le droit `read:packages`.

## Fonctionnalités

### Collecteurs

| Outil | Cibles | Génération |
|---|---|---|
| Velociraptor (offline collector) | Windows x64 / ARM64, Linux x64 / ARM64, macOS Intel / Apple Silicon | `velociraptor collector` ; pour Linux ARM64 (non supporté nativement par le générateur), la configuration est extraite puis réinjectée dans le binaire ARM64 officiel (`config repack`). |
| DFIR-ORC | Windows x86 / x64 (ARM64 via émulation x64) | Équivalent Go de `ToolEmbed` : la configuration (élaguée selon votre sélection), les fichiers GetThis/NTFSInfo…, l'archive 7z des outils Sysinternals et les règles YARA sont ajoutés comme ressources PE `BINARY`/`VALUES` dans la capsule officielle `DFIR-ORC.exe`. Fonctionne depuis Linux, sans Windows. |
| UAC (Unix-like Artifacts Collector) | Linux (y compris anciens ou minimaux), macOS, ESXi, AIX, Solaris, FreeBSD, NetBSD, OpenBSD, NetScaler ; toute architecture | Archive tar.gz contenant la version UAC active et un lanceur `collect.sh` qui applique le profil (`ir_triage`, `full`, `offline`…), le filtre de dates, le calcul d'empreintes et, si demandé, une sortie zip chiffrée. Seul un shell POSIX est requis sur la cible. En option, capture de la mémoire vive avec AVML (Linux x64). |

- Catalogue Velociraptor = artefacts intégrés au binaire **+** artefacts des sources activées (Artifact Exchange par défaut, vos dépôts en plus). Paramètres éditables, chiffrement par mot de passe de l'archive.
- Capture de la mémoire vive sous Windows x64 : point de départ « Mémoire vive (WinPmem) » (`Windows.Memory.Acquisition`, délai de collecte porté à 4 h). L'image `PhysicalMemory.dd` est analysée à l'import.
- Profils UAC lus depuis la version installée de la source `tclahr/uac`.
- Profil ORC lu depuis la source de configuration active (`DFIR-ORC/dfir-orc-config`) : archives et commandes sélectionnables ; les commandes dont l'outil manque sont retirées automatiquement.
- Option ORC « Serveur web IIS / Exchange / SharePoint » : ajoute à `GetThis_Additional` les pages et scripts des sites (`.aspx`, `.ashx`, `.asmx`… sous `inetpub`, Exchange `HttpProxy` et `ClientAccess`, SharePoint `LAYOUTS`), les fichiers ASP.NET compilés, l'historique de configuration IIS (`inetpub\history`), la configuration `inetsrv` et `machine.config`, les journaux HTTPERR et les traces de requêtes en échec.
- Journaux IIS (`u_ex*.log`, échantillon `IIS_log` de `GetThis_Default`) : sans limite de taille par défaut (la configuration ORC les plafonne à 1,5 Go), avec un intervalle de dates optionnel. ORC ne filtre pas par date : l'intervalle porte sur la date qu'IIS écrit dans le nom des fichiers (journées UTC).
- Chaque collecteur enregistre les versions embarquées ; il est signalé « outils mis à jour depuis » quand une source évolue, et se regénère en un clic.
- **Export des profils** : en JSON, pour une autre instance DFIR Lab (Bibliothèque > Profils > Importer). Le fichier transporte les certificats publics, les artefacts maison et les règles YARA utilisés, mais jamais de clé privée. Un certificat déjà présent est réutilisé (même empreinte), et un profil dont le nom est pris est renommé.
- **Export pour un serveur Velociraptor** (profil ou collecteur Velociraptor) : un ZIP qui contient `spec.yaml` (CLI `velociraptor collector`), `server.vql` (notebook : même collecteur via `Server.Utils.CreateCollector`, ou hunt équivalente), les artefacts non intégrés (`artifacts/`, `artifact-pack.zip`), le certificat public et un README.

### Analyse

Import d'une collecte (ZIP Velociraptor, chiffré ou non ; archives `ORC_*.7z` ; archive UAC `uac-*.tar.gz` ou `.zip`, seule ou dans un zip avec son journal d'acquisition ; ou toute archive d'EVTX ; ou une image mémoire seule : `.raw`, `.mem`, `.vmem`, LiME, vidage sur incident Windows, cœur ELF QEMU/virsh), extraction, identification de la machine, puis analyses en parallèle :

| Moteur | Entrée | Résultat |
|---|---|---|
| Timeline | résultats Velociraptor (JSONL/CSV), CSV DFIR-ORC (NTFSInfo, USNInfo…), bodyfile et empreintes des exécutables UAC | événements horodatés, filtrables et recherchables |
| Hayabusa | EVTX | détections Hayabusa + Sigma |
| Chainsaw | EVTX | détections Sigma (SigmaHQ) + règles Chainsaw |
| YARA | fichiers collectés | correspondances (signature-base + vos règles) |
| IOC | timeline et détections des autres moteurs | correspondances avec les indicateurs du dossier et les IOC globaux ; relancé automatiquement après chaque autre moteur et à chaque modification des IOC |
| Logs web | journaux Apache (2.2/2.4), nginx et PHP : access, ssl_access, ssl_request, error, ssl_error, rotations `.gz` ; journaux W3C d'IIS (`u_ex*.log`) et de HTTP.sys (HTTPERR), y compris sous leur nom GetThis ; configuration IIS (`applicationHost.config`, `web.config`, `machine.config`) | événements dans la timeline + détections Sigma : règles `webserver`/`apache`/`nginx` de SigmaHQ, règles plateforme (PHP2Shell, ToolShell, web shells IIS), règles Sigma maison et corrélations temporelles Sigma v2 ; points à vérifier dans la configuration IIS (module natif ou filtre ISAPI hors des emplacements attendus, module managé non Microsoft, extension statique exécutée, `machineKey` explicite, ViewState non protégé) |
| Mémoire | images mémoire importées seules ou trouvées dans une collecte (raw, LiME, AVML, vidage sur incident Windows, cœur ELF) | Volatility 3 : processus (liste et scan), lignes de commande, connexions réseau, services, historique bash dans la timeline ; détections : exécutable PE injecté, mémoire exécutable sans fichier (malfind, regroupée par processus), processus caché, processus lancé depuis un répertoire temporaire, module noyau caché ; règles YARA cherchées dans la mémoire des processus (hors Defender) ; nom de la machine lu dans l'image |
| Journaux Linux | `auth.log`/`secure`, `syslog`/`messages`, `kern.log`, `cron`, `audit.log` (auditd), `vsftpd.log`, journald (`var/log/journal/…/*.journal`), historiques shell, rotations `.gz` | événements dans la timeline + détections Sigma : règles `product: linux` de SigmaHQ (auditd, sshd, sudo, cron, syslog…), règles plateforme (force brute SSH, connexion root, ligne sudo ambiguë) |

Le moteur « Mémoire » lance Volatility 3 depuis la source `volatilityfoundation/volatility3` (la roue Python de chaque version, mise à jour comme les autres outils). Il reconnaît le système par les bannières du noyau, puis lance les plugins de ce système. Les symboles Windows sont téléchargés depuis le serveur de symboles Microsoft ; ceux de Linux et macOS depuis un index distant d'ISF (`VOLATILITY_ISF_URL`, par défaut le dépôt Abyss-W4tcher). Hors ligne (`VOLATILITY_OFFLINE=true`), ajoutez une source de rôle « Symboles Volatility » qui contient les fichiers de symboles. Le cache des symboles est conservé dans `/data/cache/volatility3`.

Depuis le détail d'un processus vu en mémoire (onglet Processus d'une collecte), l'analyste peut demander à sortir de l'image son exécutable, les régions que `malfind` signale ou les fichiers qu'il a chargés (Windows et Linux). Les fichiers extraits se téléchargent dans une archive ZIP chiffrée, mot de passe `infected`, avec leur empreinte SHA-256 ; ils sont effacés avec la collecte ([ADR 0034](docs/adr/0034-extraction-depuis-la-memoire.md)).

Les journaux IIS sont au format W3C, en UTC ; leurs colonnes sont mappées sur la taxonomie Sigma `webserver`, et les en-têtes où IIS remplace les espaces par `+` sont évalués sous les deux formes.

Le moteur « Logs web » évalue les règles Sigma lui-même (sélections, modificateurs `contains`/`startswith`/`endswith`/`all`/`re`/`cidr`/`exists`, mots-clés, conditions complètes, corrélations `temporal`, `temporal_ordered` et `event_count`). Les journaux d'erreurs Apache 2.4 et nginx n'ayant pas de fuseau horaire, leur heure est recalée sur le décalage observé dans les journaux d'accès de la même machine (indiqué dans chaque événement). Les règles propres à la plateforme sont dans `backend/internal/weblogs/rules/`.

Le moteur « Journaux Linux » place l'heure syslog (locale, sans année) avec le fuseau de la machine lu dans la collecte (`etc/localtime`, `etc/timezone`, `etc/sysconfig/clock`, sinon UTC) et l'année déduite de la date du fichier. Il découpe les messages sshd (`user`, `source_ip`, `outcome`…) et sudo (`USER`, `COMMAND`…), décode les valeurs hexadécimales d'auditd et donne le nom des appels système. Les enregistrements auditd de bas niveau (`SYSCALL`, `PATH`…) sont analysés mais ne vont dans la timeline que s'ils sont détectés. Les règles propres à la plateforme sont dans `backend/internal/linuxlogs/rules/`.

Les fichiers de journald (`system.journal`, `system@….journal`, `user-1000.journal`) sont lus directement, sans `journalctl` : chaque entrée devient un événement daté par journald (UTC, à la microseconde), avec le programme, le processus, l'unité systemd et le message, et passe par les mêmes règles que la ligne syslog correspondante. Quand rsyslog a aussi écrit le message dans `auth.log` ou `messages`, l'entrée de journald est écartée, pour ne pas le compter deux fois (même programme, même message, à quelques secondes près). Le compte rendu de l'analyse dit combien d'entrées ont été écartées ainsi ([ADR 0033](docs/adr/0033-lecture-de-journald.md)).

Les journaux GetThis nommés `*.evtx_{GUID}.data` sont présentés aux moteurs
dans une vue temporaire en liens physiques, sans modifier l'arbre de preuves.
Une archive ORC imbriquée chiffrée (`GetThis_Protected.7z`, `GetSamples.7z`
de la configuration par défaut…) reste conservée et signalée si son
mot de passe séparé n'est pas fourni ; le reste de la collecte demeure
analysable. La page de la collecte propose alors de saisir ce mot de passe :
l'archive est extraite en tâche de fond, puis toutes les analyses sont
relancées. Le mot de passe n'est ni stocké ni journalisé ; un mot de passe
refusé est signalé et peut être ressaisi. Une réextraction complète de la
collecte remet l'archive à l'état protégé.

**Règles Sigma maison** (page Règles Sigma) : écrites dans l'interface ou importées en `.yml`, `.yaml` ou `.zip` (dépôt de règles d'un CERT ou d'un éditeur), avec vérification fichier par fichier, remplacement optionnel des règles de même nom, activation par règle et export `.zip`. Elles s'ajoutent aux règles plateforme et aux sources Sigma : Logs web et Journaux Linux les évaluent, Chainsaw reçoit celles de `product: windows` (EVTX). La page indique pour chaque règle le moteur qui l'évalue.

Chaque analyse enregistre la version exacte des moteurs et règles utilisés. Quand une source plus récente est installée, l'analyse est marquée « règles plus récentes » et peut être relancée ; l'option *relance automatique* le fait pour toutes les collectes.

### Enquête à l'échelle du dossier

Un dossier regroupe les collectes de plusieurs machines. C'est l'espace de travail : on l'ouvre une fois, la barre latérale montre ses vues, et il reste courant quand on passe par les collecteurs ou les règles. Le nom du dossier, en haut, permet d'en changer. La liste des dossiers dit pour chacun combien de règles critiques et élevées restent ouvertes, combien sont à traiter, sur combien de machines, et quand on y a travaillé pour la dernière fois. « Activité », en haut de la barre latérale, montre ce qui attend l'analyste (une archive protégée par mot de passe), les extractions et analyses en cours et celles qui viennent de finir, dans ses dossiers. Ses actions (modifier, importer, exporter, clore, supprimer) sont dans le menu « … ».

Chaque vue travaille sur toutes les machines à la fois :

- **Détections** de toutes les machines, regroupées par règle avec le nombre de machines touchées.
- **Timeline du dossier** : les timelines fusionnées, chaque événement marqué de sa machine, un titre par jour et les silences de plus de 30 minutes signalés. La recherche surligne sans retirer ce qui entoure (`N` passe d'une occurrence à l'autre) ou filtre ; depuis une détection, `T` ouvre la timeline de sa machine autour de son heure. Au-dessus de la liste, une piste par machine montre où l'activité se concentre et où tombent les détections critiques et élevées ; glisser dessus choisit la période.
- **Valeurs** : toute valeur d'une preuve ou d'un événement ouvre un menu pour pivoter dessus, la surligner dans la timeline, l'ajouter aux IOC du dossier ou la copier.
- **Pivot** : pour une IP, un domaine, un hash ou un compte, où et quand il apparaît, machine par machine (en respectant les frontières : `10.1.2.3` ne trouve pas `10.1.2.30`).
- **Valeurs rares** (*stacking*) : pour un artefact (services, tâches planifiées, exécutables, commandes…) et un champ suggéré automatiquement, les valeurs présentes sur une seule machine (ou sur N au plus), les plus rares d'abord. L'option « normaliser » regroupe les chemins de profils (`C:\Users\alice\…`, `/home/bob/…`), les GUID et les identifiants hexadécimaux. Chaque valeur se pivote en un clic.
- **IOC** : indicateurs saisis ou importés (liste, CSV, valeurs « défanguées », événement MISP, bundle STIX 2.x), cherchés dans toutes les collectes existantes puis dans chaque nouvelle collecte, automatiquement. Les correspondances sont des détections du moteur « IOC ».

**Tri des détections** : statut (à traiter, en cours, vrai positif, faux positif, bénin), analyste assigné et commentaire, par détection, par sélection ou pour toute une règle. Une règle bruyante peut être *masquée* pour un dossier (ou toute la plateforme, par un administrateur) : ses détections présentes et futures sortent de la liste à traiter, rien n'est effacé, et la règle se réactive à tout moment. Le tri est rattaché à une empreinte stable de la détection : il survit aux relances d'analyse et aux mises à jour de règles. Les compteurs n'affichent que les détections ouvertes.

La liste et la preuve sont côte à côte : `J` et `K` (ou les flèches) passent d'une règle à l'autre, `/` cherche et surligne ce qu'on cherche. La barre de période place chaque règle entre la première et la dernière détection de la liste. `V`, `F`, `B` et `E` qualifient la ligne courante ou la sélection (`X`) et passent à la suivante, `A` attribue, `M` masque la règle. Trier une règle ne touche que les détections que la liste compte pour elle, avec les filtres en cours. `Z` annule le dernier tri : chaque détection retrouve son statut, son commentaire et son analyste, sauf celles qu'un autre a triées entre-temps ([ADR 0030](docs/adr/0030-annulation-d-un-tri.md)). Les filtres et la règle ouverte sont dans l'adresse : un lien envoyé à un collègue ouvre la même vue. `⌘K` (ou `Ctrl+K`) ouvre une palette : aller à un écran ou à un dossier, lancer ce que l'écran sait faire, ou coller une IP, un domaine ou un hash pour pivoter dessus. `?` liste les raccourcis. Toutes les touches : [`frontend/README.md`](frontend/README.md#clavier).

**Rapport d'incident** : « Rapport », dans la barre latérale du dossier, produit une page imprimable (enregistrable en PDF depuis le navigateur). « Rapport en Markdown », dans le menu « … », donne le même rapport à éditer. Il reprend les détections triées *vrai positif* : synthèse par gravité et période d'activité, machines et empreintes SHA-256 des collectes, détections par règle avec les notes d'analyse, chronologie, IOC du dossier (et IOC globaux ayant trouvé une correspondance) neutralisés (`hxxp`, `[.]`), puis moteurs et versions de règles utilisés. Tant que des détections restent à qualifier, le rapport est marqué « provisoire ». Chaque génération est journalisée.

**Partage des IOC** : « Exporter les IOC » (vue IOC ou menu « … ») produit un événement MISP (distribution « votre organisation », tag TLP) ou un bundle STIX 2.1 (indicateurs, marquage TLP, rapport). Seuls les indicateurs sortent : ni machines, ni événements, ni détections ; les comptes utilisateurs sont exclus sauf demande. Les UUID sont stables : réexporter un dossier met à jour le même événement dans MISP. En sens inverse, un événement MISP ou un bundle STIX reçu se colle ou se charge dans « Ajouter des IOC ».

Les choix d'architecture sont consignés dans [`docs/adr/`](docs/adr/README.md), la direction de l'interface dans [`docs/design/`](docs/design/refonte-ui/direction.md).

### Séparation des dossiers

Chaque dossier a sa propre base PostgreSQL (`dfirlab_case_<identifiant>`) et son propre répertoire (`/data/cases/<identifiant>/`). Une requête sur un dossier ne peut pas lire les preuves d'un autre. La base `dfirlab` ne contient que ce qui est commun : comptes, registre des dossiers, règles, IOC globaux, file de tâches, et un journal d'audit limité aux numéros. Les noms de fichiers et de machines sont dans le journal du dossier (menu « … », administrateurs), effacé avec lui.

Une collecte ou un collecteur appartient toujours à un dossier. « Déplacer vers un autre dossier… », dans le menu de la collecte, transfère ses fichiers, ses résultats et leur tri sans laisser de copie.

Un dossier n'est visible que de ses membres, et les tâches d'un dossier (extraction, analyse) aussi ([ADR 0021](docs/adr/0021-cloisonnement-par-dossier-et-suppression.md), [ADR 0032](docs/adr/0032-activite-et-taches-par-dossier.md)).

### Suppression définitive

Supprimer un dossier (responsable du dossier ou administrateur) efface tout son contenu, sans corbeille : collectes et fichiers extraits, résultats, tri, IOC du dossier et collecteurs. Une page montre d'abord ce qui sera effacé, avec les quantités, puis demande le nom du dossier. Les envois, extractions et analyses en cours sont arrêtés. Les collectes et les collecteurs se suppriment aussi un par un.

Pour un dossier, la plateforme détruit sa base et son répertoire. Pour une collecte ou un collecteur, elle efface fichiers et lignes, puis réécrit les tables du dossier. Elle fait ensuite disparaître les anciens journaux WAL de PostgreSQL et vérifie qu'il ne reste rien. La page de la suppression, et la page Dossiers, montrent l'avancement étape par étape et proposent un **procès-verbal** (identifiants, empreintes SHA-256, contrôles, limites). Une suppression qui échoue est marquée « incomplète », avec sa cause, et peut être relancée. Les autres dossiers restent utilisables pendant ce temps.

PostgreSQL doit tourner avec `wal_recycle=off`, comme dans `docker-compose.yml`, et le compte de la base doit être superutilisateur (c'est le cas par défaut). Les sauvegardes du serveur et les fichiers déjà téléchargés ne sont pas couverts. Voir l'[ADR 0021](docs/adr/0021-cloisonnement-par-dossier-et-suppression.md).

### Sauvegarde

Il faut sauvegarder **toutes** les bases, pas seulement `dfirlab`, et le volume `/data`, application arrêtée pour que les deux correspondent :

```sh
docker compose stop app
docker compose exec -T db pg_dumpall -U dfirlab | gzip > dfirlab-bases.sql.gz
docker run --rm -v <projet>_data:/data:ro -v "$PWD":/out alpine tar czf /out/dfirlab-data.tar.gz -C /data .
docker compose start app
```

Une sauvegarde garde les dossiers supprimés depuis : fixez une durée de conservation.

### Mise à jour depuis une version à base commune

Au premier démarrage, chaque dossier est copié dans sa propre base, l'un après l'autre. L'interface répond pendant ce temps ; un dossier s'ouvre dès que sa copie est faite, et les analyses reprennent à la fin. Une interruption ne perd rien : la conversion reprend au démarrage suivant. Les collectes sans dossier vont dans un dossier « À classer ».

- **Faites une sauvegarde avant** : une fois la conversion finie, l'ancienne version de l'application ne peut plus lire les données.
- Prévoyez en espace libre à peu près la taille de la base actuelle. S'il en manque, les données d'origine restent en place et le dossier affiche la cause.
- Comptez environ 45 secondes pour 2,5 millions d'événements sur un Mac.

### Sources et mises à jour

Page **Sources et mises à jour** :

- sources intégrées : Velociraptor, Artifact Exchange, DFIR-ORC, UAC, dfir-orc-config, Sysinternals, PersistenceSniper, Hayabusa, hayabusa-rules, Chainsaw, règles Chainsaw, SigmaHQ, règles Sigma Joe Security, LOLDrivers (Sigma + YARA), signature-base, Volatility 3 ;
- types : release GitHub (binaire adapté à l'architecture du conteneur), dépôt GitHub (suit une branche), URL HTTP (suivie via ETag/Last-Modified) ;
- vérification et installation planifiées (intervalle réglable), mise à jour manuelle, épinglage, retour à l'une des 3 versions conservées ;
- ajout de vos propres sources pour n'importe quel rôle (dépôt de règles YARA interne, fork Sigma, artefacts Velociraptor maison…).

Les artefacts dérivés sont reconstruits automatiquement : catalogue Velociraptor, jeu YARA compilé (les fichiers incompatibles sont isolés au lieu de casser l'ensemble).

### Utilisateurs

Rôles intégrés **lecteur**, **analyste**, **responsable de dossier**, **administrateur**, et rôles personnalisés composés de permissions (Utilisateurs → Rôles, [ADR 0023](docs/adr/0023-roles-et-permissions.md)). Un dossier n'est visible que de ses **membres** (menu « … » du dossier → Membres) : les droits dans un dossier viennent du rôle qu'on y a, le créateur en est responsable, et un administrateur peut rejoindre un dossier, ce qui est inscrit dans son journal ; sessions en base, cookie `HttpOnly`/`SameSite=Strict`, protection CSRF par en-tête, journal d'audit.

## Architecture

```
frontend/   React + Vite + TypeScript (servi par le backend)
backend/
  cmd/dfirlab         serveur HTTP, file de tâches, planificateur ; `dfirlab seed DIR`
  internal/sources    registre de sources versionnées (installation, rollback, seed)
  internal/velo       catalogue d'artefacts et génération des collecteurs Velociraptor
  internal/orc        profil ORC, élagage de configuration, embarquement PE
  internal/uac        profils UAC et génération des collecteurs UAC
  internal/analysis   extraction, timeline, Hayabusa, Chainsaw, YARA, mémoire (Volatility 3)
  internal/cases      accès aux dossiers : base et répertoire de chacun
  internal/transfer   conversion des anciennes bases, déplacement d'une collecte
  internal/purge      suppression vérifiée des dossiers, collectes et collecteurs
  internal/api        API REST
```

Données persistantes : volume `/data` (sources installées ; collectes et collecteurs dans `cases/`) et PostgreSQL (une base commune et une par dossier).

## Variables d'environnement

| Variable | Défaut | Rôle |
|---|---|---|
| `DATABASE_URL` | — | connexion PostgreSQL |
| `ADMIN_USERNAME` / `ADMIN_PASSWORD` | `admin` / aléatoire | compte initial |
| `UPDATE_INTERVAL` | `24h` | période par défaut des mises à jour automatiques |
| `GITHUB_TOKEN` | — | relève la limite de l'API GitHub |
| `WORKERS` | `2` | tâches en parallèle |
| `SECURE_COOKIES` | `false` | à activer derrière un proxy TLS |
| `MAX_UPLOAD_GB` | `50` | taille maximale d'une collecte |
| `OIDC_ISSUER` | — | active la connexion Entra ID : `https://login.microsoftonline.com/<id du locataire>/v2.0` |
| `OIDC_CLIENT_ID` / `OIDC_CLIENT_SECRET` | — | application inscrite dans Entra ID |
| `OIDC_REDIRECT_URL` | — | `https://<hôte>/api/auth/oidc/callback` |
| `OIDC_LABEL` | `Microsoft Entra ID` | texte du bouton de connexion |
| `OIDC_DEFAULT_ROLE` | `viewer` | rôle des comptes créés à la première connexion |
| `OIDC_USERNAME_CLAIM` / `OIDC_SCOPES` | `preferred_username` / `openid profile email` | nom du compte créé (jamais l'e-mail), étendues demandées |
| `OIDC_GROUPS_CLAIM` | `groups` | revendication des groupes (`roles` pour des rôles d'application) |
| `API_TOKEN_MAX_DAYS` | `90` | durée de vie maximale d'un jeton d'API |
| `LOCAL_LOGIN` | `admin` avec Entra ID, sinon `on` | connexion par mot de passe : `on` (tous), `admin` (administrateur de secours seulement), `off` (aucune) |

### Connexion Entra ID

1. Dans Entra ID → *Inscriptions d'applications* → *Nouvelle inscription* : type de compte « ce locataire uniquement », URI de redirection **Web** `https://<hôte>/api/auth/oidc/callback`.
2. *Certificats et secrets* → nouveau secret client ; reporter l'ID d'application (client), l'ID du locataire et le secret dans `.env` (`OIDC_CLIENT_ID`, `OIDC_ISSUER`, `OIDC_CLIENT_SECRET`), avec `SECURE_COOKIES=true` derrière TLS.
3. *Configuration du jeton* → *Ajouter une revendication de groupe* → « Groupes de sécurité » (ou « Groupes attribués à l'application », recommandé au-delà de quelques centaines de groupes : Entra ID n'en met que 200 dans un jeton et la connexion est alors refusée avec un message explicite).
4. Redémarrer : la page de connexion propose « Se connecter avec Microsoft Entra ID ».
5. *Utilisateurs* → onglet *Groupes Entra ID* : associer chaque groupe (identifiant d'objet) à un rôle. Les groupes vus à la connexion et non associés y sont listés.

Tant qu'aucun groupe n'est associé, tout compte du locataire se connecte et est créé avec `OIDC_DEFAULT_ROLE`. Dès la première association, seuls les membres des groupes associés se connectent, et le rôle du compte est recalculé à chaque connexion : la première association trouvée, dans l'ordre de la liste, l'emporte. Un compte créé ne voit aucun dossier tant qu'un membre ne l'y ajoute pas. Le compte est retrouvé ensuite par son identifiant Entra (`sub`), même si son nom change. Un compte local du même nom n'est jamais repris : la connexion est refusée et un administrateur tranche. La déconnexion ferme la session DFIR Lab, pas la session Microsoft.

Avec Entra ID, seul un administrateur se connecte par mot de passe (`LOCAL_LOGIN=admin`) : c'est le compte de secours, pour le jour où Entra ID est injoignable. Les sessions par mot de passe que la règle n'autorise plus sont fermées au démarrage. Le client MCP et les scripts utilisent un jeton d'API (voir plus bas), indépendant de `LOCAL_LOGIN`. Voir l'[ADR 0024](docs/adr/0024-connexion-entra-id.md).

## Serveur MCP (agents IA)

`dfirlab-mcp` expose la plateforme aux agents IA (Claude Code, Claude Desktop, tout client MCP) via stdio. Il utilise l'API REST avec un **jeton d'API** (menu du compte → *Jetons d'API…*) : il agit avec les droits du compte, ou ceux d'un rôle plus restreint choisi à la création (par exemple *Lecteur* pour un agent qui ne fait que consulter), et ne voit que les dossiers dont le compte est membre. Le jeton n'est affiché qu'une fois ; il expire (au plus `API_TOKEN_MAX_DAYS` jours), se révoque à tout moment, et cesse avec le compte s'il est désactivé. C'est la seule possibilité pour un compte Entra ID ; le couple identifiant / mot de passe reste accepté pour un compte local tant que `LOCAL_LOGIN` le permet.

```sh
make mcp            # binaires dans dist/mcp/ (macOS, Linux, Windows ; amd64 et arm64)
```

| Variable | Rôle |
|---|---|
| `DFIRLAB_URL` | adresse de la plateforme, par ex. `http://hadriens-macbook-pro-1:8080` |
| `DFIRLAB_TOKEN` | jeton d'API (`dfl_…`) ; à utiliser derrière https |
| `DFIRLAB_USERNAME`, `DFIRLAB_PASSWORD` | à défaut de jeton : compte local DFIR Lab |
| `DFIRLAB_MCP_DOWNLOAD_DIR` | seul dossier où sont écrits les fichiers téléchargés (défaut `~/Downloads/dfirlab`) |

Claude Code :
```sh
claude mcp add dfirlab -e DFIRLAB_URL=http://hadriens-macbook-pro-1:8080 \
  -e DFIRLAB_TOKEN=dfl_... -- /chemin/dfirlab-mcp-darwin-arm64
```

Claude Desktop (`claude_desktop_config.json`, Windows) :
```json
{ "mcpServers": { "dfirlab": {
    "command": "C:\\outils\\dfirlab-mcp-windows-amd64.exe",
    "env": { "DFIRLAB_URL": "http://hadriens-macbook-pro-1:8080",
             "DFIRLAB_TOKEN": "dfl_..." } } } }
```

Outils : `dashboard`, `list_cases`, `create_case`, `list_collections`, `get_collection`, `upload_collection` (fichier local), `update_collection`, `analyze_collection`, `wait_for_collection`, `findings_summary`, `list_findings`, `list_artifacts`, `search_timeline`, `list_files`, `download_file`, `list_profiles`, `list_collectors`, `build_collector`, `download_collector`, `list_sources`, ainsi que les outils d'enquête de dossier dont `case_report` (rapport d'incident en Markdown), `stack_values` (valeurs rares entre machines), `export_iocs` (MISP ou STIX). Aucun outil de suppression n'est exposé ; les résultats sont paginés et les détails bruts (`include_data`) ne sont renvoyés qu'à la demande.

## Développement

```sh
docker compose up -d db
make dev-backend   # API sur :8080 (nécessite yara, 7zz dans le PATH pour l'analyse)
make dev-web       # Vite sur :5173
make test
```

## Points d'attention

- Le collecteur Velociraptor Linux ARM64 requiert glibc ≥ 2.38 sur la cible.
- Sur macOS, un binaire repacké doit être signé ad hoc (`codesign --force -s -`) avant exécution ; les instructions sont rappelées sur la page du collecteur.
- Modifier les ressources de `DFIR-ORC.exe` invalide sa signature Authenticode, exactement comme le `ToolEmbed` officiel.
- Hayabusa et Chainsaw n'analysent que les EVTX. Pour Linux, le moteur « Journaux Linux » applique Sigma aux journaux texte et à journald ; les règles `process_creation`/`file_event` restent sans effet faute de télémétrie EDR. Dans journald, les champs compressés en XZ (anciennes versions de systemd) ne sont pas lus, et les enregistrements d'audit du noyau sont traités comme des lignes syslog, sans les règles auditd. Pour macOS, l'analyse repose sur la timeline des artefacts et YARA.
- L'analyse mémoire d'un noyau Linux ou macOS sans ISF publié (noyau compilé maison, distribution rare) échoue : le moteur le signale, et il faut générer l'ISF avec `dwarf2json` puis l'ajouter comme source « Symboles Volatility ». Une image de plusieurs dizaines de Go prend plusieurs minutes par plugin. Un fichier extrait de la mémoire n'est pas identique à celui du disque (pages absentes remplacées par des zéros) : son empreinte ne se compare pas à celle du fichier d'origine.

## Licence et absence de garantie

Le code de DFIR Lab est distribué sous licence [MIT](LICENSE).

Le logiciel est fourni **« en l'état », sans aucune garantie**, expresse ou implicite, notamment de bon fonctionnement, d'adéquation à un usage particulier ou d'absence d'erreur. L'auteur ne peut être tenu responsable d'aucun dommage ni d'aucune conséquence de son utilisation : perte ou altération de données, interruption de service, effet d'un collecteur sur une machine cible, détection manquée ou erronée, conclusion d'enquête tirée des résultats. Les résultats produits sont une aide à l'analyse et doivent être vérifiés par l'analyste ; il appartient à chacun de valider l'outil avant tout usage en production ou à valeur de preuve.

Les outils et règles tiers que la plateforme télécharge ou embarque (Velociraptor, DFIR-ORC, UAC, Hayabusa, Chainsaw, Sysinternals, Volatility 3, règles SigmaHQ et YARA, etc.) restent soumis à leurs propres licences, qu'il revient à l'utilisateur de respecter.
