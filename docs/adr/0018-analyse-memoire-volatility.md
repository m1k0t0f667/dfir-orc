# 0018. Analyse des images mémoire avec Volatility 3

- Statut : Acceptée
- Date : 2026-12-07

## Contexte

Les collectes couvrent le disque (fichiers, journaux, registre). Une partie des
traces n'existe qu'en mémoire : code injecté dans un processus, processus
masqué par un rootkit, connexion réseau ouverte, ligne de commande d'un
processus dont l'exécutable a été effacé. Les répondants capturent donc souvent
la mémoire (WinPmem, LiME, AVML, vidage sur incident, image d'une VM).

Volatility 3 (licence VSL) est l'outil de référence. Il est écrit en Python et
publié à chaque version sous forme de roue (`volatility3-<version>-py3-none-any.whl`).

## Décision

**Source.** Volatility 3 est une source intégrée (`volatilityfoundation/volatility3`,
rôle `volatility`). L'installeur traite la roue comme un zip : la version active
s'importe avec `PYTHONPATH`, sans `pip` ni accès réseau au moment de l'analyse.
Mise à jour, épinglage et retour arrière suivent l'ADR 0004. Les dépendances
compilées (`pefile`, `yara-python`, `capstone`, `pycryptodome`) viennent des
paquets Debian de l'image : elles changent rarement, et le code de Volatility,
qui évolue souvent, reste dans le registre de sources.

**Import.** Un fichier qui n'est pas une archive mais une image mémoire est
accepté tel quel (format `memory`). Il est reconnu à son en-tête (`PAGEDU64`/
`PAGEDUMP` pour un vidage sur incident Windows, `EMiL` pour LiME, `AVML`, cœur
ELF de type `ET_CORE` pour QEMU/virsh/kdump) ou, sans en-tête, à son extension
(`.raw`, `.mem`, `.vmem`, `.lime`…) avec une taille d'au moins 32 Mio. Un
minidump de processus (`MDMP`) n'est pas une image mémoire. L'image est liée
(lien physique) dans le dossier de la collecte, sans copie : ces fichiers font
souvent des dizaines de Go.

**Moteur `memory`.** Il cherche les images mémoire de toute collecte (une
image dans un zip Velociraptor est aussi analysée), au plus quatre, les plus
grosses d'abord. Pour chacune :

1. `banners.Banners` donne le système : bannière `Linux version`, `Darwin`, sinon Windows ;
2. une liste fixe de plugins par système est lancée, sortie JSON :
   - Windows : `info`, `pslist`, `psscan`, `cmdline`, `netscan`, `svcscan`, `malfind` ;
   - Linux : `pslist`, `psaux`, `psscan`, `sockstat`, `bash`, `malfind`, `hidden_modules` ;
   - macOS : `pslist`, `psaux`, `netstat`, `bash`, `malfind` ;
3. chaque ligne va dans la timeline (artefacts `Mémoire/…`), avec un message
   qui reprend les colonnes utiles : la recherche et le moteur IOC (ADR 0011)
   trouvent ainsi les adresses IP, noms de processus et chemins.

Un plugin est désigné par son nom actuel puis ses anciens noms
(`windows.malware.malfind` puis `windows.malfind`) : une version épinglée plus
ancienne fonctionne encore. L'échec d'un plugin n'arrête pas les autres ; il
est noté dans les statistiques du run. Si aucun plugin n'aboutit, le run le dit
avec la cause probable : les symboles.

**Détections.**

| Règle | Gravité | Condition |
|---|---|---|
| `vol:malfind-pe` | critique | zone exécutable et inscriptible, sans fichier, qui commence par un en-tête PE (`MZ`) : une détection par zone |
| `vol:malfind` | moyenne, faible pour Microsoft Defender | autres zones exécutables et inscriptibles sans fichier : une détection par processus, avec la liste des zones |
| `vol:hidden-process` | élevée | processus trouvé par scan, encore vivant, absent de la liste du noyau |
| `vol:temp-exec` | moyenne | exécutable lancé depuis `/tmp`, `/dev/shm`, `%TEMP%`, `C:\Users\Public`… |
| `vol:hidden-module` | élevée | module noyau absent de la liste des modules |

Un processus terminé (`ExitTime` renseigné sous Windows, état autre que
`TASK_RUNNING` sous Linux) ou un thread n'est pas un processus caché :
sans ce filtre, une image Ubuntu ordinaire donnait une trentaine de faux
positifs. De même, sur une image Windows Server 2022 juste installée, `malfind`
remonte 18 zones, toutes légitimes : Defender, compilation à la volée de
PowerShell/.NET, `taskhostw`. D'où le regroupement par processus et la gravité
moyenne, sauf en-tête PE.

**Symboles.** Volatility a besoin des symboles du noyau exact :

- Windows : téléchargés depuis le serveur de symboles Microsoft et convertis
  au premier usage ;
- Linux et macOS : index distant d'ISF, par défaut celui du dépôt
  Abyss-W4tcher (`VOLATILITY_ISF_URL`, `off` pour le couper) ;
- hors ligne (`VOLATILITY_OFFLINE=true`) : rien n'est téléchargé, et les
  symboles viennent des sources de rôle `volatility-symbols` (passées en `-s`).

Le cache de Volatility (`/data/cache/volatility3`) garde les symboles convertis
entre les runs. Le run enregistre les versions des sources `volatility` et
`volatility-symbols` : une mise à jour marque ses résultats comme dépassés,
comme pour les autres moteurs.

## Conséquences

- On peut importer une image mémoire seule, ou une collecte qui en contient une.
  La timeline et les détections mémoire rejoignent celles du disque et du moteur IOC.
- L'analyse d'une image envoie au serveur de symboles Microsoft, ou à l'index
  d'ISF, l'identifiant du noyau analysé (pas le contenu de l'image). Un
  laboratoire coupé d'Internet doit passer en mode hors ligne et fournir ses symboles.
- Un noyau Linux sans ISF publié n'est pas analysable sans générer son ISF
  (`dwarf2json`) : le run le signale.
- Les plugins coûteux (`filescan`, `dumpfiles`, `vadyarascan`) ne sont pas
  lancés : une image de 32 Go prend déjà plusieurs minutes par plugin.
  L'extraction de fichiers se fait à la demande, pour un processus
  ([ADR 0034](0034-extraction-depuis-la-memoire.md)).
- Testé de bout en bout sur deux images de VM KVM capturées avec QEMU
  `dump-guest-memory` : Ubuntu 24.04 (noyau 6.8, 1 Go, environ 2 min 30) et
  Windows Server 2022 (3 Go, environ 50 s une fois les symboles en cache).
