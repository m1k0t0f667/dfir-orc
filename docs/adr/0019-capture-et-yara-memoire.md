# 0019. Capture de la mémoire et YARA en mémoire

- Statut : Acceptée
- Date : 2026-12-07

## Contexte

L'ADR 0018 analyse les images mémoire, mais il faut les produire avec un outil
à part, et l'analyse ne cherche pas les implants connus : `malfind` voit du code
injecté sans dire ce que c'est. Le nom de la machine d'une image importée seule
reste vide.

## Décision

**Capture dans les collecteurs.**

- **Velociraptor (Windows x64)** : l'artefact intégré `Windows.Memory.Acquisition`
  (pilote WinPmem) est proposé comme point de départ « Mémoire vive ». Il
  produit `PhysicalMemory.dd`, une image brute que le moteur mémoire reconnaît
  par son nom. Quand l'artefact est choisi, le délai de la collecte passe à 4 h
  au moins, et le délai sans progression à 2 h : WinPmem ne journalise rien
  pendant la lecture de la RAM, et le délai par défaut de 10 minutes par
  artefact coupe une capture de 16 Go. L'artefact de la communauté
  `Linux.Memory.AVML` n'est pas retenu : il télécharge AVML depuis GitHub au
  moment de la génération.
- **UAC (Linux x86_64)** : une option ajoute l'artefact UAC
  `memory_dump/avml.yaml`, qui lance le binaire AVML fourni avec UAC. Il produit
  `memory_dump/avml.lime`, reconnu par son en-tête LiME. L'option est
  refusée si la version installée d'UAC n'a plus cet artefact. Elle est aussi
  exposée au serveur MCP (`uac_memory`).

**YARA en mémoire.** Le moteur mémoire analyse la mémoire de chaque processus
avec le jeu de règles YARA compilé des fichiers (sources `yara-rules` et
bibliothèque) : `windows.vadyarascan` ou `linux.vmayarascan` avec
`--yara-compiled-file`. Le `libyara` de `yarac` et celui de `python3-yara` sont
la même version Debian, donc le fichier compilé se relit sans le recompiler.

- Les processus de Microsoft Defender sont exclus (`--pid` des autres) :
  leur mémoire contient les signatures qu'ils cherchent. Sur une image Windows
  Server 2022 neuve, signature-base y trouve 4 669 correspondances, et aucune
  ailleurs.
- Les correspondances sont regroupées par règle et par processus : une
  détection `vol:yara:<règle>`, une ligne de timeline `Mémoire/YARA`, et au plus
  10 chaînes trouvées en exemple.
- Gravité : élevée, ou moyenne pour les règles génériques (nom contenant
  `susp`, `pua_`, `anomaly`, `generic`). Les métadonnées des règles ne sont pas
  disponibles dans la sortie de Volatility.
- Le run enregistre les versions des règles : une mise à jour de signature-base
  marque l'analyse mémoire comme dépassée. Elle n'est pas relancée
  automatiquement (ADR 0006) : une analyse mémoire coûte plusieurs minutes, et
  les règles changent chaque jour.

**Nom de la machine.**

- **Windows** : la valeur de `COMPUTERNAME` la plus fréquente dans
  l'environnement des processus (`windows.envars`).
- **Linux** : `init_uts_ns`, lu par un petit plugin Volatility livré avec la
  plateforme (`volplugins/dfirlab_hostname.py`, chargé avec `-p`). Aucun
  plugin officiel ne le donne, et les variables d'environnement n'ont pas
  toujours `HOSTNAME`.

Le nom remplit la collecte si elle n'en a pas, et sert d'hôte aux détections.

## Conséquences

- On collecte la mémoire avec les outils déjà générés par la plateforme, et l'analyse suit sans étape manuelle.
- Le scan YARA ajoute de 1 à 2 minutes par image de quelques Go.
- macOS : ni capture, ni scan YARA, ni nom de machine (pas de plugin équivalent).
- Un antivirus autre que Defender peut produire des correspondances sur ses
  propres signatures : ajouter son processus à la liste d'exclusion.
