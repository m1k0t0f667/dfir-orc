# 0034. Extraction de fichiers depuis la mémoire

- Statut : Acceptée
- Date : 2026-12-23

## Contexte

Le moteur « Mémoire » ([ADR 0018](0018-analyse-memoire-volatility.md)) signale un
processus injecté ou caché, mais ne sort rien de l'image : pour examiner l'exécutable
ou la zone injectée, l'analyste devait copier l'image, installer Volatility avec les
bons symboles et relancer lui-même le plugin. L'ADR 0018 avait écarté `dumpfiles` de
l'analyse automatique, trop coûteux pour être lancé sur chaque image.

## Décision

**L'extraction se fait à la demande, pour un processus.** Dans le détail d'un processus
vu en mémoire (arbre des processus, [ADR 0027](0027-arbre-des-processus.md)), trois
extractions sont proposées :

| Extraction | Windows | Linux |
|---|---|---|
| Exécutable | `windows.pslist --pid N --dump` | `linux.elfs --pid N --dump`, premier fichier seulement |
| Régions suspectes | `windows.malware.malfind --pid N --dump` | `linux.malware.malfind --pid N --dump-regions` |
| Fichiers chargés | `windows.dumpfiles --pid N` | `linux.elfs --pid N --dump` |

- Sous Linux, l'exécutable est le fichier ELF projeté à l'adresse la plus basse.
  `linux.pslist --dump` n'est pas utilisé : il cherche l'en-tête ELF là où commence le
  code, et ne le trouve pas dans un exécutable à position indépendante (tous ceux des
  distributions actuelles), dont l'en-tête est dans la projection précédente.
- Volatility dit, pour chaque fichier écrit, d'où il vient quand il le sait (le chemin
  du fichier derrière une projection) : c'est enregistré et affiché avec le fichier.
  Ce qu'il n'a pas pu écrire est compté : une extraction où rien n'a pu être écrit
  échoue en le disant, au lieu d'annoncer « rien à extraire ».
- Une extraction est une tâche de la file (`memory.extract`), suivie dans le panneau
  Activité. Elle relance Volatility sur l'image gardée avec la collecte, avec la même
  version, les mêmes symboles et le même cache que l'analyse.
- Les fichiers sortis sont rangés dans le répertoire de la collecte, sous
  `memory-extracts/<jeton>`, à côté de ses fichiers et non parmi eux : aucun moteur
  d'analyse ne les lit, YARA ne prend pas une zone extraite pour un fichier de la
  machine. Le nom, la taille et l'empreinte SHA-256 de chacun sont enregistrés
  (table `memory_extracts` du dossier).
- Le téléchargement livre une archive ZIP chiffrée (AES-256), mot de passe `infected`,
  comme le veut l'usage pour des échantillons : un antivirus ne supprime pas le
  téléchargement, un double clic ne lance rien. Le mot de passe est affiché à côté du
  bouton ; il ne protège pas un secret.
- Droits : voir les extractions demande `case.read`, en demander ou en supprimer
  `collections.write`, télécharger `evidence.download`, comme pour les fichiers d'une
  collecte. Demande, téléchargement et suppression sont au journal du dossier
  (`collection.memory_extract…`), rattachés à la collecte : ils la suivent quand elle
  change de dossier et sont caviardés avec elle.
- Une extraction suit sa collecte : effacée avec elle (le répertoire entier est
  supprimé, la table réécrite), déplacée avec elle vers un autre dossier. Le jeton
  nomme le répertoire parce que le numéro de l'extraction change de dossier en dossier.
- Bornes : 5 000 fichiers et 4 Gio par extraction. Ce que Volatility écrit est mesuré
  toutes les 2 secondes pendant qu'il tourne : au-delà, ou si l'espace libre passe
  sous le seuil de l'[ADR 0008](0008-protection-du-disque.md), il est arrêté, rien
  n'est gardé et l'extraction échoue en le disant. Une collecte a au plus 8
  extractions en attente ou en cours, et en garde 200 ; la même (image, processus,
  type) ne se demande pas deux fois en même temps.
- Une extraction ne se demande que sur une collecte prête. La base refuse d'en ajouter
  une à une collecte en cours de suppression ou de déplacement (même déclencheur que
  pour les analyses), et une collecte ne se déplace pas tant qu'une extraction attend
  ou tourne.

## Conséquences

- L'analyste obtient l'exécutable ou la zone injectée d'un processus sans sortir
  l'image mémoire de la plateforme.
- Un fichier sorti de la mémoire n'est pas le fichier du disque : pages absentes
  remplacées par des zéros, en-têtes parfois modifiés. Son empreinte ne se compare
  pas à celle du fichier d'origine ; elle sert à suivre l'échantillon extrait.
- « Rien à extraire » est un résultat : `malfind` ne trouve rien dans un processus
  sain, et un processus terminé n'a plus d'exécutable en mémoire.
- « Fichiers chargés » peut écrire des centaines de mégaoctets et durer plusieurs
  minutes sur une grosse image. Entre deux mesures, Volatility peut dépasser la borne
  de ce qu'il écrit en 2 secondes.
- L'extraction vise un numéro de processus dans une image. Un numéro réutilisé désigne
  le processus que l'image contient, pas celui d'un journal plus ancien.
- Les extractions ne sont pas analysées (ni YARA ni recherche d'IOC) : c'est le travail
  de l'analyste sur son poste, ou d'un bac à sable.
- « L'adresse la plus basse » se trompe pour un programme lancé par l'éditeur de liens
  (`/lib64/ld-linux-x86-64.so.2 ./programme`) : l'exécutable est alors l'éditeur de
  liens. « Fichiers chargés » donne tous les ELF du processus, avec leur chemin.
- macOS n'est pas pris en charge (Volatility n'y propose pas d'extraction par
  processus équivalente).

## Vérification

Sur une pile complète (image Docker, PostgreSQL 18) et l'image mémoire d'une VM Ubuntu
24.04 (noyau 6.8, 1 Go, Volatility 3 2.28.2) :

- exécutable de `cron` (61 Kio, `/usr/sbin/cron`), de `bash` (1,5 Mo) et d'un programme
  lancé depuis `/tmp` (37 Kio) ; les fichiers commencent par l'en-tête ELF ;
- fichiers chargés par `cron` : 10 fichiers, 3,4 Mo, chacun avec son chemin ;
- région signalée par `malfind` dans un processus (4 Kio) ; rien dans un processus sain,
  rien pour un numéro de processus absent de l'image ;
- archive téléchargée : chiffrée en AES-256, refusée avec un autre mot de passe,
  empreinte du fichier extrait identique à celle enregistrée ;
- chaque extraction prend environ 7 s sur cette image, deux à la fois sans gêne.

C'est cet essai qui a montré que `linux.pslist --dump` ne sortait rien. Aucune image
Windows n'était disponible : les extractions Windows ne sont couvertes que par les
tests, sur les options et les colonnes lues dans le code de Volatility.

## Alternatives écartées

- **Tout extraire pendant l'analyse** (`dumpfiles`, `malfind --dump` sur chaque
  processus) : des gigaoctets par image pour quelques fichiers utiles, et un temps
  d'analyse multiplié.
- **Extraire un fichier par son adresse** (`filescan` puis `dumpfiles --virtaddr`) :
  `filescan` prend plusieurs minutes par image et sa liste se compte en dizaines de
  milliers de lignes ; partir du processus suspect répond au besoin courant.
- **Servir les fichiers sans archive** : le poste de l'analyste recevrait un exécutable
  malveillant en clair, que son antivirus mettrait en quarantaine ou qu'un clic
  lancerait.
- **Ranger les extractions parmi les fichiers de la collecte** : une nouvelle analyse
  YARA les prendrait pour des fichiers de la machine, et le bilan de collecte les
  compterait.
