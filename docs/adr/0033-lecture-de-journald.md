# 0033. Lecture de journald

- Statut : Acceptée
- Date : 2026-12-23

## Contexte

Le moteur « Journaux Linux » ([ADR 0012](0012-moteur-sigma-journaux-linux.md)) ne lisait
que les journaux texte. Or Debian 12 et Fedora n'installent plus rsyslog : sur ces
machines, les connexions SSH, sudo et cron ne sont écrits que dans journald, au format
binaire, sous `/var/log/journal/<identifiant de machine>/`. UAC collecte ce répertoire
(`/var/log` et `/run/log`), mais l'analyse n'en tirait rien : ni événement dans la
timeline, ni détection.

L'ADR 0012 avait écarté `journalctl`, qui ajoute systemd à l'image.

## Décision

**Un lecteur en Go** (`internal/journald`) lit le format de fichier documenté par systemd,
sans dépendre de systemd.

- Il lit l'en-tête, puis les objets dans l'ordre du fichier, et garde les entrées. Il ne
  passe pas par les index (tableaux d'entrées, tables de hachage) : un journal copié
  pendant que la machine écrivait dedans a des index en retard, alors que les objets
  sont ajoutés à la suite.
- Il connaît les deux dispositions (classique, et compacte depuis systemd 252) et les
  compressions zstd et LZ4. zstd passe par `github.com/klauspost/compress`, seule
  dépendance ajoutée ; LZ4 est décodé sur place (un bloc, quelques dizaines de lignes).
- Un champ est gardé jusqu'à 64 Kio. Au-delà (une image mémoire de processus stockée
  dans le journal atteint des mégaoctets), il est coupé et compté.
- Un objet invalide arrête la lecture du fichier, comme une zone vide placée avant le
  dernier objet que l'en-tête annonce (un bloc perdu à la copie, ou effacé). Ce qui
  précède est gardé. Le compte rendu de l'analyse dit où la lecture s'est arrêtée et
  combien d'entrées manquent par rapport à l'en-tête, et la page de la collecte signale
  le fichier comme lu en partie : des entrées qui manquent sans le dire seraient une
  preuve perdue. Un fichier qui n'est pas un journal est signalé et laissé de côté, sans
  faire échouer l'analyse des autres journaux.
- Un journal vient d'une machine que l'attaquant a tenue. Il peut être construit pour
  épuiser celui qui le lit, avec des milliers d'entrées qui pointent vers de gros champs
  compressés. Les petits champs sont lus une fois et gardés en mémoire, comme les seize
  derniers gros ; les autres gros champs sont relus à chaque fois, dans la limite d'un
  volume de travail par fichier (huit fois sa taille, plus 64 Mio). Au-delà, les gros
  champs ne sont plus lus et sont comptés, mais toutes les entrées restent lues avec
  leurs autres champs : abandonner le fichier permettrait à son auteur de cacher la
  suite. Le fichier est signalé comme lu en partie. Une entrée de plus de 1024 champs,
  la limite de systemd, est écartée.

**Dans le moteur.** Les fichiers `*.journal` et `*.journal~` d'un répertoire `journal`
sous `log/` sont des journaux de type `journal`. Chaque entrée qui a un message devient un
événement de la même forme qu'une ligne syslog :

- l'heure est celle que journald a posée à la réception (UTC, à la microseconde). Il n'y a
  ni année ni fuseau à deviner ;
- `host`, `program`, `pid` et `message` viennent de `_HOSTNAME`, `SYSLOG_IDENTIFIER`
  (sinon `_COMM`), `_PID` et `MESSAGE`. S'y ajoutent `uid`, `unit`, `exe`, `cmdline`,
  `priority`, `facility`, `transport`, le numéro de séquence et l'identifiant de démarrage.
  Les autres champs (une vingtaine par entrée, presque tous répétés) ne sont pas copiés ;
- les messages sshd et sudo sont découpés comme ceux des journaux texte. Ce découpage lit
  un texte que n'importe quel programme peut écrire sous le nom `sudo` : il ne remplace
  jamais un champ posé par journald (`uid`, `unit`, `exe`, `pid`…), ni, dans un journal
  texte, la machine et le processus de l'en-tête syslog ;
- les règles de corrélation gardent en mémoire les événements qu'elles comptent. Un
  journal dédoublonne ses champs : un petit fichier peut porter des millions d'entrées,
  comme un journal texte compressé. Chaque événement gardé est donc réduit à ce qu'une
  corrélation lit (les champs de regroupement et le début de la ligne), dans un budget de
  512 Mio, soit environ deux millions d'échecs de connexion, partagé à parts égales entre
  les règles de base pour qu'un flot sur l'une ne prive pas les autres. Une règle qui
  dépasse sa part n'est plus enregistrée, et une détection « Corrélation incomplète » le
  dit avec les autres détections (journaux texte compris) ;
- sudo écrit ses champs dans un ordre fixe mais n'échappe ni le répertoire courant ni la
  commande : une ligne où `USER=` ou `COMMAND=` apparaît deux fois se lit de deux
  façons, et rien ne dit laquelle est la bonne. Elle est marquée `sudo_ambiguous`, et
  une règle de la plateforme (`rules/sudo.yml`) la signale. `COMMAND` contient alors
  tout ce qui suit le premier `COMMAND=`, pour qu'une règle sur son contenu voie les
  deux lectures. sudo coupe aussi une ligne trop longue en plusieurs, les suivantes
  commençant par `(command continued)` : la suite d'une commande est gardée comme telle,
  et une suite qui contient des champs (la coupure est tombée avant `USER=`, ou juste
  avant un séparateur) est lue et marquée ambiguë, comme une première ligne qui a des
  champs mais pas de `COMMAND=` ;
- quand le nom que le programme se donne (`SYSLOG_IDENTIFIER`) n'est pas celui que le
  noyau lui connaît (`_COMM`), ce dernier est gardé dans `comm` : un `logger -t sshd` se
  voit ;
- les règles s'appliquent selon le service : `syslog` pour toutes les entrées, `auth` pour
  les facilités `auth` et `authpriv` (ce qu'un démon syslog range dans `auth.log`), puis
  `sshd`, `sudo`, `cron`… selon le programme ;
- la ligne brute, celle que lisent les règles à mots-clés, est reconstruite :
  `2026-11-30T08:15:10.000000Z machine sshd[2301]: message`.

**Ne pas compter deux fois.** Sur Ubuntu et RHEL, rsyslog recopie dans `auth.log` ou
`messages` ce que journald reçoit. Lire les deux doublerait chaque message, et les règles
de corrélation (force brute SSH : vingt échecs en dix minutes) se déclencheraient à dix.
Les fichiers de journald sont donc lus en dernier, et une entrée est écartée quand une
ligne d'un journal texte a le même programme et le même message, écrite entre deux
secondes avant et trente secondes après le moment où le programme l'a émis
(`_SOURCE_REALTIME_TIMESTAMP`). rsyslog date une ligne quand il la reçoit, et au
démarrage il se lance bien après journald : sur la machine de mesure, 95 800 jumeaux
sont dans la même seconde à deux près, 6 000 suivent de deux à douze secondes, 1 200 de
treize à trente. Chaque ligne texte n'écarte qu'une entrée, la plus proche d'abord : les
comptes restent justes même quand des messages identiques se suivent. Le nombre
d'entrées écartées figure dans le compte rendu de l'analyse.

## Conséquences

- Une machine qui n'a que journald a désormais ses connexions, ses commandes sudo et ses
  tâches cron dans la timeline, et les règles Sigma Linux s'y appliquent.
- Les lignes syslog portent une heure locale. Si le fuseau de la machine n'est pas dans la
  collecte, elles sont placées en UTC : les heures ne correspondent plus à celles de
  journald, les doublons ne sont pas reconnus et chaque message apparaît deux fois, à deux
  heures différentes.
- Le rapprochement garde en mémoire une empreinte par ligne texte, jusqu'à cinq millions.
  Au-delà, les lignes suivantes ne sont plus comparées et le compte rendu le dit.
- La compression XZ, celle des anciennes versions de systemd (LZ4 puis zstd l'ont
  remplacée), n'est pas décodée : les champs concernés (ceux de plus de 512 octets)
  manquent, et sont comptés.
- Les enregistrements d'audit du noyau que journald reçoit (`_TRANSPORT=audit`) sont
  traités comme des lignes syslog. Les règles `service: auditd` ne s'y appliquent pas :
  elles attendent les champs de `audit.log`.
- Les journaux scellés (Forward Secure Sealing) sont lus, mais le scellement n'est pas
  vérifié.
- Le journal est lu après les journaux texte. Si la timeline atteint sa limite
  ([ADR 0008](0008-protection-du-disque.md)) avant, ses entrées sont
  évaluées par les règles mais ne sont pas copiées.

## Vérification

- Les fichiers de test sont de vrais journaux, écrits par systemd 257 à partir d'entrées
  fictives, dans six variantes (compacte ou non ; zstd, LZ4, XZ, sans compression). La
  façon de les refaire est dans `backend/internal/journald/testdata/`.
- Le lecteur a été comparé à `journalctl -o json --all` sur les huit journaux d'une
  machine Ubuntu (systemd 259 ; fichiers en cours d'écriture, archivés et mal fermés) :
  118 000 entrées et 2,5 millions de champs, sans écart.

## Alternatives écartées

- **`journalctl` dans l'image** : ajoute systemd et ses bibliothèques à l'image pour un
  format qui se lit en quelques centaines de lignes, et lance un processus par fichier.
- **Suivre les index du fichier** : plus proche de ce que fait systemd, mais dépend de
  structures qu'une copie à chaud laisse incohérentes.
- **Garder les deux exemplaires d'un message** : les compteurs et les corrélations
  seraient faux sur toutes les machines qui ont rsyslog.
- **Écarter le journal dès qu'un journal texte existe** : le journal couvre souvent une
  autre période que les fichiers texte, et contient ce que rsyslog filtre.
