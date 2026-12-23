# 0012. Moteur Sigma pour les journaux système Linux

- Statut : Acceptée
- Date : 2026-12-07

## Contexte

Hayabusa et Chainsaw n'évaluent que des EVTX. Pour les machines Linux, les
détections se limitaient à YARA et aux logs web : rien sur les connexions SSH,
sudo, cron ou auditd, alors que SigmaHQ publie environ 80 règles
`product: linux` hors catégories EDR (`service: auditd`, `sshd`, `sudo`, `auth`,
`cron`, `syslog`, `vsftpd`, `clamav`, `guacamole`, ou sans service).

## Décision

- Un moteur `linuxlogs` découvre `auth.log`/`secure`, `syslog`/`messages`/
  `kern.log`/`daemon.log`/`user.log`, `cron`, `audit.log`, `vsftpd.log`
  (rotations `.N`, `-AAAAMMJJ`, `.gz`) sous un répertoire `log/`, et les
  historiques shell (`.bash_history`, `.zsh_history`…). Les copies identiques
  sont dédoublonnées comme pour les logs web (`internal/logfiles`).
- L'heure syslog (locale, sans année) est placée avec le fuseau de la machine
  lu dans la collecte (`etc/localtime`, `etc/timezone`, `etc/sysconfig/clock`,
  sinon UTC, indiqué) et l'année déduite de la date du fichier. auditd est en
  UTC (epoch).
- Les messages sshd et sudo sont découpés en champs (`user`, `source_ip`,
  `outcome`… ; `USER`, `COMMAND`… pour sudo). Les enregistrements auditd gardent
  leurs clés ; les valeurs hexadécimales sont décodées, `SYSCALL` porte le nom de
  l'appel (format ENRICHED, ou table x86_64/aarch64 en format RAW).
- Le même évaluateur Sigma (ADR 0007) applique les règles `product: linux` sans
  catégorie de la source `sigma-rules`, selon le service, et les règles
  plateforme (`internal/linuxlogs/rules/` : force brute SSH par corrélation
  `event_count`, connexion root). Le chargement des règles est commun aux deux
  moteurs (`analysis/sigmarules.go`).
- Les mots-clés avec modificateurs (`'|all': [...]`), utilisés par des règles
  auditd, sont désormais évalués sur la ligne brute.
- Timeline : toutes les lignes, sauf les enregistrements auditd de bas niveau
  (`SYSCALL`, `PATH`, `CWD`, `PROCTITLE`…) non détectés ; les journaux les plus
  utiles sont lus en premier pour la limite globale de la timeline (ADR 0008).

## Conséquences

- Les règles Linux de SigmaHQ (et des forks ajoutés en source) s'appliquent
  sans outil supplémentaire et suivent les mises à jour.
- Les règles `process_creation`, `file_event` et `network_connection` restent
  sans effet : elles supposent une télémétrie EDR (Sysmon for Linux, eBPF)
  absente des collectes.
- journald (format binaire) n'est pas lu ; seuls les journaux texte le sont.
  (Levé depuis : [ADR 0033](0033-lecture-de-journald.md).)
- Un historique bash sans `HISTTIMEFORMAT` produit des événements non datés.

## Alternatives écartées

- **Chainsaw sur des journaux texte** : Chainsaw ne lit que EVTX, JSON et XML.
- **Convertir en JSON puis Hayabusa** : Hayabusa ne cible que les EVTX.
- **Lire journald avec `journalctl`** : ajoute systemd à l'image ; à
  reconsidérer si des collectes contiennent surtout du journald.
