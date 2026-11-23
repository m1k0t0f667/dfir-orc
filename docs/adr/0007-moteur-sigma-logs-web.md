# 0007. Moteur Sigma intégré pour les logs web

- Statut : Acceptée
- Date : 2026-11-23

## Contexte

Hayabusa et Chainsaw n'évaluent que des EVTX. Les compromissions de serveurs web
Linux (PHP2Shell sur CMNSMS) se lisent dans les journaux Apache, nginx et PHP,
pour lesquels SigmaHQ publie des règles `webserver`, `apache` et `nginx`, et la
détection PHP2Shell demande de corréler un POST répondu 500 avec une erreur PHP
quelques secondes plus tard.

## Décision

- Un moteur `weblogs` analyse les journaux d'accès et d'erreurs (Apache 2.2/2.4,
  nginx, PHP, rotations `.gz`), dédoublonne les fichiers identiques (liens
  symboliques `/etc/httpd/logs` → `/var/log/httpd`) et recale l'heure des
  journaux d'erreurs sans fuseau sur le décalage observé dans les journaux
  d'accès.
- Un évaluateur Sigma écrit en Go (`internal/sigma`) applique les règles SigmaHQ
  de la source `sigma-rules` et les règles plateforme embarquées
  (`internal/weblogs/rules/`) : sélections, modificateurs `contains`,
  `startswith`, `endswith`, `all`, `re`, `cidr`, `exists`, mots-clés, conditions
  complètes, et corrélations Sigma v2 `temporal`, `temporal_ordered`,
  `event_count`.

## Conséquences

- Les règles SigmaHQ mises à jour s'appliquent aux logs web sans dépendance
  supplémentaire.
- L'évaluateur ne couvre pas toute la spécification Sigma : une règle utilisant
  un modificateur inconnu est ignorée et comptée dans les statistiques du
  passage.
- Les règles plateforme se modifient dans le code ; leur empreinte versionne les
  résultats (ADR 0004).

## Alternatives écartées

- **Convertir les règles avec pySigma vers SQL** : ajoute Python à l'image et ne
  gère pas bien les corrélations temporelles.
- **Règles écrites en dur en Go** : perd le bénéfice des mises à jour SigmaHQ.
