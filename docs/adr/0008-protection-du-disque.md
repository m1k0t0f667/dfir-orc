# 0008. Protection du disque et volume de la timeline

- Statut : Acceptée
- Date : 2026-11-23

## Contexte

Le premier passage « logs web » sur CMNSMS a inséré environ 8 millions
d'événements et rempli le disque ; PostgreSQL, sur le même disque, s'est arrêté
(PANIC). Les journaux d'accès sont dominés par des requêtes de lecture banales
qui n'apportent rien à la timeline.

## Décision

- **Garde-fou disque** : en dessous de `MIN_FREE_GB` d'espace libre (5 Go par
  défaut) sur le volume de données, l'ingestion et les analyses s'arrêtent
  proprement. Le contrôle a lieu à l'ingestion, au démarrage de chaque passage et
  avant chaque lot écrit dans `events`.
- **Indexation sélective des logs web** : un GET/HEAD réussi (statut absent ou
  inférieur à 400) est évalué par les règles mais n'est pas copié dans la
  timeline. Les fichiers en double sont ignorés.
- **Plafond** de 3 millions d'événements par passage de timeline.

## Conséquences

- Un passage peut échouer pour « espace disque insuffisant » : c'est voulu, la
  base reste saine.
- La timeline ne contient pas tout le trafic web ; les fichiers bruts restent
  consultables et téléchargeables dans l'onglet Fichiers.

## Alternatives écartées

- **Volume séparé pour PostgreSQL** : recommandé en production mais dépend de
  l'hôte ; le garde-fou protège dans tous les cas.
