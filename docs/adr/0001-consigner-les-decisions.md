# 0001. Consigner les décisions d'architecture

- Statut : Acceptée
- Date : 2026-11-23

## Contexte

DFIR Lab a été construit vite, par itérations, en réponse aux besoins d'enquêtes
réelles (CMNSMS, PHP2Shell). Plusieurs choix structurants ne sont visibles que
dans le code ou dans l'historique des conversations : pourquoi une file de jobs
dans PostgreSQL, pourquoi un moteur Sigma maison, pourquoi chaque passage
d'analyse efface le précédent. Sans trace écrite, ces choix seront remis en
cause ou cassés par mégarde.

## Décision

Les décisions d'architecture sont consignées sous forme d'ADR (Architecture
Decision Records) dans `docs/adr/`, selon les règles du [README](README.md). Les
ADR 0002 à 0008 documentent a posteriori le socle existant ; les suivantes sont
écrites avant le code qu'elles décrivent.

## Conséquences

- Chaque changement structurant ajoute une ADR dans la même branche que le code.
- Les revues peuvent s'appuyer sur l'ADR plutôt que de deviner l'intention.
- Coût : quelques minutes d'écriture par décision.

## Alternatives écartées

- **Documentation dans le README** : le README décrit l'état actuel, pas le
  raisonnement ni les options rejetées ; il deviendrait illisible.
- **Wiki externe** : se désynchronise du code et n'est pas relu en revue.
