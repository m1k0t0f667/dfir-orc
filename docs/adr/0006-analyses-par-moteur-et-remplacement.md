# 0006. Une analyse par moteur, le dernier passage remplace le précédent

- Statut : Acceptée
- Date : 2026-11-23 (décision prise au lancement du projet)

## Contexte

Une collecte est analysée par plusieurs moteurs indépendants (timeline,
Hayabusa, Chainsaw, YARA, logs web) qui avancent à des vitesses différentes et
peuvent être relancés séparément, notamment après une mise à jour de règles
(ADR 0004).

## Décision

- Chaque moteur produit un **passage** (`analysis_runs`) qui écrit ses
  événements (`events`) et ses détections (`findings`) rattachés à ce passage.
- Quand un passage **réussit**, il **remplace** les résultats des passages
  précédents du même moteur sur la même collecte (suppression des anciennes
  lignes). Quand il **échoue**, ses résultats partiels sont supprimés et les
  précédents restent.
- Les écritures se font par `COPY` en lots.

## Conséquences

- Les résultats affichés correspondent toujours à une seule version de règles
  par moteur ; pas de doublons après relance.
- **Les identifiants de lignes ne sont pas stables** : une détection ou un
  événement change d'`id` à chaque passage. Tout ce qui doit survivre à une
  relance (tri, commentaires, correspondances d'IOC) doit être indexé par une
  clé dérivée du contenu, pas par l'`id` (voir ADR 0010 et 0011).
- Les suppressions massives laissent de l'espace vide dans les tables, réutilisé
  ensuite par PostgreSQL (le compactage `VACUUM FULL` n'est pas nécessaire en
  fonctionnement normal).

## Alternatives écartées

- **Accumuler les résultats de tous les passages** : historique complet, mais
  doublons, volumes multipliés et filtres « dernier passage » partout.
