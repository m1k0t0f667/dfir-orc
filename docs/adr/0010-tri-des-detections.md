# 0010. Tri des détections indépendant des passages d'analyse

- Statut : Acceptée
- Date : 2026-11-23

## Contexte

Les analystes doivent pouvoir qualifier une détection (à traiter, vrai positif,
faux positif, bénin), la commenter, l'attribuer à quelqu'un, et ne plus voir les
faux positifs connus. Ce travail doit survivre aux relances.

Or, d'après l'ADR 0006, chaque passage réussi **supprime et réécrit** les
détections de son moteur. Après une mise à jour de règles avec relance
automatique (ADR 0004), toutes les détections changent d'`id`. Un statut stocké
sur la ligne `findings`, ou référencé par son `id`, serait perdu.

## Décision

**Empreinte stable.** Chaque détection reçoit une colonne `fingerprint`,
calculée par PostgreSQL (trigger `BEFORE INSERT`, actif aussi pour `COPY`) :

```
md5(engine | rule_id, ou rule_title si absent | ts en millisecondes | host | target)
```

La même alerte reproduite par un nouveau passage a la même empreinte. Les
détections existantes sont complétées par la migration.

**Tri par empreinte.** Le tri vit dans une table séparée,
`finding_triage (collection_id, fingerprint)` : statut, note, analyste assigné,
auteur et date de la dernière modification. Elle n'est jamais touchée par les
passages d'analyse. Statuts : `new` (à traiter, implicite en l'absence de
ligne), `in_progress`, `true_positive`, `false_positive`, `benign`.

**Suppressions par règle.** Pour un faux positif récurrent, on crée une
`finding_suppressions` : moteur et titre de règle, avec en option une machine,
une valeur contenue dans la cible, et une portée (un dossier, ou toute la
plateforme). Les détections correspondantes, **y compris celles des passages
futurs**, prennent le statut effectif `suppressed`, sauf si elles ont un tri
explicite.

**Statut effectif** = tri explicite, sinon `suppressed` si une suppression
s'applique, sinon `new`. Il est calculé par la vue `findings_triaged`. Les listes
masquent par défaut les statuts « clos » (`false_positive`, `benign`,
`suppressed`), avec un filtre pour les afficher.

Le tri est possible en masse : une sélection de détections, ou toutes les
détections d'une règle sur une collecte ou un dossier. Chaque changement est
inscrit au journal d'audit.

## Conséquences

- Le tri survit aux relances, aux mises à jour de règles et à la
  ré-extraction d'une collecte.
- Si une nouvelle version de règle change l'heure, la cible ou le titre d'une
  alerte (sans `rule_id`), l'empreinte change et l'alerte revient « à traiter ».
  C'est le comportement souhaité : l'alerte n'est plus la même.
- Plusieurs détections identiques (même règle, même instant, même cible)
  partagent un tri. Elles sont indiscernables pour l'analyste.
- Les compteurs par sévérité des listes de dossiers et du tableau de bord ne
  comptent plus que les détections ouvertes.
- La liste des analystes assignables passe par un annuaire minimal
  (`GET /api/users/directory`) accessible à tous les rôles.

## Alternatives écartées

- **Colonnes de tri sur `findings`** : perdues à chaque passage (ADR 0006).
- **Recopier le tri d'un passage à l'autre en Go** : plus fragile, et ne
  couvrirait pas les suppressions de règles pour les alertes futures.
- **Empreinte calculée en Go** : il faudrait reproduire le calcul à l'identique
  dans la migration SQL pour les lignes existantes. Le trigger garantit un seul
  calcul.
