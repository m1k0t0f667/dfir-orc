# 0031. Densité de la timeline

- Statut : Acceptée
- Date : 2026-12-22

## Contexte

L'étape 6 de la refonte de l'interface ([direction](../design/refonte-ui/direction.md))
pose au-dessus de la timeline une piste par machine : combien d'événements dans chaque
tranche de la période, et où tombent les détections graves. L'analyste y voit où
l'activité se concentre, et choisit une période en glissant dessus.

Il faut pour cela compter les événements par machine et par tranche de temps. Un dossier
tient des millions d'événements (ADR 0009), et la question était ouverte depuis la
maquette : calculer à la demande, ou tenir un décompte à jour à l'import.

## Décision

**À la demande, sur l'index existant.** `GET /api/cases/{id}/timeline/density` et
`GET /api/collections/{id}/timeline/density` prennent une période (`from`, `to`) et un
nombre de tranches (`buckets`, 120 par défaut, 480 au plus). Pour chaque collecte, une
requête regroupe les événements par `date_bin` sur l'index `events(collection_id, ts)`,
lu sans aller à la table. Quatre collectes sont interrogées à la fois : le pool d'un
dossier tient 8 connexions, la moitié reste aux autres écrans.

**Les pistes ne suivent que la période.** Ni le texte cherché, ni l'artefact, ni la
machine choisie ne les changent : elles montrent l'activité d'ensemble, et l'index
suffit. Filtrer par artefact obligerait à lire la table.

**Sans période, l'étendue utile.** Une collecte contient presque toujours quelques dates
absurdes (1601, 1970, une horloge en 2099) qui écraseraient tout le reste. Sans `from` ou
sans `to`, la borne manquante vient des événements eux-mêmes, en écartant 1/200 des
événements datés de chaque collecte à chaque extrémité. Trois parcours du même index :
un décompte, puis les deux extrémités par `OFFSET`. La liste, elle, garde tous les
événements : ceux des extrémités existent toujours, ils sont seulement hors des pistes.
Demander explicitement `from=1600-01-01` les montre.

**Les détections marquées** sont les détections ouvertes (à traiter, en cours, vrai
positif) de sévérité critique ou élevée, lues dans `findings_triaged` : une règle masquée
ou une détection classée ne marque plus rien. La réponse donne, par machine, les numéros
des tranches concernées.

**La réponse** : la période retenue (`from`, `to`), le nombre et la durée des tranches,
puis par collecte son nom, sa machine, le total et les décomptes. Une collecte sans
événement daté a une piste vide ; s'il n'y en a aucune dans le périmètre, `from` et `to`
sont nuls. Le calcul est abandonné après 20 secondes, avec un message qui demande de
resserrer la période.

## Mesures

PostgreSQL 18, 6 millions d'événements sur 5 collectes (85 % étalés sur trois ans, 15 %
sur trois jours, lignes de 350 octets), hôte de test à 12 cœurs, après `VACUUM` :

| Requête | Durée |
|---|---|
| Une collecte (1,2 M d'événements), trois ans | 240 ms |
| Une collecte, trois jours (300 000 événements) | 57 ms |
| Une collecte, une heure (4 000 événements) | 1 ms |
| Étendue utile d'une collecte | 73 ms |
| Les cinq collectes, trois ans, l'une après l'autre | 1,2 s |
| Les cinq collectes, trois ans, quatre à la fois | 0,55 s |

La première écriture, avec `width_bucket(extract(epoch from ts), …)`, prenait 3,5 s pour
la même réponse : `extract` rend un `numeric`, et l'arithmétique `numeric` coûte plus que
la lecture de l'index. `date_bin` reste en entiers.

Juste après un import, avant que l'autovacuum ait marqué les pages visibles, la lecture
retourne à la table : 3,7 s pour les cinq collectes sur trois ans, 1 s sur trois jours.
C'est transitoire, et la liste n'attend pas les pistes.

## Alternatives écartées

- **Table de décompte par heure, tenue à l'import.** Réponse en millisecondes quelle que
  soit la taille. Mais les événements sont écrits et retirés à plusieurs endroits
  (chaque moteur, la relance d'une analyse, la purge, le déplacement d'une collecte) : un
  décompte faux serait pire qu'un décompte lent, et il faudrait une tranche plus fine
  que l'heure pour une période d'une heure. À reprendre si un dossier réel dépasse
  quelques secondes.
- **Compter dans le navigateur** sur les événements chargés : la liste n'en tient que
  200.
- **Un seul `GROUP BY` sur toutes les collectes** : 1,25 s au lieu de 0,55 s, PostgreSQL
  ne parallélisant pas ce plan de lui-même.

## Conséquences

- Aucun changement de schéma, rien à maintenir à l'import ni à la purge.
- Le coût croît avec le nombre d'événements **dans la période** : l'étendue entière d'un
  très gros dossier (30 millions d'événements) demandera quelques secondes. Les pistes
  se chargent à part de la liste et peuvent être repliées.
- Les pistes ne disent rien de l'effet d'un filtre de texte ou d'artefact.
- Les mesures viennent d'un jeu synthétique. Elles restent à refaire sur un dossier
  réel, dont les lignes sont plus larges.
