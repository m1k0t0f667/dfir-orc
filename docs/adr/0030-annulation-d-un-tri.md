# 0030. Annulation d'un tri

- Statut : Acceptée
- Date : 2026-12-22

## Contexte

L'étape 4 de la refonte de l'interface ([direction](../design/refonte-ui/direction.md))
donne des touches au tri : `V`, `F`, `B`, `E` qualifient la ligne courante et passent à
la suivante. Une touche ne demande pas de confirmation. Il faut donc pouvoir revenir en
arrière, et qu'une touche ne change que ce que l'analyste a sous les yeux.

Deux choses l'empêchaient (ADR 0010) :

- Trier une règle remplaçait le tri de **toutes** ses détections dans le dossier, y
  compris celles que les filtres cachaient et celles déjà qualifiées une par une.
- Rien ne gardait l'état précédent. Une règle peut mélanger des statuts, des
  commentaires et des analystes : l'interface ne peut pas le reconstituer.

## Décision

**Le tri d'une règle suit les filtres de la liste.** `POST /api/findings/triage` accepte,
avec une règle, sa sévérité et un filtre : statuts, analyste, machines, texte cherché. Ils
ont le même sens que dans les listes. Sans filtre, toute la règle est visée, comme avant :
le client MCP et les scripts ne changent pas.

**Le serveur garde l'état précédent.** Chaque changement écrit, dans la base du dossier
et dans la transaction du tri, une ligne `triage_undo` (auteur, date) et une ligne
`triage_undo_rows` par empreinte touchée : son statut, son commentaire, son analyste,
l'auteur et la date de son tri précédent, ou l'absence de tri. Une seule instruction SQL
lit la sélection, garde l'état et écrit le tri : les trois portent sur les mêmes lignes.
La réponse porte le numéro du changement (`undo_id`).

**`POST /api/findings/triage/undo` rend cet état**, avec la permission de trier :

- seul l'auteur du changement peut l'annuler, une seule fois ;
- une détection est rétablie si son tri est encore celui que ce changement a écrit (même
  date, même auteur). Triée de nouveau depuis, par lui ou par un autre, elle garde son
  tri le plus récent et la réponse la compte à part (`skipped`) ;
- une détection qui n'avait pas de tri n'a plus de ligne `finding_triage` ;
- la date et l'auteur d'origine sont rétablis aussi : annuler deux changements de suite,
  du plus récent au plus ancien, ramène deux pas en arrière.

**Conservation.** Les 20 derniers changements de chaque analyste dans un dossier. Les
lignes suivent leur collecte (`ON DELETE CASCADE`) et les deux tables sont réécrites avec
les autres après une suppression (ADR 0021). Le déplacement d'une collecte ne les emporte
pas.

Chaque annulation est inscrite au journal du dossier (`finding.triage.undo`). L'entrée
d'un tri filtré note les statuts, l'analyste et les numéros de collectes du filtre, et
seulement le fait qu'un texte était cherché : ce texte peut citer une preuve, et une
entrée de tri à l'échelle du dossier n'est pas nettoyée quand une collecte est supprimée.

Dans l'interface, `Z` annule le dernier changement fait dans la liste ouverte, tri ou
masquage d'une règle (celui-ci en supprimant la règle de masquage créée). La pile est en
mémoire, par liste : recharger la page la vide.

## Conséquences

- Un statut ou un analyste s'applique au clic ou à la touche. Le bouton « Appliquer à N
  détections » et son avertissement disparaissent : ce qui est trié est ce que la ligne
  compte.
- Trier une règle depuis l'onglet « À traiter » laisse intactes ses détections déjà
  qualifiées. Pour toutes les reprendre, on passe par l'onglet « Toutes ».
- Un tri coûte une écriture de plus par empreinte. Sur une règle de plusieurs centaines
  de milliers de détections, c'est le double de lignes écrites : à mesurer sur un gros
  dossier.
- Un commentaire effacé reste dans `triage_undo_rows` tant que son changement fait partie
  des 20 derniers de son auteur. Il est dans la base du dossier et disparaît avec lui.
- Après un rechargement de page, un changement n'est plus annulable depuis l'interface,
  bien que le serveur le garde. Une route listant les changements annulables le
  permettrait : pas faite, faute de besoin.
- Plusieurs règles sélectionnées font une requête par règle. Si l'une échoue, celles qui
  ont réussi restent annulables ensemble.

## Alternatives écartées

- **Annuler côté client**, en renvoyant l'ancien état : le client ne connaît que la page
  affichée, pas les milliers de détections d'une règle, et écraserait le tri fait par un
  autre entre-temps.
- **Historique complet du tri** (une ligne par changement et par détection, sans limite) :
  utile pour un audit fin, mais il garderait indéfiniment les commentaires effacés. Le
  journal du dossier dit déjà qui a trié quoi.
- **Rétablir sans condition** : annuler effacerait le tri qu'un collègue vient de poser.
- **Confirmer chaque tri de règle** : c'est ce que l'audit de l'interface reprochait, une
  touche par détection ne tient pas avec un dialogue.
