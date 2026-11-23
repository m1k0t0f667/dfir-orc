# 0009. Recherche transverse à l'échelle du dossier

- Statut : Acceptée
- Date : 2026-11-23

## Contexte

Timeline et détections ne se consultent aujourd'hui que collecte par collecte.
Sur CMNSMS, reconstituer le passage d'un attaquant entre s75, s92, s93 et s94
oblige à ouvrir quatre onglets et à recouper les heures à la main. La question
type est : « cette IP, cette URL, ce compte : où et quand apparaissent-ils, sur
toutes les machines du dossier ? ».

La table `events` contient environ 2 millions de lignes, indexées par
`(collection_id, ts)` et par trigrammes sur `message`.

## Décision

Le **dossier** devient l'unité d'enquête. L'API expose, pour un dossier :

- `GET /api/cases/{id}/timeline` : la timeline fusionnée de toutes ses
  collectes, chaque événement portant sa machine (`collection_id`, nom,
  `hostname`). Mêmes filtres que la timeline d'une collecte (texte, artefact,
  période, ordre) plus un filtre par collecte.
- `GET /api/cases/{id}/findings` et `/findings/summary` : les détections de
  toutes les collectes, avec la machine et le statut de tri (ADR 0010). Le
  résumé par règle indique sur combien de machines la règle a déclenché.
- `GET /api/cases/{id}/search?q=` : le **pivot**. Pour un indicateur, il renvoie
  par machine le nombre d'événements et de détections qui le contiennent, avec
  la première et la dernière apparition. C'est la vue « l'IP a touché s92 puis
  s75 neuf secondes plus tard ».

**Exécution des requêtes** : la timeline fusionnée ne trie pas l'ensemble des
événements du dossier. Elle lit chaque collecte dans l'ordre de l'index
`(collection_id, ts)` avec une limite de `offset + limit` lignes
(`CROSS JOIN LATERAL`), puis fusionne ces listes déjà triées. Le coût dépend de
la page demandée, pas de la taille du dossier. La profondeur de pagination est
plafonnée à 10 000 lignes ; au-delà, on resserre la période. Les comptages sont
plafonnés comme dans la timeline d'une collecte.

La recherche porte sur `message` (index trigrammes), comme la timeline
existante. Le contenu détaillé (`data`) n'est pas parcouru par la recherche
interactive : trop coûteux sans index.

## Conséquences

- Une collecte doit être **rattachée au dossier** pour apparaître dans ses
  vues. Les collectes importées sans dossier restent visibles individuellement.
- Pas de nouvel index ni de changement de schéma pour cette partie.
- Le pivot lance deux agrégats par requête, qui restent rapides grâce à l'index
  trigrammes tant que le terme recherché fait au moins trois caractères. Un
  terme plus court est refusé.

## Alternatives écartées

- **Tri global `ORDER BY ts` sur tout le dossier** : simple, mais trie des
  centaines de milliers de lignes à chaque page.
- **Index `events(ts)` seul** : aide la première page mais pas les filtres par
  dossier ; il ajoute de l'écriture à chaque `COPY`.
- **Moteur de recherche externe** : écarté par l'ADR 0002.
