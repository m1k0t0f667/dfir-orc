# 0015. Valeurs rares entre machines (stacking)

- Statut : Acceptée
- Date : 2026-12-07

## Contexte

Dans un parc homogène, un attaquant se repère souvent par ce qui n'existe que
chez lui : un service installé sur un seul serveur, une tâche planifiée
inconnue des autres postes, un exécutable lancé depuis un profil. Cette
technique (*stacking*, ou *least frequency of occurrence*) ne demande aucune
règle : elle compare les machines entre elles.

Les dossiers regroupent déjà plusieurs machines (ADR 0009) et leurs
événements sont en base avec leurs champs d'origine (`events.data`, JSON).
Les noms de colonnes varient selon l'outil : Velociraptor, DFIR-ORC ou les
moteurs de journaux de la plateforme.

## Décision

La plateforme empile les valeurs d'**un champ d'un artefact** sur toutes les
machines d'un dossier :

- `GET /api/cases/{id}/stack/fields?artifact=…` échantillonne 1 000 lignes
  de l'artefact. Il liste les champs scalaires, y compris un niveau
  d'imbrication (`fields.cmdline` des journaux Linux), avec leur taux de
  remplissage. Il suggère le plus parlant : d'abord une liste de priorité
  (`PathName`, `Command`, `Executable`, `FullPath`…), sinon le champ bien
  rempli le plus varié, jamais un horodatage.
- `GET /api/cases/{id}/stack?artifact=…&field=…` regroupe les valeurs sans
  tenir compte de la casse. Il ne garde que celles présentes sur au plus
  `max_hosts` machines (1 par défaut), et les trie de la plus rare à la
  moins rare. Pour chaque valeur, il donne les machines, le nombre
  d'occurrences, et la première et la dernière date.
- Une machine importée deux fois ne compte qu'une fois (nom d'hôte, sinon
  nom de la collecte).
- Avec `normalize=1`, réglage par défaut de l'interface, les segments qui
  varient sans changer le sens sont remplacés avant le regroupement :
  répertoire de profil (`\Users\x\`, `/home/x/`), GUID, identifiants
  hexadécimaux longs.
- Le chemin du champ est transmis en segments (`field=fields&field=cmdline`)
  et passé en paramètre à PostgreSQL (`data #>> $3`) : aucun nom de champ
  n'est interpolé dans la requête.

L'interface ajoute un onglet « Valeurs rares » au dossier, avec un bouton
« Pivoter » sur chaque valeur. Le serveur MCP expose `stack_values`.

## Conséquences

- Le résultat n'a de sens que sur des machines comparables. Sous trois
  machines ayant l'artefact, l'interface le signale.
- Le calcul se fait à la demande, sans table dédiée : sur des dossiers de
  plusieurs millions d'événements, une requête balaie tout l'artefact des
  machines du dossier. L'index `(collection_id, artifact)` limite la
  lecture à cet artefact.
- Le champ suggéré est une heuristique. L'analyste peut toujours en choisir
  un autre.

## Alternatives écartées

- **Profils figés par artefact** (une liste codée de colonnes par outil) :
  fragiles face aux variations de version des collecteurs, et muets pour
  les CSV DFIR-ORC ou les artefacts personnalisés.
- **Table d'agrégats précalculés à l'analyse** : plus rapide à l'affichage,
  mais impose de choisir les champs à l'avance et de recalculer à chaque
  nouvelle collecte du dossier.
- **Rareté sur l'ensemble de la plateforme** : mélangerait des parcs sans
  rapport entre eux. Le dossier est la bonne unité de comparaison.
