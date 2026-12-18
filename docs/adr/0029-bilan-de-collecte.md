# 0029. Bilan de collecte

- Statut : Acceptée
- Date : 2026-12-18

## Contexte

Une collecte qui ne contient pas une trace ne prouve rien tant qu'on ne sait pas si le
collecteur l'a cherchée et s'il a réussi. Jusqu'ici, la plateforme ne montrait que l'état
de l'import (extraite, en échec) et les archives protégées. Elle ne disait pas, pour
chaque commande ou artefact demandé, s'il avait été **collecté**, **introuvable** ou en
**échec**.

Les collecteurs écrivent pourtant cette information à côté de leurs résultats :

- DFIR-ORC écrit `ORC_<type>_<machine>_<horodatage>_Outcome.json` à côté des archives
  `ORC_*.7z`. Ce fichier donne chaque jeu de commandes (archive), chaque commande, son
  code de sortie et ses heures de début et de fin. Une commande sans code de sortie a été
  interrompue (délai `archive_timeout` dépassé). Chaque GetThis ajoute à son archive
  `Statistics.json` : le nombre de correspondances de chaque règle `ntfs_find`. Sa sortie
  console (`GetThis_*.log`) signale les fichiers trouvés mais écartés par une limite de
  taille ou de nombre, et son journal (`*.dev.log`) les copies en échec (`[FAILED]`).
- UAC écrit `uac.log` : une section `Parsing <artefact>` par artefact, les commandes
  lancées (`CMD`) avec leur sortie d'erreur, les erreurs (`ERR`) et les conditions non
  remplies.
- Le collecteur hors ligne de Velociraptor écrit `collection_context.json` : les
  artefacts demandés, ceux qui ont renvoyé des lignes, et un statut par requête
  (`query_stats`) avec son message d'erreur.

## Décision

- Un onglet « Bilan » de la collecte, une route `GET /api/collections/{id}/report` et un
  outil MCP `collection_report` présentent ces informations sous une forme commune :
  des groupes (archive DFIR-ORC, catégorie UAC, artefacts Velociraptor), des éléments
  (commande, artefact) et, sous un GetThis, ses règles de recherche.
- Statuts : collecté, partiel, introuvable, échec, interrompu, non applicable, inconnu.
  - DFIR-ORC : code de sortie 0 = collecté, autre = échec, absent = interrompu. Une règle
    GetThis sans correspondance est introuvable. Un GetThis avec des fichiers écartés par
    une limite ou en échec de copie est partiel.
  - UAC : `ERR` = échec. Une commande dont la sortie d'erreur ne dit que « introuvable »
    (`No such file or directory`…) ne trouve pas sa cible. Un artefact dont toutes les
    commandes sont dans ce cas est introuvable. Un artefact sans commande, avec une
    condition non remplie, est non applicable.
  - Velociraptor : statut de requête non `OK` = échec, artefact avec des résultats =
    collecté, sinon introuvable.
- Le bilan est relu dans les fichiers extraits à chaque demande, sans table. Il suit donc
  le déverrouillage des archives protégées (ADR 0014) et vaut aussi pour les collectes
  importées avant cette décision.

## Conséquences

- L'analyste voit ce qui manque avant de conclure à l'absence d'une trace. L'agent MCP
  peut faire de même.
- Sans le fichier Outcome, les codes de sortie DFIR-ORC sont inconnus. Le bilan se limite
  alors aux statistiques GetThis et le signale. Il faut joindre l'Outcome à l'envoi.
- UAC ne journalise les sorties vides qu'en mode débogage. Sans `--debug`, un artefact
  « collecté » a pu ne rien produire. La note du bilan le rappelle.
- Une archive protégée et non déverrouillée cache les statistiques de ses GetThis.
- La lecture parcourt l'arborescence extraite à chaque demande, ce qui coûte de l'ordre de
  la seconde sur une très grosse collecte. Un cache sera à ajouter si cela gêne.

## Alternatives écartées

- **Calculer le bilan à l'import et le stocker dans les métadonnées** : il faudrait le
  recalculer après un déverrouillage, et réimporter les anciennes collectes pour l'obtenir.
- **Déduire l'introuvable des fichiers présents** (comparer la configuration du
  collecteur à `GetThis.csv`) : la configuration n'est pas toujours connue de la
  plateforme, alors que les statistiques GetThis donnent directement le nombre de
  correspondances par règle.
