# 0032. Activité et tâches, par dossier

- Statut : Acceptée
- Date : 2026-12-23

## Contexte

L'étape 8 de la refonte de l'interface ([direction](../design/refonte-ui/direction.md))
ajoute deux choses : une liste des dossiers qui dit ce qu'il reste à faire dans chacun, et
un panneau « Activité » qui dit ce qui attend l'analyste, ce qui tourne et ce qui vient de
finir.

Les tâches (extraction, analyse, construction d'un collecteur, mise à jour des sources)
sont dans une file commune, dans la base `dfirlab`. `GET /api/jobs` la rendait entière à
tout compte connecté, avec le texte des erreurs. Or une erreur d'extraction ou d'analyse
peut nommer un fichier ou une machine, et depuis l'ADR 0021 ces noms ne sortent pas du
dossier.

## Décision

**Une tâche appartient au dossier de ce qu'elle traite.** Sa charge utile porte le numéro
d'une collecte ou d'un collecteur ; le registre `case_items` donne le dossier. Une tâche
sans l'un ni l'autre (sources, règles) est à la plateforme, et tout compte la voit : elle
ne dit rien d'une preuve.

**`GET /api/activity`** rend trois listes, pour les dossiers dont le compte est membre :

- *ce qui attend* : les collectes prêtes dont une archive protégée attend son mot de
  passe, seulement à qui peut le donner (`collections.write`) ;
- *ce qui tourne* : tâches en cours, puis en file ;
- *ce qui vient de finir* : les dix dernières des 24 heures, avec la première ligne de
  l'erreur.

Une tâche dont la collecte a été supprimée depuis n'y figure pas. Les noms (collecte,
machine, collecteur, moteur) sont lus dans la base de chaque dossier au moment de la
réponse : la file commune ne garde toujours que des numéros.

**`GET /api/jobs` suit la même règle.** Un membre lit les tâches de ses dossiers, erreur
comprise. Qui peut voir tous les dossiers (`cases.admin`) voit aussi les autres tâches,
sans leur erreur : il sait qu'une tâche a échoué, et rejoint le dossier pour en lire la
cause, ce qui est journalisé.

**La liste des dossiers compte des règles.** `GET /api/cases` ajoute, par dossier : les
règles qui ont une détection ouverte critique ou élevée, les règles qui ont une détection
que personne n'a regardée (`to_triage`), les machines, les membres et la date de la
dernière activité (dernière entrée du journal du dossier, dernière analyse, dernière
collecte). Ces chiffres sortent du cache des compteurs par dossier ; écrire dans le journal
du dossier le périme.

## Conséquences

- Pas d'avancement en pourcentage : une tâche ne publie pas où elle en est. Le panneau
  montre depuis quand elle tourne.
- Pas de notification poussée : l'interface interroge `/api/activity` toutes les 20
  secondes, toutes les 3 secondes tant que le panneau est ouvert ou qu'une tâche tourne.
- La liste des tâches d'un administrateur qui n'est membre d'aucun dossier montre des
  échecs sans cause. C'est voulu.
- Lire l'activité ouvre la base de chaque dossier qui a une tâche récente. Sur une
  plateforme à plusieurs centaines de dossiers actifs à la fois, ce coût est à mesurer.
- Les compteurs par règle ne sont à jour qu'après une écriture qui périme le cache : tri,
  analyse, import, entrée au journal. C'était déjà vrai des compteurs de détections.
