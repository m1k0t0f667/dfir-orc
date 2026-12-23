# 0027. Arbre des processus

- Statut : Acceptée
- Date : 2026-12-16

## Contexte

Pour remonter une attaque, l'analyste part d'un processus suspect (un `cmd.exe` lancé par
`w3wp.exe`, un PowerShell encodé) et doit retrouver qui l'a lancé, ce qu'il a lancé à son
tour et sous quel compte. Ces informations sont éparpillées : Sysmon (événements 1 et 5),
Security (4688 et 4689, souvent seule source disponible car la collecte DFIR-ORC par défaut
ramène les journaux EVTX), et les listes de processus de l'analyse mémoire (pslist, psscan,
cmdline). La timeline les montre ligne à ligne, sans lien de parenté.

## Décision

- Un moteur d'analyse `processes` reconstruit l'arbre à partir de trois sources :
  - les EVTX Sysmon et Security de la collecte, lus directement
    (`www.velocidex.com/golang/evtx`) : on ne dépend pas de Hayabusa ni de la timeline,
    qui ne garde pas tous les champs ;
  - les processus que l'analyse mémoire a écrits dans la timeline. Le moteur est donc
    relancé à la fin de chaque analyse mémoire réussie.
- Rattachement d'un processus à son parent :
  - par `ProcessGuid` quand Sysmon le fournit ;
  - sinon par machine + PID parent + heure de début antérieure, en prenant le processus
    vivant à ce moment (gère la réutilisation des PID).
  - Un même processus vu par plusieurs sources (Sysmon et 4688, pslist et psscan) est
    fusionné : même machine, même PID, début à ±2 s, même image.
  - Sur une image Linux, psscan ne donne pas d'heure de début et renvoie chaque fil
    d'exécution sous le numéro de son processus : un processus que pslist connaît prend
    l'heure de pslist, et les fils ne sont pas des nœuds de l'arbre. Sans cela chaque
    processus apparaissait deux fois.
  - Un parent absent des journaux (lancé avant leur rotation) est **déduit**, avec son
    PID et, quand 4688 le donne, son image. Il est affiché comme tel.
- Le résultat est calculé une fois, au moment de l'analyse, et stocké dans la table
  `processes` de la base du dossier (un nœud par processus, `parent_node`, sources,
  signalements, références aux enregistrements d'origine). L'interface lit cette table :
  ancêtres et descendants par requêtes récursives, enfants chargés à la demande.
- Signalements simples, à la manière des règles Sigma courantes :
  - enfant d'un serveur web ou SQL (détection haute) ;
  - enfant d'Office ou de la messagerie (moyenne) ;
  - PowerShell encodé ou téléchargement ;
  - exécution depuis un dossier inscriptible ;
  - binaire système hors de son dossier.
  Les deux premiers créent une détection qui renvoie vers l'arbre.
- Pour un processus descendant d'un serveur web, l'arbre affiche les requêtes HTTP
  journalisées dans les 2 minutes précédant son lancement. Ce sont celles que l'analyse
  des journaux web a copiées dans la timeline, pour retrouver l'appel au web shell.
- Onglet « Processus » de la collecte :
  - recherche sur l'image et la ligne de commande, filtres par signalement et par machine ;
  - arbre centré sur le processus choisi, avec ses ancêtres jusqu'à la racine et ses
    descendants sur trois niveaux, dépliables ;
  - détail complet d'un processus dans un panneau latéral.

## Conséquences

- Sans Sysmon ni audit 4688 activé, et sans image mémoire, il n'y a pas d'arbre : le
  moteur se termine en « ignoré » avec la raison. L'audit 4688 sans la ligne de commande
  (réglage par défaut de Windows) donne un arbre sans arguments.
- Le rattachement par PID est une déduction : un parent mort avant le lancement de
  l'enfant, ou des journaux incomplets, peuvent donner un parent déduit au lieu du vrai.
  Les sources de chaque processus restent visibles pour en juger.
- Les journaux sont plafonnés à 3 millions d'enregistrements par collecte ; au-delà,
  l'arbre est partiel et l'analyse le signale.
- Les requêtes web rapprochées ne couvrent que ce que l'analyse web met en timeline (pas
  les GET réussis). Une vue d'investigation des requêtes HTTP viendra compléter ce point.
