# 0021. Une base et un répertoire par dossier, suppression définitive

- Statut : Acceptée
- Date : 2026-12-15

## Contexte

Un dossier contient les preuves d'un client ou d'un incident. Deux garanties
manquent aujourd'hui : qu'un dossier ne puisse pas en voir un autre, et que sa
suppression efface réellement ses données.

**Séparation.** Tous les dossiers partagent les mêmes tables et les mêmes index ;
seule une clause `WHERE` les distingue. Les droits sont globaux : tout compte, même
lecteur, voit tous les dossiers. `collections.case_id` peut être vide. Les fichiers
sont rangés par collecte (`/data/collections/<id>`), sans niveau dossier.

**Suppression.** Constats sur le code avant cette décision :

- Supprimer un dossier conserve ses collectes et ses collecteurs, détachés
  (`ON DELETE SET NULL`). L'interface l'annonce, mais aucune action ne supprime un
  dossier avec son contenu.
- `deleteCollection` ignore l'erreur de `os.RemoveAll` : l'API répond 204 même si
  des fichiers restent.
- La suppression n'arrête pas les jobs. Si une extraction est en cours, elle continue
  d'écrire sur le disque après la suppression de la ligne, et rien ne nettoie ensuite
  ces fichiers orphelins.
- Des traces restent hors du dossier : noms de dossier, de fichier importé et chemins
  téléchargés dans `audit_log.target`, messages d'erreur dans `jobs` (30 jours),
  journaux des conteneurs (PostgreSQL y écrit la requête et la ligne fautives).

Mesures sur PostgreSQL 18.7 avec les migrations du projet. On cherche dans les
fichiers de la base un marqueur présent dans les données supprimées :

| Situation | Dans les tables | Dans le WAL |
|---|---|---|
| Deux dossiers dans `events`, avant suppression du premier | 200 000 | non mesuré |
| Après `DELETE` du premier + `VACUUM` | **199 842** | non mesuré |
| Une base par dossier, après `DROP DATABASE` | **0** | 797 626 |
| Idem, puis rotation du WAL (34 rotations, 5 s) | **0** | **0** |
| Idem avec `wal_recycle=off`, `min_wal_size=32MB` (1 rotation) | **0** | **0** |

`VACUUM` marque l'espace comme réutilisable, il ne l'efface pas.

## Décision

### 1. Le dossier est l'unité de stockage

- **Base de contrôle** (`dfirlab`) : comptes, sessions, registre des dossiers,
  membres, sources et règles communes, réglages, file de jobs, audit. Aucune preuve.
- **Une base par dossier** (`dfirlab_case_<uuid>`), dans le même serveur PostgreSQL :
  collectes, analyses, événements, détections, tri, IOC et suppressions du dossier,
  collecteurs, audit détaillé. Une connexion ouverte sur un dossier ne peut pas lire
  les tables d'un autre, même si une requête oublie son filtre.
- **Un répertoire par dossier** : `/data/cases/<uuid>/` pour les imports, les fichiers
  extraits, les collecteurs et tous les temporaires.
- Le dossier devient **obligatoire** à l'import et à la création d'un collecteur.
- Le registre attribue les identifiants de collecte et de collecteur : les adresses
  `/collections/{id}` et les outils MCP ne changent pas.

Le code passe par un point unique, `cases.Open(ctx, user, caseID)`, qui vérifie les
droits et rend un accès limité à ce dossier (base + répertoire). Les handlers n'ont
plus de connexion capable de lire les preuves sans passer par là. Les groupes de
connexions s'ouvrent à la demande et se ferment après inactivité.

Ce qui traverse les dossiers est explicite : IOC et suppressions globaux sont copiés
dans chaque base, le tableau de bord lit des compteurs gardés en mémoire et recalculés
quand un dossier change, les listes globales parcourent les dossiers accessibles.

### 2. Accès par dossier

Une table `case_members` donne un rôle par dossier (lecteur, analyste, responsable).
Le rôle global ne sert plus qu'à administrer la plateforme. Un dossier inaccessible
répond 404. Un administrateur non membre peut s'ajouter à un dossier ; l'action est
auditée et visible des membres.

### 3. La suppression est un processus vérifié

Elle est demandée par un responsable ou un administrateur, qui saisit le nom du
dossier. Pas de corbeille. Un job reprenable enchaîne :

1. **Verrouiller** : dossier en suppression, imports et analyses refusés.
2. **Arrêter** les jobs du dossier, processus externes compris, et attendre leur fin.
3. **Détruire** la base (`DROP DATABASE … WITH (FORCE)`) et le répertoire.
4. **Nettoyer** la base de contrôle (jobs, compteurs, libellés) et faire tourner le WAL
   jusqu'à ce que tous les segments antérieurs aient disparu.
5. **Vérifier** : base, répertoire, jobs et anciens segments WAL absents. Toute erreur
   laisse le dossier « suppression incomplète », avec la cause et une relance.
6. **Attester** : un procès-verbal indique qui, quand, la méthode, les empreintes
   SHA-256 des collectes, les contrôles et les limites. Ni nom de machine, ni fichier.

La suppression d'une seule collecte suit les mêmes étapes, mais retire ses lignes par
`DELETE` puis `VACUUM FULL` de la base du dossier, ce qui ne bloque que ce dossier.

Au démarrage, un contrôle signale les bases et répertoires sans dossier.

### 4. Réglages qui évitent les copies

- PostgreSQL : `wal_recycle=off`, `min_wal_size=32MB`,
  `log_min_error_statement=panic`, `log_error_verbosity=terse`.
- Journaux Docker : taille et nombre de fichiers limités.
- Audit de la base de contrôle : identifiants seulement. Noms et chemins vont dans
  l'audit du dossier, et disparaissent avec lui.

### Hors de portée de cette décision

- **Blocs libres du disque.** `DROP DATABASE` et `rm` libèrent les blocs sans les
  réécrire. Le chiffrement du disque protège d'un vol, pas de quelqu'un qui a accès à
  la machine allumée. La réponse est une clé de chiffrement par dossier, détruite avec
  lui : ADR séparée. La production tournera sur un serveur Linux. Piste : `fscrypt` sur ext4, qui couvre
  les fichiers et la base (tablespace par dossier) sans modifier les outils d'analyse.
  Le WAL, commun à tous les dossiers, n'est pas couvert et garde sa rotation. Non testé.
- **Copies sorties de la plateforme** : sauvegardes, instantanés, rapports, fichiers
  téléchargés, archives d'origine. Le procès-verbal le rappelle.

## Conséquences

- Supprimer un dossier ne dépend plus du volume et ne ralentit pas les autres.
- Sauvegarde, restauration et export se font dossier par dossier. Une sauvegarde doit
  avoir une durée de conservation, sinon elle annule la suppression.
- Une centaine de requêtes, dans 13 fichiers, sont à rattacher à l'accès par dossier.
- Deux jeux de migrations, celui des dossiers étant appliqué à chaque base. Une base en
  échec est isolée sans bloquer les autres.
- Plus de clés étrangères vers `users` : chaque base garde une copie des noms de comptes
  (`people`), mise à jour avec les IOC et suppressions globaux.
- Les numéros d'analyse, d'événement et de détection ne sont uniques que dans un dossier.
  Un tri par numéros de détection doit donc préciser son dossier ou sa collecte.
- Chaque dossier ouvert a ses connexions (8 au plus, fermées après 30 s d'inactivité) :
  `max_connections=200`.
- Les vues sur tous les dossiers coûtent une requête par dossier.
- Coût de `wal_recycle=off` et `min_wal_size=32MB` sur un gros import : **environ 6 %**
  de temps en plus. Mesure du 2026-12-23 (PostgreSQL 18.7, ext4 sur NVMe, 12 cœurs,
  `max_wal_size` à 1 Go) : 3 millions d'événements écrits par le moteur de timeline
  dans un dossier neuf, trois fois par réglage en alternance. Réglages par défaut de
  PostgreSQL : 295 s en moyenne (284 à 303) ; réglages de la plateforme : 312 s (309 à
  315). Même volume de WAL (14 Gio) et même nombre de points de contrôle (26 ou 27)
  dans les deux cas : l'écart vient des segments créés puis supprimés au lieu d'être
  renommés. Sur un système de fichiers en copie sur écriture (ZFS, Btrfs), où
  PostgreSQL recommande déjà ce réglage, il devrait être plus faible : non mesuré.
  La mesure se relance avec `DFIRLAB_WAL_BENCH`
  (`backend/internal/analysis/wal_bench_integration_test.go`).
- WAL et processus PostgreSQL restent communs : un administrateur du serveur voit tout.

## Mise en œuvre

1. **Suppression fiable sur le schéma actuel** (migration 008, `internal/purge`) :
   dossier avec son contenu, arrêt des traitements, erreurs remontées, vérification,
   procès-verbal, orphelins signalés, réglages de la section 4. Les tables étant encore
   communes, chaque suppression les réécrit (`VACUUM FULL`) : les requêtes de tous les
   dossiers attendent pendant ce temps (22 s pour 2 millions d'événements sur un Mac).
   Les noms sont retirés de l'audit à la suppression, pas encore à l'écriture.
2. **Base et répertoire par dossier** (migration 009, `internal/cases`,
   `internal/transfer`) : accès unique, migrations séparées, conversion dossier par
   dossier (copie, contrôle des comptes, bascule, effacement de l'ancien). Il faut en
   espace libre à peu près la taille de la base actuelle. Les collectes sans dossier vont
   dans un dossier « À classer ». Une collecte peut être déplacée d'un dossier à l'autre,
   sans copie restante. Pas de retour à la version précédente après la conversion.

   Mesuré sur un Mac, PostgreSQL 18.7 avec les réglages de la section 4 :

   | Opération | Durée | Autre dossier pendant ce temps |
   |---|---|---|
   | Conversion de 4 dossiers, 2,5 millions d'événements (833 Mo) | 43 s, après une coupure brutale | — |
   | Déplacement d'une collecte de 2 millions d'événements | 47 s | 10 ms, 190 ms au pire |
   | Suppression du dossier qui la contient | 1,7 s (22 s à l'étape 1) | 7 ms, 85 ms au pire |
   | Suppression d'une collecte de 500 000 événements | 0,8 s | non mesuré |

   Au repos, la même requête prend 16 ms. Aucun marqueur n'a été retrouvé ensuite dans
   les fichiers de PostgreSQL, le WAL, `/data` et les journaux, sauf dans un cas, corrigé :
   `ANALYZE` garde ses échantillons (`pg_statistic`) quand une table devient vide. Ils
   sont maintenant effacés avant la réécriture.
3. **Membres et droits par dossier** (migration 011, `internal/cases/access.go`, ADR 0023) :
   `case_members` donne un rôle par dossier ; le contrôle est fait à l'ouverture du
   dossier, avec la permission de la route. Au déploiement, chaque compte devient membre
   de chaque dossier existant avec son rôle : personne ne perd d'accès.

   Depuis l'étape 10 de la refonte de l'interface, la suppression d'un dossier a sa page.
   `GET /api/cases/{id}/inventory` (droit `case.delete`) compte ce qui sera effacé :
   collectes, événements, détections et tris, règles masquées, IOC, collecteurs, membres,
   traitements en cours, taille de la base et du répertoire. Le parcours du répertoire
   s'arrête après 5 secondes et dit alors que la taille est un minimum. `GET
   /api/deletions/{id}` rend l'avancement d'une suppression à qui l'a demandée, même sans
   le droit de les suivre toutes : son contenu ne porte que des numéros et des empreintes.
4. **Clé par dossier**, sur le serveur Linux de production.

## Alternatives écartées

- **Garder les tables communes, avec RLS** : protège d'un filtre oublié, mais ne change
  rien aux données laissées sur disque.
- **Partitionner par dossier** : `DROP TABLE` libère aussi les fichiers, pour moins de
  travail. Mais la séparation repose toujours sur des filtres et il faut partitionner
  chaque table de preuves. C'est le repli si l'étape 2 s'avère trop lourde.
- **Un schéma par dossier** : même effort que des bases séparées, mais une requête peut
  encore viser le schéma voisin.
- **Un serveur PostgreSQL par dossier** : seule option qui sépare aussi le WAL, mais
  multiplie mémoire, conteneurs et mises à jour. À reconsidérer si un client l'exige.
- **Écraser les fichiers avant suppression** (`shred`) : sans garantie sur SSD ni sur
  les systèmes de fichiers à copie sur écriture.
