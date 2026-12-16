# 0023. Rôles personnalisables et permissions

- Statut : Acceptée
- Date : 2026-12-16

## Contexte

Trois rôles fixes et ordonnés (lecteur < analyste < administrateur) décidaient de tout.
Chaque route nommait le rôle minimum, quelques handlers comparaient aussi le rang. On ne
pouvait pas déléguer une partie de l'administration (comptes, sources) sans tout donner, ni
faire un rôle « analyste sans téléchargement des preuves ».

Deux chantiers suivent et s'appuient sur ce socle : les membres par dossier (étape 3 de
l'ADR 0021) et la connexion par Entra ID, dont les groupes donneront les rôles.

## Décision

- **Les permissions sont fixées dans le code** (`internal/auth/perms.go`), avec leur portée :
  *dossier* (`case.read`, `collections.write`, `evidence.download`, `secrets.read`,
  `findings.triage`, `case.members`…) ou *plateforme* (`users.manage`, `sources.manage`,
  `keys.manage`, `library.write`, `global.write`, `cases.admin`…). Chaque route en exige une (ou seulement une session) ;
  les contrôles fins des handlers nomment eux aussi une permission, jamais un rôle.
- **Un rôle est un ensemble de permissions**, en base (table `roles`). Un compte a un rôle.
- **Les rôles intégrés** (lecteur, analyste, administrateur) sont réécrits à chaque démarrage
  et ne se modifient pas : une nouvelle version peut les étendre. Ils donnent exactement les
  droits d'avant (test `TestRoutesKeepLegacyRights`). L'administrateur a toutes les
  permissions, présentes et à venir.
- **Les rôles personnalisés** se créent, se dupliquent et se modifient dans Utilisateurs →
  Rôles. Un rôle attribué ne se supprime pas. Un changement vaut dès la requête suivante.
- **Pas d'élévation** : on n'attribue pas un rôle, ni ne crée ou modifie un rôle, qui a une
  permission qu'on n'a pas ; on ne modifie, désactive ou supprime pas un compte qui en a.
  On ne change pas son propre rôle.
- **Membres de dossier** (ADR 0021, étape 3) : dans un dossier, les permissions de portée
  dossier viennent du rôle du membre dans ce dossier ; le rôle du compte ne donne que les
  permissions de plateforme. La route place sa permission dans le contexte, et
  `internal/cases` la vérifie à l'ouverture du dossier : un dossier dont on n'est pas
  membre répond 404, une permission absente 403. Les listes ne parcourent que les dossiers
  accessibles. Les traitements sans session (jobs) et ceux qui concernent toute la
  plateforme (`cases.System` : chasse d'un IOC global, réanalyse après une mise à jour)
  ne sont pas limités ; leurs résultats restent derrière l'accès à chaque dossier.
- Le créateur d'un dossier en devient **responsable** (rôle intégré `lead` : analyste,
  plus les membres, le journal et la suppression du dossier).
- Dans un dossier, on ne donne ni ne retire un rôle qui a des permissions qu'on n'y a pas ;
  on ne change pas son propre rôle ; chacun peut quitter un dossier. `cases.admin` montre
  tous les dossiers (nom seulement) et permet de s'y ajouter : l'ajout est inscrit dans le
  journal du dossier, que ses membres lisent.
- Pas de permission « voir les mots de passe de collecte » : ils sont visibles de qui peut
  exporter le profil (`library.write`) ou télécharger le collecteur (`collectors.write`),
  qui les obtient de toute façon.

## Conséquences

- Ajouter une fonction, c'est choisir ou créer une permission ; l'interface teste
  `can("permission")` et ne connaît plus de rang.
- Les permissions sont relues à chaque requête avec la session : pas de cache à invalider.
- Une nouvelle permission n'est donnée qu'à l'administrateur et aux rôles intégrés qui la
  reçoivent dans le code ; les rôles personnalisés doivent être revus à la main.
- Les groupes Entra ID (à venir) pointeront vers ces rôles.
- Un administrateur ne voit plus d'office les nouveaux dossiers des autres : il doit les
  rejoindre, et cela se voit. C'est voulu (besoin d'en connaître).
- Les comptes de service (MCP) ne voient que les dossiers dont ils sont membres.

## Alternatives écartées

- **Garder trois rangs et ajouter des exceptions** : chaque besoin aurait ajouté un cas
  particulier dans les handlers.
- **Permissions libres en base** : le code ne peut vérifier que ce qu'il connaît.
- **Plusieurs rôles par compte** : plus souple, mais moins lisible ; un rôle composé
  couvre le besoin.
- **Rôles intégrés modifiables** : une mise à jour ne pourrait plus les étendre sans écraser
  les choix locaux.
