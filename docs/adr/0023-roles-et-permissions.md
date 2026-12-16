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
  `findings.triage`…) ou *plateforme* (`users.manage`, `sources.manage`, `keys.manage`,
  `library.write`, `global.write`…). Chaque route en exige une (ou seulement une session) ;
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
- Les permissions de portée dossier valent aujourd'hui pour tous les dossiers. Avec les
  membres de dossier, elles ne vaudront que dans les dossiers dont le compte est membre.

## Conséquences

- Ajouter une fonction, c'est choisir ou créer une permission ; l'interface teste
  `can("permission")` et ne connaît plus de rang.
- Les permissions sont relues à chaque requête avec la session : pas de cache à invalider.
- Une nouvelle permission n'est donnée qu'à l'administrateur et aux rôles intégrés qui la
  reçoivent dans le code ; les rôles personnalisés doivent être revus à la main.
- Les groupes Entra ID (à venir) pointeront vers ces rôles.

## Alternatives écartées

- **Garder trois rangs et ajouter des exceptions** : chaque besoin aurait ajouté un cas
  particulier dans les handlers.
- **Permissions libres en base** : le code ne peut vérifier que ce qu'il connaît.
- **Plusieurs rôles par compte** : plus souple, mais moins lisible ; un rôle composé
  couvre le besoin.
- **Rôles intégrés modifiables** : une mise à jour ne pourrait plus les étendre sans écraser
  les choix locaux.
