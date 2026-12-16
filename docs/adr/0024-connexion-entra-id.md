# 0024. Connexion par Microsoft Entra ID (OpenID Connect)

- Statut : Acceptée
- Date : 2026-12-16

## Contexte

Les comptes sont locaux : chaque analyste a un mot de passe de plus, l'arrivée et le départ
des personnes se gèrent à la main, et l'authentification forte de l'entreprise (MFA,
accès conditionnel) ne s'applique pas. L'entreprise utilise Microsoft Entra ID.

## Décision

- DFIR Lab est **client OpenID Connect** (pas fournisseur d'identité), configuré par
  `OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`, `OIDC_REDIRECT_URL`. Le flux est
  le code d'autorisation avec **PKCE** (S256) et secret client.
- Le `state` est aléatoire, gardé haché en base dix minutes et lié au navigateur par un
  cookie `SameSite=Lax` limité à `/api/auth/oidc/` ; il ne sert qu'une fois. Le `nonce`
  est vérifié dans le jeton d'identité, comme la signature (clés publiées par le
  fournisseur), l'émetteur, l'audience et l'expiration (`go-oidc`).
- Un compte est retrouvé par son **identité** `(émetteur, sub)` (table `user_identities`),
  jamais par son nom ni son e-mail, qui peuvent changer ou être repris.
- À la première connexion, le compte est **créé** avec `OIDC_DEFAULT_ROLE` (lecteur par
  défaut) : il ne voit aucun dossier tant qu'un membre ne l'y ajoute pas (ADR 0023). Son
  nom vient de `preferred_username` (ou `upn`), **jamais de l'e-mail**, qu'un utilisateur
  peut faire renseigner hors du contrôle du locataire. Si un compte, quelle que soit la
  casse de son nom, porte déjà ce nom, la connexion est **refusée** : reprendre un compte
  existant sur la foi d'un nom donnerait ses dossiers à qui contrôle ce nom chez le
  fournisseur. Les noms de compte sont uniques sans tenir compte de la casse.
- **Groupes** : des correspondances *groupe Entra ID → rôle*, ordonnées, se gèrent dans
  l'interface (table `oidc_group_roles`) par un administrateur ayant toutes les
  permissions : une correspondance, ou un nouvel ordre, change le rôle de comptes
  existants, administrateurs compris ; un gestionnaire de comptes délégué
  (`users.manage`) les consulte seulement. Sans correspondance, tout compte du locataire se
  connecte avec le rôle par défaut. Dès la première, seuls les membres d'un groupe associé
  se connectent, et **à chaque connexion** la première correspondance trouvée donne le rôle
  du compte (changement journalisé) ; ce rôle ne se modifie plus à la main. Les groupes
  viennent de la revendication `OIDC_GROUPS_CLAIM` (`groups`, ou `roles` pour des rôles
  d'application). Au-delà de 200 groupes, Entra ID les remplace par un renvoi vers
  Microsoft Graph : la connexion est refusée avec un message qui demande de limiter les
  groupes envoyés, plutôt que d'interroger Graph (permission de plus, et dépendance
  réseau à chaque connexion).
- **Comptes locaux** : `LOCAL_LOGIN` dit qui se connecte par mot de passe : `on` (tous,
  défaut sans fournisseur), `admin` (seuls les comptes de rôle administrateur : le compte
  de secours, défaut avec un fournisseur) ou `off`. Au démarrage, les sessions par mot de
  passe que la règle n'autorise plus sont fermées.
- La session DFIR Lab est la même que pour un mot de passe (cookie `HttpOnly`,
  `SameSite=Strict`, durée `SESSION_TTL`) ; un compte désactivé ne se connecte plus.
- La plateforme démarre même si le fournisseur est injoignable (laboratoire hors ligne) :
  le document de découverte est lu à la première connexion.
- La déconnexion ferme la session DFIR Lab seulement.

## Conséquences

- MFA et accès conditionnel d'Entra ID s'appliquent à la connexion.
- Une personne retirée d'Entra ID ne peut plus ouvrir de session, mais une session ouverte
  vit jusqu'à son expiration : la désactivation dans DFIR Lab reste le moyen immédiat.
- Arrivées et départs se gèrent dans Entra ID : retiré de tous les groupes associés, un
  compte ne se connecte plus ; changé de groupe, il change de rôle à sa connexion
  suivante. Une session ouverte garde son rôle jusqu'à son expiration.
- Le rôle **dans un dossier** (membre, ADR 0023) ne vient pas des groupes : il reste
  donné par les responsables du dossier.
- Le client MCP, qui se connecte par mot de passe, ne fonctionne ni avec un compte Entra
  ID ni, par défaut, avec un compte local non administrateur : `LOCAL_LOGIN=on` le permet
  en attendant les jetons d'API.
- Le locataire doit être nommé dans l'émetteur (`/<id>/v2.0`) : `common` ou
  `organizations` donnent un émetteur différent dans chaque jeton et sont refusés.

## Alternatives écartées

- **SAML** : plus lourd à mettre en œuvre et à tester, sans gain pour une application web.
- **Proxy d'authentification devant l'application** (oauth2-proxy) : un composant de plus
  à déployer, et l'application ne saurait toujours pas qui est l'utilisateur sans faire
  confiance à un en-tête.
- **Lier au compte local de même nom ou de même e-mail** : prise de contrôle possible
  d'un compte existant (voir plus haut).
- **Lire les groupes dans Microsoft Graph** à chaque connexion : permission
  `GroupMember.Read.All` à accorder, et une dépendance de plus ; « groupes attribués à
  l'application » règle le cas des comptes dans trop de groupes.
- **Donner le rôle des dossiers selon les groupes** : le cloisonnement par dossier se
  décide par dossier, pas dans l'annuaire.
- **Garder l'état dans un cookie signé** : demande une clé secrète de plus à gérer ; la
  base est déjà là.
