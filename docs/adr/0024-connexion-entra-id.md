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
  nom vient de `preferred_username`. Si un compte local porte déjà ce nom, la connexion
  est **refusée** : reprendre un compte existant sur la foi d'un nom donnerait ses dossiers
  à qui contrôle ce nom chez le fournisseur.
- La session DFIR Lab est la même que pour un mot de passe (cookie `HttpOnly`,
  `SameSite=Strict`, durée `SESSION_TTL`) ; un compte désactivé ne se connecte plus.
- La plateforme démarre même si le fournisseur est injoignable (laboratoire hors ligne) :
  le document de découverte est lu à la première connexion.
- La déconnexion ferme la session DFIR Lab seulement.

## Conséquences

- MFA et accès conditionnel d'Entra ID s'appliquent à la connexion.
- Une personne retirée d'Entra ID ne peut plus ouvrir de session, mais une session ouverte
  vit jusqu'à son expiration : la désactivation dans DFIR Lab reste le moyen immédiat.
- Le rôle reste géré dans DFIR Lab ; la correspondance des groupes Entra ID vers les rôles,
  la création automatique selon les groupes et la limitation des comptes locaux à un
  administrateur de secours viennent ensuite.
- Le client MCP, qui se connecte par mot de passe, ne fonctionne pas avec un compte Entra
  ID : des jetons d'API viendront le remplacer.
- Le locataire doit être nommé dans l'émetteur (`/<id>/v2.0`) : `common` ou
  `organizations` donnent un émetteur différent dans chaque jeton et sont refusés.

## Alternatives écartées

- **SAML** : plus lourd à mettre en œuvre et à tester, sans gain pour une application web.
- **Proxy d'authentification devant l'application** (oauth2-proxy) : un composant de plus
  à déployer, et l'application ne saurait toujours pas qui est l'utilisateur sans faire
  confiance à un en-tête.
- **Lier au compte local de même nom ou de même e-mail** : prise de contrôle possible
  d'un compte existant (voir plus haut).
- **Garder l'état dans un cookie signé** : demande une clé secrète de plus à gérer ; la
  base est déjà là.
