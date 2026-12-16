# 0025. Jetons d'API pour le client MCP et les scripts

- Statut : Acceptée
- Date : 2026-12-16

## Contexte

Le client MCP (`dfirlab-mcp`) et les scripts se connectaient avec un identifiant et un mot
de passe. Un compte Entra ID n'a pas de mot de passe (ADR 0024), et `LOCAL_LOGIN=admin`
réserve le mot de passe au compte de secours : ces clients n'avaient plus de moyen de se
connecter, sauf à garder des comptes locaux pour eux. Un mot de passe confié à un agent IA
donne de plus tous les droits du compte, sans date de fin.

## Décision

- Un compte crée ses **jetons d'API** depuis l'interface (menu du compte). La valeur,
  `dfl_` suivi de 256 bits aléatoires, n'est affichée qu'une fois ; seul son SHA-256 est
  gardé (table `api_tokens`). Le préfixe `dfl_` permet aux outils de détection de secrets
  de les reconnaître.
- Le jeton s'envoie en `Authorization: Bearer`. Un en-tête présent mais invalide n'ouvre
  aucune session, même si un cookie valide l'accompagne.
- Le jeton agit **comme son compte** : mêmes rôles sur la plateforme et dans les dossiers
  (ADR 0023), lus à chaque requête. Il peut être **limité à un rôle** : il ne garde alors
  que les permissions communes au compte et au rôle, sur la plateforme comme dans chaque
  dossier. Supprimer ce rôle révoque le jeton plutôt que de l'élargir.
- **Expiration obligatoire**, au plus `API_TOKEN_MAX_DAYS` jours (90 par défaut) ; 20
  jetons actifs au plus par compte. Un compte désactivé ou supprimé n'a plus de jeton
  valide.
- Un jeton ne gère ni les jetons, ni les comptes (création, modification, mot de passe,
  suppression), ni les rôles, ni les correspondances de groupes, même si son compte en a
  le droit : un jeton volé ne laisse pas de porte d'entrée (nouveau mot de passe, nouveau
  compte, rôle plus fort) une fois révoqué. Ces actions demandent une session.
- Le propriétaire révoque ses jetons ; un gestionnaire de comptes (`users.manage`) voit
  tous les jetons et révoque ceux des comptes qu'il peut gérer.
- Création et révocation sont journalisées ; les actions faites avec un jeton portent son
  numéro (`api_token`) dans le journal, global comme du dossier. La dernière utilisation
  est notée à la minute près.
- `LOCAL_LOGIN` ne s'applique pas aux jetons : ils sont créés par un compte déjà connecté,
  par le fournisseur d'identité ou par mot de passe.

## Conséquences

- Le client MCP fonctionne avec un compte Entra ID (`DFIRLAB_TOKEN`), et un agent peut
  recevoir un jeton en lecture seule.
- Retiré des groupes Entra ID, un compte ne se connecte plus, mais ses jetons restent
  valides jusqu'à leur expiration : la désactivation du compte, ou la révocation, coupe
  l'accès immédiatement. La durée maximale borne ce risque.
- Le jeton circule à chaque requête : la plateforme doit être servie en https hors du
  poste local (le client MCP avertit sinon).

## Alternatives écartées

- **Flux OAuth « device code » d'Entra ID dans le client MCP** : jetons Microsoft courts à
  renouveler, configuration supplémentaire de l'inscription, et rien pour les scripts ni
  les comptes locaux.
- **Jetons sans expiration** : un jeton oublié dans une configuration resterait valide
  indéfiniment.
- **Jetons signés (JWT) sans état** : pas de révocation immédiate sans liste de révocation,
  donc sans base de toute façon.
