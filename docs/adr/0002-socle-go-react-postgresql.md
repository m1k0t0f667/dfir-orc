# 0002. Socle : API Go, SPA React, PostgreSQL, une seule image

- Statut : Acceptée
- Date : 2026-11-23 (décision prise au lancement du projet)

## Contexte

La plateforme doit tourner sous Docker sur amd64 et arm64, être utilisée par
plusieurs analystes avec des rôles différents, et piloter des outils externes
(Velociraptor, Hayabusa, Chainsaw, YARA, 7-Zip) sur des volumes de plusieurs
gigaoctets.

## Décision

- **Backend Go** (module `backend/`) : un binaire `dfirlab` qui sert l'API REST,
  la SPA et exécute les jobs. Bibliothèque standard `net/http` (routage
  `ServeMux` avec motifs de méthode), `pgx/v5` pour PostgreSQL.
- **Frontend React + Vite + TypeScript** (`frontend/`), compilé et servi par le
  binaire Go. Aucune dépendance de composants : l'interface est écrite à la main
  (`components/ui.tsx`).
- **PostgreSQL** comme unique stockage d'état (utilisateurs, dossiers, résultats,
  file de jobs). Les fichiers de preuve restent sur le volume `/data`.
- **Une seule image applicative** multi-arch construite avec `buildx`, plus
  l'image officielle `postgres`. Les migrations SQL sont embarquées et
  appliquées au démarrage.
- **Sécurité** : sessions en cookie (mots de passe bcrypt), en-tête
  `X-Requested-With` obligatoire contre le CSRF, trois rôles (`admin`,
  `analyst`, `viewer`), journal d'audit des actions sensibles. Les fichiers de
  preuve sont toujours servis en téléchargement opaque.

## Conséquences

- Déploiement simple (`docker compose up`), sauvegarde = toutes les bases
  (une par dossier depuis l'ADR 0021) + volume `/data`.
- Go compile en statique pour les deux architectures sans chaîne croisée C.
- Tout le texte de l'interface et des messages d'erreur est en français.
- Les gros volumes d'événements vivent dans PostgreSQL : voir ADR 0008 pour les
  garde-fous.

## Alternatives écartées

- **Elasticsearch / OpenSearch** pour la timeline : recherche plein texte
  meilleure, mais un service lourd de plus (mémoire, opérations, arm64) pour une
  plateforme qui doit rester légère. `pg_trgm` suffit aux recherches actuelles.
- **Rendu serveur (templates Go)** : moins de dépendances, mais une timeline
  filtrable et des tiroirs de détail sont nettement plus simples en SPA.
