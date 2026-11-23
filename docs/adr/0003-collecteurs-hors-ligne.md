# 0003. Collecteurs hors ligne Velociraptor et DFIR-ORC

- Statut : Acceptée
- Date : 2026-11-23 (décision prise au lancement du projet)

## Contexte

Les machines à collecter sont souvent isolées, sur des réseaux clients, sans
possibilité d'installer un agent ni d'ouvrir un flux vers la plateforme. Il faut
couvrir Windows, Linux et macOS, en amd64 et arm64.

## Décision

La plateforme **génère des exécutables autonomes** que l'on lance sur la
machine ; ils produisent une archive que l'on rapporte puis importe.

- **Velociraptor** (`velociraptor collector`) pour toutes les plateformes. Quand
  le générateur ne sait pas produire la cible (Linux arm64, macOS), le collecteur
  est construit pour Linux puis sa configuration est réinjectée dans le binaire
  officiel de la cible (`config repack`), en conservant le zip d'outils ajouté en
  fin de binaire.
- **DFIR-ORC** pour Windows : réimplémentation en Go de `ToolEmbed`, qui ajoute
  la configuration (élaguée selon la sélection) et les outils comme ressources PE
  dans la capsule `DFIR-ORC.exe`. Fonctionne depuis Linux.
- **Scellement** optionnel par certificat X.509 (Velociraptor : mot de passe
  chiffré RSA-OAEP-SHA512 dans `metadata.json`) ; la clé privée n'est jamais
  exposée par l'API.

## Conséquences

- Aucun serveur Velociraptor ni agent à maintenir ; pas de flux réseau entrant.
- Pas de collecte en temps réel ni de suivi de chasse sur un parc : chaque
  collecte est un import ponctuel.
- La plateforme dépend du format d'archive de chaque outil ; l'ingestion doit
  suivre leurs évolutions (voir ADR 0004).

## Alternatives écartées

- **Serveur Velociraptor avec agents** : puissant mais incompatible avec les
  réseaux isolés et lourd à opérer pour des interventions ponctuelles.
- **Scripts maison** : couverture d'artefacts bien moindre que les catalogues
  Velociraptor et ORC.
