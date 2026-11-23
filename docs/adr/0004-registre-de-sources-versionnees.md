# 0004. Registre de sources versionnées et mises à jour dynamiques

- Statut : Acceptée
- Date : 2026-11-23 (décision prise au lancement du projet)

## Contexte

Exigence initiale : « la détection et la collecte doivent être au maximum
dynamiques ; si les règles de détection ou les outils sont mis à jour, la
plateforme se met à jour aussi ». Les binaires (Velociraptor, Hayabusa,
Chainsaw, DFIR-ORC) et les règles (Sigma, Hayabusa, YARA, artefacts) évoluent
chaque semaine, indépendamment de la plateforme.

## Décision

Tout ce dont dépendent la collecte et la détection est une **source** du
registre (`internal/sources`) :

- types `github-release`, `github-repo` et `http` ; chaque source a un **rôle**
  (`hayabusa-bin`, `sigma-rules`, `yara-rules`…) que consomment les moteurs ;
- chaque version est installée dans un **répertoire versionné** ; on peut
  épingler une version, revenir en arrière, ou activer une version précise ;
- l'image embarque un **seed** hors ligne de toutes les sources pour fonctionner
  sans Internet au premier démarrage ;
- une tâche périodique vérifie et installe les nouvelles versions ;
- chaque passage d'analyse et chaque collecteur **enregistre les versions
  utilisées** ; l'interface signale les résultats « obtenus avec des règles plus
  anciennes » et le réglage `auto_reanalyze` relance automatiquement les moteurs
  concernés sur toutes les collectes.

## Conséquences

- Une nouvelle règle Sigma est prise en compte sans reconstruire l'image.
- La reproductibilité est assurée par les versions enregistrées sur chaque
  passage, pas par le gel des sources.
- Une mise à jour cassée d'une source se corrige par rollback, sans toucher au
  code.
- Les règles propres à la plateforme (logs web, PHP2Shell) sont embarquées dans
  le binaire et versionnées par leur empreinte (`platform-weblog-rules`).

## Alternatives écartées

- **Outils figés dans l'image** : simple, mais oblige à reconstruire et
  redéployer à chaque nouvelle règle, ce qui contredit l'exigence.
