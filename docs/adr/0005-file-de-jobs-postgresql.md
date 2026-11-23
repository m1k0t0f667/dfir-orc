# 0005. File de jobs dans PostgreSQL

- Statut : Acceptée
- Date : 2026-11-23 (décision prise au lancement du projet)

## Contexte

Construction de collecteurs, extraction d'archives, analyses et mises à jour de
sources durent de quelques secondes à plus d'une heure. Elles doivent survivre
au redémarrage du conteneur et ne pas bloquer l'API.

## Décision

Une table `jobs` sert de file (`internal/jobs`) : les workers prennent le
prochain job avec `SELECT … FOR UPDATE SKIP LOCKED`, le nombre de workers est
réglé par `WORKERS`. `EnqueueUnique` évite d'empiler deux fois le même travail.
Au démarrage, les jobs restés « en cours » sont remis en file. Les analyses ont
en plus leur propre table `analysis_runs`, qui porte le statut métier, les
versions utilisées et le journal.

## Conséquences

- Aucun broker supplémentaire ; transactions et file partagent la même base.
- Débit limité, largement suffisant pour quelques dizaines de jobs par heure.
- Un job interrompu est rejoué entièrement : chaque handler doit être
  idempotent (les analyses le sont grâce à l'ADR 0006).

## Alternatives écartées

- **Redis / RabbitMQ / NATS** : un service de plus à opérer pour un débit faible.
- **Goroutines en mémoire** : travail perdu au redémarrage.
