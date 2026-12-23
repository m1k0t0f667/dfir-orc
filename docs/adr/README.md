# Décisions d'architecture (ADR)

Ce dossier garde la trace des décisions d'architecture de DFIR Lab : ce qui a été
décidé, pourquoi, et ce que ça implique. Une ADR répond à la question « pourquoi
c'est fait comme ça ? » pour la personne qui reprendra le code dans six mois.

## Quand en écrire une

Dès qu'un choix est **structurant** (schéma de données, format d'échange, modèle
d'exécution, dépendance externe, compromis de sécurité ou de performance) ou
qu'il serait **coûteux à défaire**. Une correction de bug ou un détail
d'implémentation n'en a pas besoin.

## Règles

- Un fichier par décision : `NNNN-titre-court.md`, numéroté dans l'ordre.
- On part de [`template.md`](template.md).
- L'ADR est écrite **avant ou avec** le code qu'elle décrit, dans la même branche.
- Une ADR acceptée ne se réécrit pas : si la décision change, on en écrit une
  nouvelle qui la **remplace**, et on passe l'ancienne au statut
  « Remplacée par NNNN ».
- Statuts : `Proposée`, `Acceptée`, `Dépréciée`, `Remplacée par NNNN`.

## Index

| N° | Titre | Statut |
|---|---|---|
| [0001](0001-consigner-les-decisions.md) | Consigner les décisions d'architecture | Acceptée |
| [0002](0002-socle-go-react-postgresql.md) | Socle : API Go, SPA React, PostgreSQL, une seule image | Acceptée |
| [0003](0003-collecteurs-hors-ligne.md) | Collecteurs hors ligne Velociraptor et DFIR-ORC | Acceptée |
| [0004](0004-registre-de-sources-versionnees.md) | Registre de sources versionnées et mises à jour dynamiques | Acceptée |
| [0005](0005-file-de-jobs-postgresql.md) | File de jobs dans PostgreSQL | Acceptée |
| [0006](0006-analyses-par-moteur-et-remplacement.md) | Une analyse par moteur, le dernier passage remplace le précédent | Acceptée |
| [0007](0007-moteur-sigma-logs-web.md) | Moteur Sigma intégré pour les logs web | Acceptée |
| [0008](0008-protection-du-disque.md) | Protection du disque et volume de la timeline | Acceptée |
| [0009](0009-recherche-transverse-dossier.md) | Recherche transverse à l'échelle du dossier | Acceptée |
| [0010](0010-tri-des-detections.md) | Tri des détections indépendant des passages d'analyse | Acceptée |
| [0011](0011-ioc-et-chasse-retroactive.md) | Base d'IOC et chasse rétroactive comme moteur d'analyse | Acceptée |
| [0012](0012-moteur-sigma-journaux-linux.md) | Moteur Sigma pour les journaux système Linux | Acceptée |
| [0013](0013-rapport-d-incident.md) | Rapport d'incident généré à partir du tri | Acceptée |
| [0014](0014-deverrouillage-archive-protegee.md) | Déverrouillage des archives protégées après l'import | Acceptée |
| [0015](0015-valeurs-rares-entre-machines.md) | Valeurs rares entre machines (stacking) | Acceptée |
| [0016](0016-echange-misp-stix.md) | Échange d'IOC avec MISP et STIX 2.1 | Acceptée |
| [0017](0017-collecteur-uac.md) | Collecteur UAC pour les systèmes Unix | Acceptée |
| [0018](0018-analyse-memoire-volatility.md) | Analyse des images mémoire avec Volatility 3 | Acceptée |
| [0019](0019-capture-et-yara-memoire.md) | Capture de la mémoire et YARA en mémoire | Acceptée |
| [0020](0020-serveurs-iis-et-regles-sigma-maison.md) | Serveurs IIS et règles Sigma maison | Acceptée |
| [0021](0021-cloisonnement-par-dossier-et-suppression.md) | Une base et un répertoire par dossier, suppression définitive | Acceptée |
| [0022](0022-dossier-espace-de-travail.md) | Le dossier comme espace de travail dans l'interface | Acceptée |
| [0023](0023-roles-et-permissions.md) | Rôles personnalisables et permissions | Acceptée |
| [0024](0024-connexion-entra-id.md) | Connexion par Microsoft Entra ID (OpenID Connect) | Acceptée |
| [0025](0025-jetons-api.md) | Jetons d'API pour le client MCP et les scripts | Acceptée |
| [0026](0026-collecte-guidee-par-la-configuration-iis.md) | Collecte guidée par la configuration IIS | Acceptée |
| [0027](0027-arbre-des-processus.md) | Arbre des processus | Acceptée |
| [0028](0028-vue-d-investigation-des-requetes-http.md) | Vue d'investigation des requêtes HTTP | Acceptée |
| [0029](0029-bilan-de-collecte.md) | Bilan de collecte | Acceptée |
| [0030](0030-annulation-d-un-tri.md) | Annulation d'un tri | Acceptée |
| [0031](0031-densite-de-la-timeline.md) | Densité de la timeline | Acceptée |
| [0032](0032-activite-et-taches-par-dossier.md) | Activité et tâches, par dossier | Acceptée |
| [0033](0033-lecture-de-journald.md) | Lecture de journald | Acceptée |
| [0034](0034-extraction-depuis-la-memoire.md) | Extraction de fichiers depuis la mémoire | Acceptée |
