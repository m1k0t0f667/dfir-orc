# 0016. Échange d'IOC avec MISP et STIX 2.1

- Statut : Acceptée
- Date : 2026-12-07

## Contexte

Les IOC d'un dossier (ADR 0011) servent aussi hors de la plateforme. On les
partage avec un CERT ou une communauté MISP, on les injecte dans un EDR ou un
SIEM. Dans l'autre sens, les indicateurs arrivent souvent en événement MISP ou
en bundle STIX. Jusqu'ici, il fallait les recopier à la main.

Les dossiers contiennent des données sensibles : noms de machines, comptes
de salariés, et parfois données de santé dans les journaux. Un export destiné
à être partagé ne doit rien en laisser sortir par accident.

## Décision

**Export par dossier.** `GET /api/cases/{id}/export?format=misp|stix` produit
un fichier JSON à télécharger. La plateforme n'envoie rien elle-même vers une
instance MISP. Le fichier contient les IOC actifs du dossier, et les IOC
globaux qui y ont une correspondance non écartée par le tri. Options :

- `tlp` : marquage TLP 2.0, `amber` par défaut ;
- `scope=seen` : seulement les IOC retrouvés ;
- `users=1` : inclure les comptes utilisateurs, exclus par défaut.

**Contenu limité aux indicateurs.** Sortent le type, la valeur, la description
et les dates de l'IOC, ainsi que le nom du dossier (titre de l'événement ou du
rapport). Ne sortent pas : la description du dossier, les machines, les
collectes, les événements, les détections, les notes de tri.

**MISP.**

- L'événement est en distribution « votre organisation seulement » et porte
  le tag `tlp:<niveau>`.
- Le niveau de menace découle de la sévérité la plus haute parmi les IOC
  effectivement retrouvés.
- Correspondance des types :
  - IP → `ip-dst`, avec IDS ;
  - domaine → `domain`, avec IDS ;
  - URL → `url`, avec IDS ;
  - hash → `md5`/`sha1`/`sha256`/`sha512` selon la longueur, avec IDS ;
  - nom de fichier et chemin → `filename` ;
  - compte → `target-user` ;
  - chaîne → `text`.

**STIX 2.1.**

- Le bundle contient :
  - l'identité « DFIR Lab » ;
  - la définition de marquage TLP ;
  - un `indicator` par IOC, avec un motif STIX ;
  - un `report` qui les regroupe.
- Les marquages sont ceux prédéfinis par STIX 2.1 (TLP 1.0) :
  - `clear` devient `white` ;
  - `amber+strict` devient `amber`, plus une déclaration qui restreint la
    diffusion.
- Les chaînes libres n'ont pas d'équivalent STIX : elles sont omises, et leur
  nombre est donné dans l'en-tête `X-Skipped-Indicators`.

**Identifiants stables.** Les UUID sont des UUIDv5, dérivés du dossier et de
l'IOC. Réexporter un dossier met donc à jour le même événement MISP et les
mêmes objets STIX, au lieu de les dupliquer.

**Import.** `POST /api/iocs/import` reconnaît un texte JSON comme document :

- un événement MISP : `{"Event"}`, une réponse d'API `{"response": […]}`, une
  liste d'événements ou un événement nu ;
- un bundle STIX 2.x.

Le reste du traitement ne change pas : normalisation, doublons ignorés, chasse
relancée. Les attributs MISP, y compris ceux des objets, sont traduits vers les
types de la plateforme. Les attributs supprimés et les types sans équivalent,
comme `text` ou `link`, sont comptés comme ignorés. Côté STIX, seuls les
`indicator` non révoqués sont lus : un motif fournit les comparaisons
d'égalité qu'il contient. Un répertoire et un nom de fichier comparés dans le
même motif donnent un chemin. Une IP en notation CIDR n'est acceptée que pour
une adresse unique. La source par défaut est `MISP : <titre>` ou
`STIX : <titre>`.

Un texte n'est lu comme JSON que s'il commence par `{` ou `[` et qu'il est
du JSON valide ou contient des clés d'objet. Une liste qui commence par un
GUID reste donc une liste, et un document tronqué est refusé plutôt
qu'importé ligne à ligne.

## Conséquences

- Un export suivi d'un import redonne les mêmes IOC, sauf les chaînes libres :
  STIX les omet, et MISP les exporte en `text`, que l'import ignore.
- Pas de synchronisation automatique avec une instance MISP, et donc pas de
  clé d'API à stocker. Ce serait une extension, à décider avec le contrôle des
  flux sortants.
- L'import ne lit pas les objets observés (SCO, `observed-data`) d'un bundle
  STIX. Ils décrivent souvent ce qui a été vu chez la victime, et non ce qu'il
  faut chercher.
- L'enrichissement des hash par des services externes (VirusTotal,
  MalwareBazaar, CIRCL hashlookup) n'est pas fait. Envoyer des hash de fichiers
  d'un dossier vers un tiers est une fuite d'information à décider au cas par
  cas. Une base locale, par exemple un export hashlookup ou NSRL, serait la
  voie à privilégier.

## Alternatives écartées

- **Bibliothèques Go STIX/MISP** : ajoutent des dépendances pour un format
  JSON que l'on écrit et lit sur quelques types d'objets seulement.
- **Exporter aussi les détections en `sighting`** : cela donnerait les noms
  de machines et les dates d'activité chez la victime. Ce n'est pas l'objet
  d'un partage d'indicateurs.
- **UUIDv4 à chaque export** : chaque réexport créerait un nouvel événement
  MISP en double.
