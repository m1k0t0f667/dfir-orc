# 0028. Vue d'investigation des requêtes HTTP

- Statut : Acceptée
- Date : 2026-12-16

## Contexte

L'analyse des journaux web (ADR 0020, 0026) évalue toutes les lignes avec les règles
Sigma, mais ne copie dans la timeline que celles qui valent d'être lues : les GET et
HEAD réussis, des millions par serveur, restent dans les fichiers bruts. Or c'est souvent
eux qui racontent l'attaque : le balayage qui précède l'exploitation, le GET qui appelle
le web shell, les autres requêtes de l'IP de l'attaquant. L'analyste doit aussi pouvoir
pivoter : toutes les requêtes d'une IP, tous les clients d'une URL, l'activité d'une
heure donnée.

## Décision

- Le moteur `weblogs` garde **toutes** les requêtes des journaux d'accès (IIS, HTTP.sys,
  Apache, nginx) dans une table `http_requests` de la base du dossier, dans la même
  passe que les règles. Champs retenus :
  - horodatage, et si le fuseau est connu ;
  - serveur, site, hôte virtuel, IP du serveur, IP cliente, utilisateur ;
  - méthode, chemin, paramètres, code, octets, durée ;
  - User-Agent (les `+` d'IIS décodés), Referer ;
  - signalée ou non par une règle ;
  - fichier et ligne d'origine.
  La ligne brute n'est pas copiée : le fichier et la ligne y renvoient.
- Plafond de 5 millions de requêtes par collecte. Au-delà, les règles lisent toujours
  tout, mais la vue est partielle et le signale.
- Les requêtes d'une analyse précédente sont remplacées à la fin de la nouvelle. Une
  analyse en échec n'efface pas les précédentes. La table suit les collectes dans les
  transferts et les purges. La version du parseur change : les collectes déjà
  analysées sont proposées à la relance.
- API (lecture du dossier), filtres communs : texte dans l'URL, IP, URL exacte,
  méthode, code (`404` ou `4xx`), User-Agent, site, signalées, période.
  - `GET /api/collections/{id}/http/requests` : liste paginée.
  - `GET /api/collections/{id}/http/stats` :
    - par IP : requêtes, erreurs, écritures, signalées, URL distinctes, User-Agents,
      première et dernière vue ;
    - par URL : requêtes, IP distinctes, erreurs, écritures, signalées ;
    - répartition des codes, des méthodes, des User-Agents et des sites ;
    - histogramme par heure, ou par jour au-delà de deux semaines.
- Onglet « Requêtes HTTP » de la collecte :
  - histogramme cliquable pour zoomer sur une période ;
  - tables des IP et des URL avec plusieurs tris : « plus d'URL distinctes » fait
    ressortir un balayage, « plus rares » un web shell ;
  - un clic sur une ligne filtre tout le reste ;
  - liste des requêtes et détail avec pivots (même IP, même URL, même User-Agent).

## Conséquences

- La base du dossier grossit d'environ 200 à 300 octets par requête, index compris :
  de l'ordre de 1 à 1,5 Go pour 5 millions de requêtes.
- Les agrégats sont calculés à la demande. Sur plusieurs millions de lignes, une
  statistique sans filtre peut prendre quelques secondes.
- Les journaux d'erreurs (Apache, nginx, PHP) ne sont pas dans cette vue : ils restent
  dans la timeline.
- La vue est par collecte. Le pivot d'une IP sur toutes les collectes du dossier
  passe toujours par la timeline du dossier.
