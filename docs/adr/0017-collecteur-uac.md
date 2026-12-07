# 0017. Collecteur UAC pour les systèmes Unix

- Statut : Acceptée
- Date : 2026-12-07

## Contexte

Velociraptor couvre Windows, Linux et macOS (ADR 0003), mais en binaire compilé. Ce binaire
ne tourne pas sur des cibles fréquentes en réponse à incident :

- les hyperviseurs ESXi, cibles des rançongiciels ;
- AIX, Solaris, les BSD ;
- les appliances (NetScaler) ;
- les Linux anciens ou minimaux, et le binaire ARM64 exige glibc 2.38.

UAC (Unix-like Artifacts Collector, Apache 2.0) est un script POSIX qui
embarque ses propres utilitaires pour les systèmes qui en manquent. Il produit
une archive `uac-<machine>-<os>-<horodatage>.tar.gz` qui contient :

- `[root]/…` : les fichiers copiés depuis le système ;
- `live_response/` : les sorties des commandes ;
- `bodyfile/bodyfile.txt` : les métadonnées de tous les fichiers ;
- `hash_executables/` : les empreintes des exécutables ;
- `uac.log`.

## Décision

**Source.** UAC est une source intégrée (`tclahr/uac`, rôle `uac`) : mise à
jour, épinglage et retour arrière comme les autres outils (ADR 0004).

**Collecteur.** Un collecteur `uac` (OS `unix`, architecture `any`) est une
archive tar.gz qui contient :

- la version active d'UAC, sans les fichiers de développement ;
- un lanceur `collect.sh` qui applique les options :
  - le profil (`ir_triage` par défaut, profils lus dans la version installée) ;
  - le filtre de dates `--start-date` et `--end-date` ;
  - les empreintes des fichiers collectés (`-H`) ;
  - en option, une sortie zip chiffrée (`-f zip -P`).

Le lanceur refuse de s'exécuter hors root. Le dossier de sortie est passé en
argument, pour écrire hors des disques à préserver. Les bits d'exécution du
script et des utilitaires sont forcés dans l'archive. Le mot de passe est
masqué pour les lecteurs, comme pour Velociraptor.

**Import.** Une archive tar ou tar.gz est extraite en Go, sans 7-Zip, de façon
tolérante :

- un chemin qui sort du dossier est ramené dedans ;
- les liens et les fichiers spéciaux sont ignorés et comptés ;
- un conflit entre fichier et dossier est renommé.

Une archive de preuve ne doit pas échouer pour une entrée bizarre. Un zip
qui contient l'archive UAC et son journal `.log` est déballé à son tour, et
le journal d'acquisition (dossier, examinateur, empreintes de la sortie) va dans
les métadonnées. Le format `uac` est reconnu à la présence de `uac.log` et des
répertoires UAC. Il est détecté **avant** le traitement DFIR-ORC, qui
extrairait sinon toutes les archives `.7z` collectées sur le système. Le nom
de machine et l'OS viennent de `uac.log`, ou à défaut du nom de l'archive.

**Analyse.**

- Les moteurs Linux (journaux, Sigma, historique shell, ADR 0012), web et YARA
  trouvent leurs fichiers sous `[root]` sans modification.
- La timeline indexe les sorties CSV d'UAC, mais pas celles de `[root]`, qui
  sont des fichiers du système.
- Elle indexe chaque empreinte de `hash_executables` comme un événement
  `UAC.HashExecutables`, pour que le moteur IOC (ADR 0011) trouve un hash
  connu sur la machine.
- Elle indexe le bodyfile en dernier : un événement `UAC.Bodyfile` par
  fichier, à sa date de modification, avec les quatre dates dans le détail.
  C'est la source la plus volumineuse, et elle ne doit pas évincer le reste
  sous le plafond d'événements.

## Conséquences

- Les cibles Unix non couvertes par Velociraptor sont collectées et analysées
  avec la même chaîne.
- Le collecteur dépend de la présence de `sh` sur la cible, et de `zip` pour la
  sortie chiffrée. UAC n'a pas d'équivalent au scellement par certificat de
  Velociraptor (ADR 0003) : la confidentialité repose sur le mot de passe.
- Les sorties texte de `live_response` ne sont pas indexées : elles se
  consultent comme fichiers de la collecte.
- Pas de collecteur UAC par profil enregistré : la bibliothèque de profils
  reste propre à Velociraptor.

## Alternatives écartées

- **Velociraptor compilé pour plus de cibles** : pas de binaire officiel pour
  ESXi, AIX ni Solaris, et une chaîne de compilation à maintenir.
- **Script de collecte maison** : couverture et maintenance très inférieures
  à UAC, dont les artefacts sont maintenus par la communauté.
- **Extraction des .tar.gz par 7-Zip** : deux passes (gzip puis tar), et pas
  de contrôle fin des entrées invalides.
