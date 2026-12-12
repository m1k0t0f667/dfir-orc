# 0020. Serveurs IIS et règles Sigma maison

- Statut : Acceptée
- Date : 2026-12-12

## Contexte

Les dernières CVE exploitées en masse visent des serveurs Windows exposés :
SharePoint (ToolShell, CVE-2025-53770 / 53771), Exchange (ProxyShell,
ProxyNotShell, OWASSRF), applications ASP.NET (désérialisation ViewState avec
des machineKey publiées). La config DFIR-ORC officielle collecte les journaux
IIS (`u_ex*.log`), `applicationHost.config` et les `web.config`, mais le moteur
« Logs web » (ADR 0007) ne lisait que Apache, nginx et PHP : les détections
SigmaHQ `webserver` écrites pour IIS ne tournaient jamais, et la configuration
IIS n'était pas examinée. La config ORC ne collecte pas non plus les web shells
(`.aspx` des sites, répertoire LAYOUTS de SharePoint), les fichiers ASP.NET
compilés, l'historique de configuration IIS ni les journaux HTTPERR.

Face à une nouvelle CVE, les analystes veulent aussi appliquer tout de suite la
règle Sigma publiée par un CERT ou un éditeur, sans attendre SigmaHQ ni monter
un dépôt Git comme source.

## Décision

- Le moteur « Logs web » lit les journaux W3C d'IIS et de HTTP.sys (HTTPERR),
  reconnus par leur nom d'origine (y compris sous le nom `…_u_ex261201.log_{GUID}.data`
  que leur donne GetThis) et confirmés par l'en-tête `#Fields:`. Les colonnes
  W3C sont mappées sur la taxonomie Sigma `webserver` (`cs(User-Agent)` →
  `cs-user-agent`…), avec les mêmes conventions que pour Apache
  (`cs-uri-query` porte la cible complète). IIS écrit les espaces en `+` :
  les en-têtes sont évalués sous les deux formes, car SigmaHQ utilise les deux.
  L'heure W3C est en UTC.
- Le même moteur examine `applicationHost.config`, `administration.config`,
  `redirection.config`, `machine.config` et les `web.config` : module natif,
  filtre ISAPI ou processeur de script hors des répertoires d'IIS, d'ASP.NET,
  d'Exchange et de SharePoint, module managé non Microsoft, extension statique
  confiée à un handler qui exécute du code, `machineKey` explicite (masquée dans
  la détection), `enableViewStateMac="false"`, `aspnet:AllowInsecureDeserialization`.
- Des règles plateforme couvrent ce que SigmaHQ ne couvre pas : accès au web
  shell ToolShell sans Referer, POST ToolPane.aspx d'exploitation, POST vers une
  page ASP.NET d'`aspnet_client`, page ASP.NET exécutée depuis un répertoire de
  dépôt.
- Le constructeur ORC propose l'option « Serveur web IIS / Exchange /
  SharePoint », qui ajoute des échantillons à `GetThis_Additional.xml` au moment
  de la génération (la source de configuration ORC n'est pas modifiée).
- Le même constructeur règle l'échantillon `IIS_log` de `GetThis_Default.xml`
  (`MaxTotalBytes="1500MB"`, `name_match="u_ex*.log"`) : sa limite de taille est
  retirée par défaut, et un intervalle de dates optionnel remplace le critère par
  un `name_regex`. `ntfs_find` n'a aucun critère d'horodatage ; la sélection se
  fait donc sur la date qu'IIS écrit dans le nom des journaux
  (`u_exAAMMJJ.log`, horaires `AAMMJJHH`, mensuels `AAMM`, hebdomadaires
  `AAMMSS`). Les fichiers découpés par taille (`u_extendN.log`) n'ont pas de date
  et sont toujours collectés.
- Une bibliothèque de règles Sigma maison (table `sigma_rules`) reçoit des
  règles écrites dans l'interface ou importées (`.yml`, `.yaml`, `.zip`). Elles
  sont écrites à chaque passage dans un répertoire temporaire, présenté aux
  moteurs comme une source Sigma nommée `maison` : Logs web et Journaux Linux les
  évaluent, Chainsaw reçoit celles de `product: windows`. Leur empreinte entre
  dans les versions des passages : modifier une règle marque les analyses
  concernées comme à relancer.

## Conséquences

- Les règles SigmaHQ `webserver` existantes (HAFNIUM, ProxyShell, OWASSRF,
  ToolShell…) s'appliquent aux serveurs IIS sans autre travail.
- Les règles Windows maison ne sont validées que sur leur structure : Chainsaw
  accepte des modificateurs que l'évaluateur Go ne connaît pas. Une règle mal
  écrite est ignorée par Chainsaw lors de l'analyse, sans bloquer le passage.
- Les copies de cliché instantané d'un même journal IIS qui diffèrent
  (journal du jour collecté à deux moments) sont toutes analysées : une même
  requête peut produire deux détections.
- Sans limite de taille, un serveur très actif peut produire une archive
  `GetThis_Default` de plusieurs gigaoctets : l'intervalle de dates est le moyen
  de la contenir. Le filtre par nom travaille en journées UTC (rotation par
  défaut d'IIS) ; un serveur réglé en heure locale (`localTimeRollover`) demande
  une marge d'un jour. Les mensuels et hebdomadaires qui chevauchent
  l'intervalle, et les jours 1 à 5 des mois de bord (homonymes des semaines),
  sont collectés en plus.
- Les web shells collectés par l'option IIS peuvent déclencher l'antivirus du
  poste d'analyse ou du serveur collecté.
- Les contrôles de configuration produisent des points à vérifier, pas des
  preuves : un module tiers légitime sera signalé en gravité faible ou moyenne.

## Alternatives écartées

- **Règles maison comme source Git** : possible mais trop lourd pour coller une
  règle publiée le matin même ; la source reste disponible pour les dépôts
  complets.
- **Remplacer le `+` par des espaces dans les journaux IIS** : casse les règles
  SigmaHQ écrites avec la forme brute d'IIS (HAFNIUM).
- **Modifier la source dfir-orc-config** : la mise à jour amont écraserait
  l'ajout ; l'injection à la génération suit les nouvelles versions.
