# 0026. Collecte guidée par la configuration IIS

- Statut : Acceptée
- Date : 2026-12-16

## Contexte

La configuration DFIR-ORC de base cherche les journaux IIS par leur nom
(`u_ex*.log`) et l'option IIS (ADR 0020) ajoute des chemins fixes
(`\inetpub\`, `\LogFiles\HTTPERR\`, `\inetpub\logs\FailedReqLogFiles\`). Or IIS
laisse régler presque tout dans `applicationHost.config` : dossier des
journaux par site ou pour tous, format IIS ou NCSA (`u_in*`, `u_nc*`),
journaux ANSI (`ex*.log` quand `logInUTF8="false"`), journal central binaire
(`.ibl`), envoi vers ETW seul (`logTargetW3C="ETW"`), journalisation coupée
(`enabled="false"`, `httpLogging dontLog`), traces des requêtes en échec
ailleurs, sites hors d'`inetpub`. HTTP.sys prend le dossier de HTTPERR dans le
registre (`ErrorLoggingDir`). Sur ces serveurs, une partie des journaux et
des web shells n'était pas collectée, sans que l'analyste le sache.

Le collecteur tourne hors ligne : la plateforme ne connaît pas la
configuration du serveur au moment de le construire.

## Décision

- Un outil Go, `dfirlab-webconf.exe` (`backend/cmd/dfirlab-webconf`, compilé
  pour windows/386 dans l'image, `WINTOOLS_DIR`), est embarqué dans le
  collecteur ORC. Il lit sur le serveur `redirection.config` (configuration
  partagée), `applicationHost.config`, le `web.config` racine de chaque site
  et le registre de HTTP.sys. Il écrit une configuration GetThis qui vise les
  dossiers déclarés, sur leurs volumes, avec les clichés instantanés, et un
  rapport `webconf.json` de ce qu'il a lu.
- Le constructeur ajoute à la fin de `ORC_config.xml` une archive optionnelle
  `DFIRLab_WebConf` : l'outil, puis `GetThis /config=%windir%\DFIRLab_WebConf\…` (ORC
  étend les variables d'environnement du chemin de configuration), puis la
  suppression du dossier. `concurrency="1"` et `queue="flush"` les enchaînent.
  Le dossier est sous `%windir%`, où seuls les administrateurs créent des
  entrées : contrairement à `Windows\Temp` ou `ProgramData`, un utilisateur
  ne peut pas y préparer un fichier ou un lien que GetThis lirait, même si
  l'outil échoue. L'outil écarte un reste de passage précédent, recrée le
  dossier avec une ACL réservée à SYSTEM et aux administrateurs et crée le
  fichier en exclusif. `%ProgramFiles%` est écarté : il ne désigne pas le
  même dossier pour l'outil 32 bits et pour ORC 64 bits.
- Le `web.config` racine d'un site n'est lu que sur un volume local : lu sur
  un partage, il ferait s'authentifier le compte machine auprès du serveur
  distant. La configuration partagée (`redirection.config`) est lue là où IIS
  la lit déjà.
  L'option est cochée par défaut (`iis_webconf_off` pour la retirer).
- Les journaux `u_ex*` restent collectés par l'échantillon `IIS_log` de la
  configuration de base (tous les volumes NTFS) : l'outil prend les autres
  fichiers des dossiers de journaux. L'intervalle de dates et la levée du
  plafond (ADR 0020) s'appliquent aussi à ses échantillons.
- Le moteur « Logs web » lit aussi les formats IIS natif (heure locale, fuseau
  inconnu, signalé) et NCSA, et les journaux ANSI. Il signale à partir du
  rapport, ou à défaut de l'`applicationHost.config` vivant collecté (valeurs
  Windows par défaut des variables) : journalisation coupée, ETW seul,
  `dontLog`, format personnalisé ou binaire, champs utiles absents, dossier
  hors de portée d'ORC (partage réseau, ReFS), et dossier déclaré dont aucun
  fichier n'apparaît dans les `GetThis.csv` de la collecte.

## Conséquences

- Les journaux et pages d'un site installé sur `D:\` sont collectés sans
  réglage, et un trou de collecte devient une détection au lieu d'un silence.
- Le collecteur contient un exécutable non signé de plus : un EDR peut le
  bloquer. L'archive est optionnelle, le reste de la collecte continue.
- Un dossier vide (site neuf, journaux purgés) et un dossier non collecté
  produisent la même détection : le texte le dit, l'analyste tranche.
- Les journaux personnalisés (`logFormat="Custom"`), sur partage réseau ou sur
  ReFS ne sont pas collectés, seulement signalés. Le journal binaire est
  collecté mais non analysé.
- Le mode hors ligne d'ORC (`%OfflineLocation%`) n'est pas couvert : l'outil
  lit la configuration de la machine qui exécute le collecteur.
- La version du moteur « Logs web » change : les passages existants sont
  marqués à relancer.

## Alternatives écartées

- **Collecter tous les `*.log` de tous les volumes** : trop volumineux et ne
  couvre ni les sites ni HTTPERR hors des chemins connus.
- **Copier les fichiers depuis l'outil** : perd la lecture NTFS brute (fichiers
  verrouillés, clichés instantanés) et le format GetThis que l'analyse sait
  lire.
- **Script PowerShell** : dépend de la stratégie d'exécution et de la version
  de PowerShell, et la lecture de la configuration ne serait pas partagée avec
  l'analyse.
- **Deux passes (collecter la configuration, puis générer un collecteur
  ciblé)** : demande un second passage sur le serveur, souvent impossible en
  réponse à incident.
