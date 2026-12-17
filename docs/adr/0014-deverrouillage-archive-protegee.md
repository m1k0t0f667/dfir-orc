# 0014. Déverrouillage des archives protégées après l'import

- Statut : Acceptée
- Date : 2026-12-07

## Contexte

DFIR-ORC range les artefacts sensibles de GetThis dans une archive imbriquée
`GetThis_Protected.7z`, chiffrée avec un mot de passe distinct de celui de la
collecte. Depuis la prise en charge de GetThis, l'import ne bloque plus sur
cette archive : il la conserve telle quelle, la signale dans les métadonnées
et analyse le reste. Le mot de passe arrive souvent plus tard, par un autre
canal. Pour l'exploiter, il fallait alors réimporter toute la collecte ou
extraire l'archive à la main sur le serveur.

Ce mot de passe protège des données sensibles : il ne doit pas se retrouver
dans la base, dans la file des tâches ni dans le journal d'audit.

## Décision

La page d'une collecte affiche les archives protégées restantes et, pour un
analyste, un champ de mot de passe. `POST /api/collections/{id}/unlock` :

1. vérifie que la collecte est prête et a des archives protégées ;
2. écrit le mot de passe dans `upload/.unlock-password` (mode 0600), comme
   le mot de passe d'import ;
3. passe la collecte en `extracting`, ce qui empêche les analyses de démarrer
   sur un arbre en cours de modification, et met en file une tâche
   `collection.unlock` qui ne contient que l'identifiant de la collecte.

La tâche lit puis supprime aussitôt le fichier. Elle extrait chaque archive à
sa place (dossier du même nom, sans extension), puis les archives `.7z`
qu'elle contient, avec le même mot de passe. Elle supprime ensuite
l'archive d'origine. Les métadonnées passent l'archive de
`protected_archives` à `unlocked_archives`. La collecte redevient `ready` et
toutes les analyses principales sont relancées pour couvrir les nouveaux
artefacts. Le tri des détections survit à ces relances (ADR 0010).

Si 7-Zip refuse le mot de passe, la sortie partielle est effacée et
l'archive reste en place. L'erreur est inscrite dans `unlock_error` et
affichée ; l'analyste peut ressaisir le mot de passe. L'audit enregistre
l'action et les archives visées, jamais le mot de passe.

Les archives enregistrées sont désormais repérées par leur chemin relatif.
Pour les collectes importées avant ce changement, seul le nom était connu :
l'archive est alors recherchée par son nom, à condition qu'elle soit
unique. Aucun chemin ne peut sortir du dossier de la collecte.

## Conséquences

- Plus besoin de réimporter une collecte de plusieurs gigaoctets pour un
  mot de passe arrivé en retard.
- Le mot de passe reste quelques instants sur le disque du serveur, dans le
  dossier de la collecte, comme celui d'import. Un arrêt brutal entre
  l'écriture et la lecture le laisse jusqu'à la prochaine tentative.
- Une réextraction complète (« réimporter ») repart de l'archive d'origine
  avec le seul mot de passe d'import : l'archive protégée redevient
  verrouillée et doit être déverrouillée de nouveau.
- Le serveur MCP n'expose pas ce déverrouillage : faire passer un mot de
  passe de données sensibles par le contexte d'un agent IA n'est pas
  souhaitable.

## Alternatives écartées

- **Mot de passe dans la charge utile de la tâche** : il resterait en clair
  dans la table `jobs`, consultable et sauvegardé avec la base.
- **Extraction synchrone dans la requête HTTP** : une archive volumineuse
  dépasserait les délais du navigateur et du proxy ; la tâche de fond suit
  le même chemin que l'import.
- **Réimport complet avec un second mot de passe** : refait toute
  l'extraction et toutes les analyses, pour une seule archive.

## Révision du 2026-12-16

La configuration par défaut de DFIR-ORC chiffre aussi `GetSamples.7z` (les
exécutables prélevés). L'import échouait donc entièrement quand son mot de
passe n'était pas fourni. Toute archive imbriquée dont 7-Zip refuse le mot
de passe est désormais mise de côté et déverrouillable comme
`GetThis_Protected.7z`. Seules les archives externes
`ORC_<SystemType>_<Computer>_<Keyword>.7z`, qui portent toute la collecte,
font toujours échouer l'import sur un mauvais mot de passe.
