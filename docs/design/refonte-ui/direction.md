# Refonte de l'interface : direction

Ce document garde l'étude : audit, références, tokens et plan. La décision et ses conséquences sont dans l'[ADR 0022](../../adr/0022-dossier-espace-de-travail.md), les règles à suivre en codant dans [`frontend/README.md`](../../../frontend/README.md).

- **Statut** : direction validée le 15 décembre 2026 (jaune en surligneur seulement, lignes de 32 px). Les étapes 1 à 4 sont faites, les suivantes sont prévues.
- **Maquette** : [maquette.html](maquette.html), à télécharger puis ouvrir dans un navigateur. Elle montre aussi ce qui reste à faire.
- Toutes les données sont fictives.

## Idée directrice

Le dossier devient l'espace de travail. On y entre, la barre latérale montre ses vues, et on y travaille au clavier avec la liste et la preuve côte à côte. Le reste (collecteurs, règles, administration) passe au second plan.

## Audit avant la refonte

Mesures faites sur le commit `eb1da3a`, avec une API simulée et un dossier fictif de 17 règles, en 1440 × 900. Les numéros de ligne renvoient à ce commit.

| Impact | Constat | Preuve |
|---|---|---|
| Fort | L'onglet Détections affiche 7 règles sur 17. La première ligne commence à 371 px du haut. Le titre d'une règle s'empile jusqu'à 4 lignes dans une colonne étroite. | Mesuré ; `components/Findings.tsx` |
| Fort | Le panneau de détail recouvre la moitié droite de la liste (règle, cible, machine, tri). On ne voit plus ce qu'on trie. | `styles.css`, `.drawer`, 680 px en position fixe |
| Fort | Les règles, les détections et les événements ne sont pas atteignables au clavier : ce sont des `<tr onClick>` sans focus ni lien. Aucun raccourci hormis Échap. | `Findings.tsx:244`, `:306`, `Cases.tsx:427` |
| Fort | Qualifier une détection demande une ligne, une liste déroulante, un choix et un bouton, sans passage à la suivante ni annulation. | `Findings.tsx`, `FindingDrawer` |
| Fort | « Supprimer » a deux sens : masquer une règle bruyante, et effacer un dossier ou une collecte. Avec une suppression définitive, la confusion devient dangereuse. | `Findings.tsx:263`, `Cases.tsx:251` |
| Moyen | Les filtres des détections ne sont pas dans l'URL : changer d'onglet les perd, et un lien ne les partage pas. | `Findings.tsx:60-68` |
| Moyen | Huit boutons de même poids en tête de dossier, dont « Supprimer » à côté de l'action principale. | `Cases.tsx`, `CaseDetail` |
| Moyen | Les valeurs de la preuve sont dans un bloc JSON. Pour pivoter sur une IP, il faut la copier, changer d'onglet et la coller. | `Findings.tsx:547` |
| Moyen | La timeline n'a pas de vue d'ensemble : aucune densité, deux champs de date, 10 lignes visibles. | `Cases.tsx`, `CaseTimeline` |
| Moyen | Texte secondaire et sévérités moyenne et élevée entre 3,6 et 3,9:1 en clair. Le seuil AA est de 4,5:1. | `--ink-3`, `--sev-medium`, `--sev-high` |
| Faible | Deux formats d'heure (`03/12/2026 21:47:12 UTC` et ISO avec millisecondes). | `fmtDate`, `Cases.tsx:428` |
| Faible | 13 confirmations passent par `window.confirm`. | `grep` sur `frontend/src` |
| Faible | Les couleurs de machines se répètent après la sixième et concurrencent celles des sévérités. | `Cases.tsx:430` |

À garder : IBM Plex, le ton sobre, la vue « par règle » par défaut, le tri conservé entre analyses, le pivot qui respecte les frontières d'une IP, l'UTC partout, les textes d'aide précis.

## Ce qui change par rapport à la passe du 7 décembre (321513f)

| Avant | Après | Pourquoi |
|---|---|---|
| Contenu blanc bord à bord, barre latérale séparée par un filet | Panneaux posés sur un cadre teinté | Permet deux panneaux côte à côte avec une limite nette (Rex, Linear) |
| Jaune sur les boutons principaux et l'onglet actif | Jaune réservé au surligneur : ce que l'analyste cherche. Boutons principaux en encre | Le jaune voisinait avec la sévérité moyenne et ne voulait rien dire de précis |
| Texte 14 px, lignes de 45 px et plus | Texte 13 px, lignes de 32 px (25 px en timeline) | Densité d'un outil utilisé des heures |
| Sévérité : carré coloré et mot répétés sur chaque ligne | Un signe à barres, et des groupes par sévérité | Lisible sans la couleur, libère une colonne |
| Gris bleutés | Gris neutres ; en sombre, le contenu est plus sombre que le cadre | Moins de couleur de fond, les sévérités ressortent |

Inchangé : police, absence de cartes de chiffres, pas de barre colorée sur les encadrés, textes sobres.

## Références

Rex est le terminal de Superlogical, l'entreprise de Mitchell Hashimoto ([page officielle](https://www.superlogical.com/rex)). Les écrans étudiés viennent de cette page et de l'[article de Flavio Copes](https://flaviocopes.com/rex/).

| Source | Ce qu'on reprend | Où |
|---|---|---|
| Rex, fenêtre | Blocs arrondis posés sur un cadre, contenu plus sombre que le cadre en mode sombre | Toute l'interface |
| Rex, Activity | Tâches groupées par « attend une réponse / en cours / terminé » | Activité, qui remplace la visite de l'écran Tâches. « Vous attend » sert déjà : archive protégée sans mot de passe |
| Rex, Command Palette | Raccourci affiché sur chaque ligne, touches rappelées en pied | Palette ⌘K |
| Linear, [liste d'issues](https://mobbin.com/screens/e142df2a-3527-499c-8f81-1b715947ac0c) | Une ligne par élément, groupes, barres de priorité, onglets de statut | Détections, dossiers |
| Linear, [inbox](https://mobbin.com/screens/beb9d6b3-ec34-46d7-9332-320fcb32a338) | Liste à gauche, élément ouvert à droite | Tri des détections |
| Linear, [issue](https://mobbin.com/screens/d0f8ebba-34b7-469c-a708-1069e55a3e02) | Position « 2 / 5 », précédent et suivant | Détail d'une règle |
| [Railway](https://mobbin.com/screens/7b2a7c2d-d2af-4473-a8fd-7a4436fd316a), [Supabase](https://mobbin.com/screens/3ca1f3d3-61c7-40f6-a238-57ec41878890), [Modal](https://mobbin.com/screens/1f2f0cd1-eadb-435f-9632-116b03a1fc22) | Densité au-dessus de lignes en chasse fixe | Timeline, déclinée en une piste par machine |
| [Twenty](https://mobbin.com/screens/ededb987-eca2-4c04-b352-545c2b874c02) | Tableau dense et panneau de champs | Détail d'un événement |
| [Vercel](https://mobbin.com/screens/a5ac35a4-139a-4c45-a7fa-e2698143c045), [Relevance AI](https://mobbin.com/screens/552cef13-e0e1-41d4-8715-9b5b7d65cb43) | Taper le nom pour confirmer | Suppression d'un dossier |

## Tokens

| Rôle | Clair | Sombre |
|---|---|---|
| Cadre | `#f0f0f2` | `#222327` |
| Panneau | `#ffffff` | `#121316` |
| Panneau, en-têtes de groupe | `#f7f7f8` | `#191a1e` |
| Filet / filet fort | `#e2e2e6` / `#cdced4` | `#2e2f35` / `#45474f` |
| Encre 1 / 2 / 3 | `#1b1c20` / `#4f525b` / `#686b75` | `#e7e8eb` / `#b0b3bb` / `#8e919b` |
| Position du clavier, focus | `#2563c9` | `#6ba1f5` |
| Surligneur | `#ffe17a` | `#e9bd35` |
| Critique / élevée / moyenne | `#c4281c` / `#b84e00` / `#8a6400` | `#ff7566` / `#f59a4c` / `#d9b545` |
| Faible et info | encre 3 | encre 3 |

Les trois encres ont au moins 4,6:1 sur tous les fonds, dans les deux thèmes.

- **Typographie** : IBM Plex Sans 13/18 en texte courant, 12 en secondaire, 15 pour le titre du détail, 20 pour un écran plein. IBM Plex Mono 12 pour tout ce qui vient des preuves : heures, machines, chemins, hash. Graisses 400, 500, 600.
- **Espacements** : 4, 6, 8, 10, 14, 18. Marge intérieure d'un panneau 14, écart entre panneaux 6.
- **Rayons** : 4 (touche, case), 6 (bouton, champ), 10 (panneau, menu), 12 (palette).
- **Ombres** : seulement sur ce qui flotte (menu, palette, notification).

## Règles d'usage

- **Couleur** : rouge, orange et ocre pour la sévérité, bleu pour la position du clavier, jaune pour ce qu'on cherche. Rien d'autre n'est coloré, sauf le vert de réussite.
- **Densité** : une ligne par élément, jamais de retour à la ligne dans une liste. Le texte complet est dans le détail et au survol. On ne tronque jamais un nombre ou une heure.
- **Colonne de période** : chaque règle porte une barre de sa première à sa dernière occurrence. La liste raconte l'enchaînement. Elle n'utilise que des champs déjà renvoyés par l'API.
- **Timeline** : une piste par machine, la position remplace les six couleurs. « Surligner » garde le contexte, « Filtrer » le retire. Les silences de plus de 30 minutes sont indiqués.
- **Valeurs** : toute valeur d'une preuve s'ouvre en menu (pivoter, surligner, ajouter aux IOC, copier).
- **Vocabulaire** : on *masque* une règle, on *supprime* des données.

### Clavier

| Touche | Action | Étape |
|---|---|---|
| `J` `K` ou flèches | Parcourir | 3, fait |
| `/` | Rechercher | 3, fait |
| `X` | Sélection multiple : détections en vue « Une par une », règles sinon | 3 et 4, fait |
| `V` `F` `B` `E` | Vrai positif, faux positif, bénin, en cours ; passe à la suivante | 4, fait |
| `Z` | Annuler le dernier tri | 4, fait |
| `A` `M` | Attribuer, masquer | 4, fait |
| `T` `P` | Voir dans la timeline, pivoter | 5, fait |
| `N` `I` | Occurrence surlignée suivante (`Maj+N` : précédente), détail | 5, fait |
| `⌘K` `?` | Palette, raccourcis | 7, fait |
| `G` puis `D` `T` `O` | Détections, timeline, dossiers | 7, fait |
| `C` | Nouveau dossier, dans la liste des dossiers | 8, fait |

La palette reconnaît une IP, un domaine ou un hash collé et propose d'abord de pivoter dessus.

Écarts avec la maquette, à l'étape 7 :

- `?` ouvre la liste des raccourcis, et non la palette : la palette ne montre que les touches des commandes de l'écran en cours.
- Hors d'un Mac, la palette s'ouvre par `Ctrl+K`. Sur un Mac, seulement par `⌘K` : `Ctrl+K` y efface la fin de la ligne dans un champ.
- La palette reconnaît aussi une URL, un nom de fichier, une adresse IPv6, et un indicateur neutralisé (`hxxp`, `[.]`), comme le serveur.
- Hors d'un dossier, une IP collée propose les dossiers ouverts où pivoter.
- Pas de « Aller à un dossier… » (`⌘O`) : taper le nom d'un dossier suffit. Pas de « Importer une collecte » (`⌘I`) ni de changement de thème : l'import reste sur l'écran du dossier, et l'interface suit le thème du système.

### États

- **Chargement** : lignes grises aux dimensions réelles, après 150 ms, sans scintillement. En changeant de filtre, l'ancienne liste reste affichée.
- **Vide** : dit pourquoi c'est vide et propose la suite (« Tout est trié », « Aucune règle ne contient… »).
- **Erreur** : dans le panneau concerné, dit ce qui est préservé, avec « Réessayer ».

### Mouvement

L'interface est utilisée des centaines de fois par jour : presque rien ne bouge.

| Élément | Mouvement |
|---|---|
| Bouton enfoncé | `scale(0.97)`, 140 ms, `cubic-bezier(0.23, 1, 0.32, 1)` |
| Menu, Activité | `scale(0.97)` et opacité, 150 ms, même courbe, depuis le déclencheur |
| Notification | Glisse du bas, 400 ms `ease`, transition et non keyframes |
| Dialogue | Opacité et `scale(0.98)`, 200 ms à l'ouverture, 150 ms à la fermeture |
| Progression | `scaleX` linéaire, pas la largeur |

Sans animation, volontairement : palette, déplacement au clavier, sortie d'une ligne triée, changement d'onglet ou de vue, graphique de densité. Avec `prefers-reduced-motion`, on garde les fondus et on retire les déplacements.

## Ce que l'interface attend de l'API

| Besoin | Pour | Remarque |
|---|---|---|
| Nombre d'événements par machine et par tranche de temps | Pistes de la timeline | Fait à l'étape 6 ([ADR 0031](../../adr/0031-densite-de-la-timeline.md)) : calculé à la demande sur l'index `events(collection_id, ts)`, 0,55 s pour 6 millions d'événements. Pas de précalcul |
| Annulation d'un tri groupé | `Z` | Fait à l'étape 4 ([ADR 0030](../../adr/0030-annulation-d-un-tri.md)) : le serveur garde l'état précédent de chaque détection et le rend |
| Règles à traiter, machines, dernière activité par dossier | Liste des dossiers | Fait à l'étape 8 ([ADR 0032](../../adr/0032-activite-et-taches-par-dossier.md)) : `GET /api/cases` compte les règles qui ont une détection ouverte, et celles que personne n'a regardées |
| Ce qui attend, ce qui tourne, ce qui vient de finir | Activité | Fait à l'étape 8 (même ADR) : `GET /api/activity`, limité aux dossiers dont le compte est membre. Pas d'avancement en pourcentage |
| Membres et accès d'un dossier | Liste, « Accès et conservation » | [ADR 0021](../../adr/0021-cloisonnement-par-dossier-et-suppression.md), étape 3 |

La suppression définitive a son API (ADR 0021) : nom exact, avancement, relance et procès-verbal. Depuis l'étape 10, elle a sa page : `GET /api/cases/{id}/inventory` compte ce qui sera effacé, et `GET /api/deletions/{id}` rend l'avancement à qui l'a demandée.

## Étapes

Une pull request par étape.

| Étape | Contenu | API |
|---|---|---|
| 1 | Tokens, contrastes, signe de sévérité, boutons, vocabulaire « Masquer ». Mise en page inchangée | Non |
| 2 | Cadre, barre latérale par dossier, actions du dossier rangées dans un menu | Non |
| 3 | Détections en deux panneaux, filtres dans l'URL, parcours au clavier, premiers tests de bout en bout du front | Non |
| 4 | Raccourcis de tri, sélection multiple, annulation. Fait | Petite |
| 5 | Timeline : lignes denses, surligner ou filtrer, silences, détail à côté, menu des valeurs. Fait | Non |
| 6 | Pistes de densité et choix de la période au glisser. Fait | Oui |
| 7 | Palette ⌘K et reconnaissance des indicateurs. Fait | Non |
| 8 | Liste des dossiers et Activité. Fait | Petite |
| 9 | Autres écrans (collecteurs, sources, règles, utilisateurs) et remplacement des `window.confirm` restants. Fait | Non |
| 10 | Membres et accès par dossier (ADR 0021, étape 3), page dédiée pour l'inventaire avant suppression. Fait | Oui |

Les étapes 1 à 3 suffisent pour juger la direction en conditions réelles. Aucune n'ajoute de dépendance à l'application. L'étape 3 ajoute `@playwright/test`, pour les tests seulement.

Depuis l'étape 4, un statut ou un analyste s'applique au clic ou à la touche, sans bouton « Appliquer » : trier une règle ne touche que les détections que la liste compte pour elle, et `Z` rend l'état précédent. Le message de tri reste dans le pied du panneau, avec « Annuler ».

Depuis l'étape 5, la timeline du dossier et celle d'une collecte sont le même écran. La machine est écrite en chasse fixe, sans pastille de couleur : les pistes par machine viennent à l'étape 6. Une occurrence plus lointaine que ce que l'API laisse parcourir (10 000 événements fusionnés) s'atteint en resserrant la période autour d'elle. Depuis l'étape 6, une piste par machine montre l'activité de la période et ses détections critiques et élevées. Les pistes montrent toujours la période choisie : glisser dessus la resserre, « Élargir » la triple, « Toute l'étendue » la retire. La maquette gardait une étendue fixe et y posait une sélection ; sur un vrai dossier, dont les événements s'étalent sur des années, la sélection d'une heure n'aurait pas fait un pixel. Un clic mène au premier événement de l'instant pointé, et la piste de la machine courante porte le curseur de la liste.

Depuis l'étape 8, la liste des dossiers montre pour chacun ses règles critiques et élevées encore ouvertes, ses règles à traiter, ses machines, ses membres et sa dernière activité. « Activité », en haut de la barre latérale, réunit ce qui attend l'analyste (une archive protégée dont il peut donner le mot de passe), ce qui tourne et ce qui vient de finir dans ses dossiers. Un point sur le bouton dit qu'une chose l'attend.

Écarts avec la maquette, à l'étape 8 :

- Pas de notification qui glisse du bas : le message de tri reste dans le pied du panneau, et ce qui se termine ailleurs se lit dans Activité. Une notification qui recouvre la liste pendant un tri au clavier gênerait plus qu'elle n'aide.
- Pas de barre d'avancement dans Activité : une tâche ne publie pas où elle en est. Le panneau dit depuis quand elle tourne.
- Les onglets « Mes dossiers » et « Tous » n'apparaissent qu'à qui peut voir des dossiers dont il n'est pas membre. Un tel dossier ne montre que son nom, et « Rejoindre ».
- La recherche de la liste porte sur le nom, la référence, la description et les membres, pas sur les machines : la liste n'en reçoit que le nombre.
- Sur un téléphone, Activité est dans le menu, avec la barre latérale.

Depuis l'étape 9, aucune confirmation ne passe par `window.confirm` (il en restait 19). Une question s'ouvre dans un dialogue de l'application : son titre nomme ce qu'on touche, son texte dit ce qui disparaît, son bouton porte un verbe, et le focus part sur « Annuler » quand l'action retire quelque chose. Dans les écrans de la plateforme (collecteurs, bibliothèque, sources, règles, IOC, comptes, rôles), une ligne ne montre plus qu'un bouton ; le reste est dans son menu « … », « Supprimer » en dernier. La liste des sources, dont les boutons sortaient du panneau à 1440 px, tient à 1100 px.

Ces écrans gardent leurs tableaux : ils servent à régler la plateforme, pas à trier sous pression, et la maquette ne les dessinait pas. Ni parcours au clavier ligne à ligne, ni filtres dans l'adresse.

Depuis l'étape 10, supprimer un dossier ouvre une page, `/cases/{id}/delete`, et non plus un dialogue. Elle montre ce qui sera effacé (collectes et taille sur le disque, événements, détections et tris, règles masquées, IOC, collecteurs, base, accès des membres), prévient des traitements qui seront arrêtés, dit ce qui reste, puis demande le nom du dossier. La même page suit ensuite les étapes du serveur et finit sur les contrôles du procès-verbal, ou sur l'étape où la suppression s'est arrêtée, avec sa cause et « Relancer ». L'adresse garde le numéro de la suppression : on peut quitter la page et y revenir, depuis Activité.

Écarts avec la maquette, à l'étape 10 :

- Pas de ligne « copies de travail et caches d'analyse » : la taille du répertoire du dossier les compte déjà, avec les archives et les fichiers extraits.
- Pas de barre d'avancement : le serveur donne l'étape en cours, pas un pourcentage. Les étapes sont listées, faites, en cours ou en attente.
- Pas d'empreinte de la preuve à l'écran : le procès-verbal se télécharge, et porte les empreintes des collectes.
- La page s'appelle « Supprimer le dossier », pas « Accès et conservation » : les membres ont leur dialogue depuis l'étape 3 de l'ADR 0021, et il n'y a pas de durée de conservation à régler.

Écart avec la maquette : la recherche porte sur le message des événements, seul texte indexé, et non sur leurs champs. Une valeur qui n'apparaît que dans un champ n'est donc ni surlignée ni comptée, et l'écran le dit (« dans son message »).
