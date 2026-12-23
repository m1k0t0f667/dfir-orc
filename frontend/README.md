# Interface web

React 19, TypeScript strict, Vite, CSS maison. La direction est décrite dans l'[ADR 0022](../docs/adr/0022-dossier-espace-de-travail.md) et dans [`docs/design/refonte-ui`](../docs/design/refonte-ui/direction.md).

## Commandes

```sh
npm ci
npm run dev        # http://localhost:5173, /api est renvoyé vers localhost:8080
npm run build      # typage puis compilation dans dist/
npm run typecheck

npx playwright install chromium   # une fois
npm run e2e                       # tests de bout en bout
npm run e2e -- --ui               # les mêmes, pas à pas
```

## Organisation

| Fichier | Rôle |
|---|---|
| `src/App.tsx` | Routes, et pages réunies sous une même entrée de la barre latérale |
| `src/workspace.tsx` | Dossier courant et liste des dossiers |
| `src/components/Shell.tsx` | Cadre : barre latérale, `Pane` (panneau), `PaneHead` (son en-tête), `Zone` (pages en onglets) |
| `src/components/Menu.tsx`, `icons.tsx` | Menu déroulant au clavier, menu « … » d'une ligne (`RowMenu`), icônes |
| `src/components/ui.tsx` | Chargement (`useLoad`), actions (`useAction`), question avant une action (`useConfirm`), formats de date, signe de sévérité, dialogue, pagination |
| `src/components/Findings.tsx` | Détections : filtres, liste, sélection, clavier, tri et annulation |
| `src/components/FindingDetail.tsx` | Preuve, et formulaire de tri : statut et analyste s'appliquent au clic |
| `src/components/Suppressions.tsx` | Règles masquées |
| `src/components/Timeline.tsx` | Timeline d'un dossier ou d'une collecte : lignes, jours, silences, recherche qui surligne ou filtre, détail |
| `src/components/Density.tsx` | Pistes d'activité par machine au-dessus de la timeline : barres, détections graves, choix de la période au glisser |
| `src/components/Activity.tsx` | Activité : ce qui attend l'analyste, ce qui tourne, ce qui vient de finir, dans ses dossiers |
| `src/pages/CaseDelete.tsx` | Suppression d'un dossier : inventaire, nom à saisir, étapes, contrôles ou cause de l'arrêt |
| `src/pages/CaseList.tsx` | Liste des dossiers : règles ouvertes, machines, membres, dernière activité ; rejoindre un dossier |
| `src/components/Palette.tsx` | Palette de commandes, reconnaissance d'un indicateur collé, touches de tout écran, aide des raccourcis |
| `src/components/Values.tsx` | Champs d'une preuve, et menu d'une valeur : pivoter, surligner, ajouter aux IOC, copier |
| `src/components/Deletions.tsx` | Suppression définitive d'un dossier, suivi et procès-verbal ([ADR 0021](../docs/adr/0021-cloisonnement-par-dossier-et-suppression.md)) |
| `src/pages/` | Un fichier par écran |
| `src/styles.css` | Tokens en tête de fichier, puis cadre, détections, éléments communs |

## Règles d'usage

**Couleurs.** Passer par les tokens, jamais par une valeur en dur : le thème sombre ne change qu'eux.

| Token | Sens |
|---|---|
| `--chrome`, `--panel`, `--panel-2`, `--pop` | Cadre, panneau, en-tête de groupe, ce qui flotte |
| `--ink`, `--ink-2`, `--ink-3` | Texte, du plus fort au plus discret. Les trois passent AA sur ces fonds |
| `--sev-*` | Sévérité, toujours avec `SevSign`, lisible sans la couleur |
| `--acc` | Position du clavier et focus |
| `--mark` | Surligneur : ce que l'analyste cherche, rien d'autre |
| `--btn` | Action principale, une seule par panneau |

**Écrans.** Un écran se pose dans un `Pane`. Le panneau défile, la page jamais. Dans une liste, une ligne fait 32 px (25 px dans la timeline) et ne revient pas à la ligne. Une chaîne qui vient d'une preuve (heure, chemin, machine, hash) est en chasse fixe, une heure est en UTC.

**Chargement.** `useLoad` garde l'ancien résultat à l'écran pendant une requête et ignore les réponses en retard. Un état vide dit pourquoi il est vide et propose la suite.

**Adresse.** Les filtres d'un écran vivent dans l'URL. Pour les modifier, partir de `window.location.search` et non du dernier rendu : sinon deux changements rapprochés s'annulent.

**Mots.** On *masque* une règle, on *supprime* des données. Une suppression définitive demande de saisir le nom.

**Lignes d'un tableau.** Une ligne montre au plus un bouton, l'action la plus courante (« Modifier », « Mettre à jour », « Générer »). Le reste va dans son menu « … » (`RowMenu`), ce qui retire en dernier, après un séparateur, en rouge. Une action impossible reste dans le menu, grisée, avec sa raison (`disabled: "Attribué à des comptes"`). Une ligne sans menu garde un `<span className="no-menu" />` pour que les boutons restent alignés.

**Questions.** Jamais `window.confirm`. `useConfirm()` ouvre un dialogue de l'application :

```tsx
const confirm = useConfirm();
confirm({ title: `Supprimer la source ${s.name} ?`, text: "Ses fichiers et toutes ses versions installées sont effacés.", action: "Supprimer la source", danger: true }, () =>
  act.run(() => api.del(`/sources/${s.id}`)).then(reload),
);
```

Le titre est la question, avec le nom de ce qu'on touche. Le texte dit ce qui disparaît et ce qui reste, et rien qu'on n'ait vérifié dans le serveur. Le bouton porte un verbe, jamais « OK ». Avec `danger`, le focus part sur « Annuler » : `Entrée` ne supprime rien. Sans `danger` (relancer, réactiver), il part sur l'action. La suppression d'un dossier a sa page (`CaseDelete.tsx`), où l'on saisit le nom après avoir lu ce qui sera effacé.

**Mouvement.** Seulement `transform` et `opacity`, 200 ms au plus, rien sur une action au clavier. `prefers-reduced-motion` garde les fondus et retire les déplacements.

## Clavier

Partout, hors d'un champ de saisie, d'un menu et d'un dialogue :

| Touche | Action |
|---|---|
| `⌘K` (Mac), `Ctrl+K` (ailleurs) | Ouvrir ou fermer la palette, même depuis un champ |
| `G` puis `D` | Détections du dossier courant |
| `G` puis `T` | Timeline du dossier courant |
| `G` puis `O` | Tous les dossiers |
| `?` | Liste des raccourcis |

La seconde touche doit suivre `G` dans la seconde. Ces touches sont écoutées avant celles de l'écran : après `G`, `T` change d'écran ; seul, il garde son sens dans les détections. Sur un Mac, `Ctrl+K` reste au système, où il efface la fin de la ligne.

Dans les détections :

| Touche | Action |
|---|---|
| `J` `K` ou `↓` `↑` | Ligne suivante, précédente |
| `Début` `Fin` | Première, dernière ligne (liste active) |
| `/` | Rechercher |
| `X` ou `Espace` | Sélectionner la ligne : une détection, ou une règle |
| `V` `F` `B` `E` | Vrai positif, faux positif, bénin, en cours |
| `A` `M` | Attribuer à un analyste, masquer la règle |
| `Z` | Annuler le dernier tri ou le dernier masquage, un pas à la fois |
| `Entrée` `Échap` | Ouvrir, fermer le détail sur un petit écran. `Échap` vide aussi la sélection |

Un tri s'applique à la sélection s'il y en a une, sinon à ce que le détail annonce : « Toute la règle » ou « Cette détection ». Trier une règle ne touche que les détections que la liste compte pour elle, avec les filtres en cours. La ligne triée quitte la liste, ou le curseur passe à la suivante si elle y reste. Les touches de tri sont ignorées pendant qu'un tri s'applique et que la liste se recharge.

`Z` défait jusqu'aux 20 derniers changements de l'analyste dans cette liste. Une détection qu'un autre a triée entre-temps garde son tri, et le message le dit. Recharger la page vide cette pile.

`T` ouvre la timeline du dossier sur la machine de la détection, une demi-heure avant et après elle, le curseur sur le premier événement de cet instant. `P` pivote sur sa cible. La règle courante est écrite dans l'adresse avant de partir : « Précédent » y revient.

Dans la timeline :

| Touche | Action |
|---|---|
| `J` `K` ou `↓` `↑` | Événement suivant, précédent |
| `/` | Rechercher dans les messages |
| `N` `Maj+N` | Occurrence suivante, précédente du texte cherché |
| `I` | Montrer ou replier le détail (le choix est gardé) |
| `Entrée` `Échap` | Ouvrir, fermer le détail sur un petit écran |

## Palette

`components/Palette.tsx`. Elle liste, sans rien taper : les vues du dossier courant, ce que l'écran affiché sait faire, les autres écrans, le compte. Chaque ligne rappelle ses touches. Taper filtre les commandes sans tenir compte des accents ni de la casse, et ajoute les dossiers dont le nom contient le texte, ouverts d'abord.

**Indicateur collé.** `recognize()` lit le texte comme le fera le serveur (`GuessIOCType`, `internal/analysis/ioc.go`) : adresse IP (v4 ou v6), hash (MD5, SHA-1, SHA-256, SHA-512), URL, domaine, nom de fichier. Un indicateur neutralisé pour le partage (`hxxp://`, `[.]`) est d'abord rétabli. Reconnu, il passe devant les commandes : pivoter dans le dossier, surligner dans la timeline, ajouter aux IOC du dossier (droit `iocs.write`). Hors d'un dossier, la palette propose de pivoter dans chacun des dossiers ouverts. Un texte de trois caractères ou plus qui n'est pas reconnu peut aussi se pivoter, mais après les commandes.

**Commandes d'un écran.** Un écran déclare les siennes avec `useCommands(() => ({ title, items }))` : la fonction est appelée à l'ouverture de la palette et lit l'état du moment. Les détections y mettent le tri de la ligne ou de la sélection, l'attribution, le masquage, l'annulation, la timeline et le pivot ; la timeline, ses occurrences, son détail, ses pistes, son ordre et ses filtres. Une commande ne s'affiche que si l'utilisateur peut la lancer.

**Lancement.** La palette se ferme, le focus revient où il était, puis la commande s'exécute. Une commande marquée `stay` (ajouter aux IOC) laisse la palette ouverte et y écrit sa réponse.

Pas de commande de thème : l'interface suit celui du système.

## Timeline

Le même composant sert au dossier (machines fusionnées, colonne « Machine ») et à une collecte. Tout ce qui choisit les événements est dans l'adresse : `q`, `mode=filter`, `host`, `art`, `from`, `to` (UTC, sans fuseau), `undated=1`, `order=desc`, et `at` pour l'événement à atteindre.

**Surligner ou filtrer.** La recherche porte sur le message des événements, comme celle de l'API (`message ILIKE`, index trigramme) : une valeur présente seulement dans un champ n'est pas trouvée. Par défaut elle surligne : la liste garde tous les événements, ceux qui contiennent le texte sont marqués, et leur nombre s'affiche dans le champ. `N` va à l'occurrence suivante, sur la page ou plus loin : la page qui la contient est celle du nombre d'événements qui la précèdent, compté par l'API. « Filtrer » ne garde que les occurrences ; revenir à « Surligner » rouvre la liste complète sur l'événement où l'on était. Changer le texte surligné ne recharge pas la liste et ne déplace pas le curseur s'il est déjà sur une occurrence.

**Profondeur.** La timeline fusionnée d'un dossier ne se parcourt que sur ses 10 000 premiers événements ([ADR 0009](../docs/adr/README.md)). Une occurrence plus lointaine est atteinte en resserrant la période autour d'elle (30 minutes, puis 1 minute), et le pied du panneau le dit.

**Jours et silences.** Un titre par jour, en UTC. Entre deux événements séparés de plus de 30 minutes, une ligne dit la durée du silence, « pour ces filtres » quand un texte ou un artefact restreint la liste. Les deux se calculent sur les lignes de la page ; la requête ramène l'événement qui précède la page pour ne pas manquer un silence entre deux pages.

Dans la liste des dossiers :

| Touche | Action |
|---|---|
| `J` `K` ou `↓` `↑` | Dossier suivant, précédent (le focus suit) |
| `Entrée` | Ouvrir le dossier |
| `/` | Rechercher par nom, référence, description ou membre |
| `C` | Nouveau dossier (droit `cases.create`) |

**Activité.** Le bouton en haut de la barre latérale ouvre un panneau en trois groupes : « Vous attend » (archives protégées dont l'utilisateur peut donner le mot de passe), « En cours », « Terminé » (dix dernières tâches des 24 heures). Chaque ligne mène à sa collecte, à son collecteur ou aux sources. `GET /api/activity` ne rend que les dossiers dont le compte est membre ([ADR 0032](../docs/adr/0032-activite-et-taches-par-dossier.md)). Il est interrogé toutes les 20 secondes, toutes les 3 secondes tant que le panneau est ouvert ou qu'une tâche tourne. Le point sur le bouton dit qu'une chose attend ; son nom accessible le dit aussi.

**Pistes.** Au-dessus de la liste, une piste par machine : une barre par tranche de la période (120 tranches, hauteur en racine carrée du nombre d'événements, à l'échelle de la machine), et par-dessus les tranches qui portent une détection ouverte critique ou élevée. Les pistes montrent la période de l'adresse, ou sans période l'étendue utile des événements ([ADR 0031](../docs/adr/0031-densite-de-la-timeline.md)) ; elles ne suivent ni le texte ni l'artefact. Glisser choisit une période, à la seconde. Un clic mène au premier événement de l'instant pointé. Le nom d'une machine ne garde que ses événements. « Élargir » triple la période autour d'elle, « Toute l'étendue » la retire. Le trait bleu est l'événement courant de la liste. Au clavier, la période se saisit dans ses deux champs. Le menu « … » replie les pistes, et le choix est gardé : la requête n'est alors pas faite.

**Valeurs.** Chaque valeur d'une preuve (champs d'un événement, d'une détection, cible) est un bouton qui ouvre un menu : pivoter dans le dossier, surligner dans la timeline, ajouter aux IOC du dossier (droit `iocs.write` ; relance la recherche des IOC sur les collectes), copier. `ValueActions` dit au menu dans quel dossier il se trouve et où écrire ce qu'il a fait.

## Tests de bout en bout

`npm run e2e` compile l'application, la sert et déroule les parcours dans Chromium. `e2e/mock.ts` simule l'API : mêmes types que le front, données fictives, tri et filtres réels, requêtes d'écriture enregistrées dans `sent`. `e2e/platform.ts` porte ce qui est hors des dossiers : collecteurs, bibliothèque, sources, règles, comptes et rôles.

| Fichier | Couvre |
|---|---|
| `findings.spec.ts` | Densité, clavier, filtres, surlignage, tri d'une règle, d'une détection ou d'une sélection, touches de tri, annulation, masquage, états vide et erreur, réponse en retard |
| `density.spec.ts` | Pistes par machine, marques des détections, curseur, période au glisser, élargir, clic vers un instant, choix d'une machine, collecte, repli, erreur |
| `palette.spec.ts` | Ouverture et fermeture au clavier, filtre sans accents, indicateurs reconnus ou non, pivot, surlignage, ajout aux IOC, dossiers, `G` puis une lettre, aide `?`, commandes des détections et de la timeline, rôle lecteur, téléphone |
| `timeline.spec.ts` | Densité, jours et silences, surligner et filtrer, `N` d'une page à l'autre et au-delà de la profondeur, filtres dans l'adresse, menu des valeurs, `T` et `P` depuis une détection, collecte, rôle lecteur, erreur, écran étroit |
| `caselist.spec.ts` | Compteurs par dossier, groupes ouverts et clos, recherche dans l'adresse, clavier, création et rôle lecteur, aucun dossier, écran étroit |
| `activity.spec.ts` | Ce qui attend, ce qui tourne, ce qui a échoué, liens, bouton qui suit sans recharger la page, erreur |
| `cases.spec.ts`, `members.spec.ts` | Import et collecteur dans un dossier, déplacement, conversion, journal ; membres, rejoindre un dossier dont on n'est pas membre |
| `platform.spec.ts` | Menu d'une ligne, question avant de supprimer (focus, `Échap`, retour du focus), action grisée et sa raison, source, compte, rôle, règle Sigma, collecteur, relance d'une collecte, rôle lecteur, largeur de la liste des sources |
| `deletion.spec.ts` | Page de suppression : inventaire, nom exact, étapes, rechargement, contrôles, arrêt et relance, droit manquant, taille partielle ; liste des suppressions, procès-verbal, orphelins |
| `shell.spec.ts` | Dossier courant, menus et dialogues au clavier, rôle lecteur, téléphone |

N'y mettez que des données inventées : IP de documentation (`203.0.113.0/24`), domaines en `.example`. Aucune capture ni extrait d'un vrai dossier.
