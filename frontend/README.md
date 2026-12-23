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
| `src/components/Menu.tsx`, `icons.tsx` | Menu déroulant au clavier, icônes |
| `src/components/ui.tsx` | Chargement (`useLoad`), actions (`useAction`), formats de date, signe de sévérité, dialogue, pagination |
| `src/components/Findings.tsx` | Détections : filtres, liste, sélection, clavier, tri et annulation |
| `src/components/FindingDetail.tsx` | Preuve, et formulaire de tri : statut et analyste s'appliquent au clic |
| `src/components/Suppressions.tsx` | Règles masquées |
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

**Écrans.** Un écran se pose dans un `Pane`. Le panneau défile, la page jamais. Dans une liste, une ligne fait 32 px et ne revient pas à la ligne. Une chaîne qui vient d'une preuve (heure, chemin, machine, hash) est en chasse fixe, une heure est en UTC.

**Chargement.** `useLoad` garde l'ancien résultat à l'écran pendant une requête et ignore les réponses en retard. Un état vide dit pourquoi il est vide et propose la suite.

**Adresse.** Les filtres d'un écran vivent dans l'URL. Pour les modifier, partir de `window.location.search` et non du dernier rendu : sinon deux changements rapprochés s'annulent.

**Mots.** On *masque* une règle, on *supprime* des données. Une suppression définitive demande de saisir le nom.

**Mouvement.** Seulement `transform` et `opacity`, 200 ms au plus, rien sur une action au clavier. `prefers-reduced-motion` garde les fondus et retire les déplacements.

## Clavier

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

## Tests de bout en bout

`npm run e2e` compile l'application, la sert et déroule les parcours dans Chromium. `e2e/mock.ts` simule l'API : mêmes types que le front, données fictives, tri et filtres réels, requêtes d'écriture enregistrées dans `sent`.

| Fichier | Couvre |
|---|---|
| `findings.spec.ts` | Densité, clavier, filtres, surlignage, tri d'une règle, d'une détection ou d'une sélection, touches de tri, annulation, masquage, états vide et erreur, réponse en retard |
| `deletion.spec.ts` | Nom exact exigé, suppression incomplète et relance, procès-verbal, orphelins, droits |
| `shell.spec.ts` | Dossier courant, menus et dialogues au clavier, rôle lecteur, téléphone |

N'y mettez que des données inventées : IP de documentation (`203.0.113.0/24`), domaines en `.example`. Aucune capture ni extrait d'un vrai dossier.
