# 0022. Le dossier comme espace de travail dans l'interface

- Statut : Acceptée
- Date : 2026-12-15

## Contexte

L'interface présentait chaque objet (dossiers, collectes, collecteurs, règles) dans
sa page, avec une barre latérale identique partout. Une enquête se passe pourtant dans
un seul dossier, pendant des heures, surtout à trier des détections. Mesures faites
avec un dossier fictif de 17 règles, en 1440 × 900 :

- l'onglet Détections montrait 7 règles sur 17, la première à 371 px du haut ;
- ouvrir une détection couvrait la moitié droite de la liste : on ne voyait plus ce
  qu'on triait ;
- règles, détections et événements n'étaient pas atteignables au clavier ;
- les filtres n'étaient pas dans l'adresse : changer d'onglet les perdait ;
- « supprimer » voulait dire masquer une règle bruyante ou effacer un dossier. Avec la
  suppression définitive (ADR 0021), la confusion devient dangereuse ;
- le texte secondaire et deux sévérités étaient sous le contraste AA (4,5:1).

L'audit complet, les références et la maquette sont dans
[`docs/design/refonte-ui`](../design/refonte-ui/direction.md).

## Décision

- **Le dossier est l'espace de travail.** La barre latérale porte le dossier courant et
  ses vues. Il reste courant quand on passe par les collecteurs ou les règles. Ce cadre
  suit le cloisonnement de l'ADR 0021 : un dossier absent de la liste renvoyée par
  l'API n'apparaît nulle part.
- **La liste et la preuve sont côte à côte.** Les panneaux défilent, la page jamais.
  Une ligne de liste fait 32 px et ne revient pas à la ligne ; le texte complet est dans
  le détail. Sous 860 px de large, le détail s'ouvre par-dessus la liste.
- **Le tri se fait au clavier.** Une liste est un seul arrêt de tabulation, et une position
  unique s'y déplace. Les raccourcis se taisent dans un champ, un menu ou un dialogue.
- **L'adresse porte l'état.** Vue, filtres et règle ouverte sont dans l'URL : ils
  survivent au rechargement et se partagent.
- **Chaque couleur a un seul sens.** Rouge, orange et ocre pour la sévérité, bleu pour la
  position et le focus, jaune pour ce que l'analyste cherche. La sévérité se lit aussi
  sans la couleur, par la forme du signe.
- **On *masque* une règle, on *supprime* des données.** Une action irréversible annonce
  ce qu'elle touche, et n'est jamais voisine de l'action principale.
- **Les parcours sont testés dans un navigateur**, avec Playwright, sur l'application
  compilée et une API simulée (`frontend/e2e`). Pas de base ni de backend : les tests
  durent quelques secondes et tournent à chaque pull request.

Toujours pas de bibliothèque de composants : CSS maison, éléments HTML natifs
(`<dialog>`, `<select>`) et React. Playwright ne sert qu'aux tests.

## Conséquences

- Les 17 règles du dossier de mesure tiennent à l'écran avec la preuve à côté.
- Les adresses existantes marchent toujours (`/cases/1?tab=findings`, `/collections/3`).
- L'API ne change pas. Elle limite deux choses : la densité de la timeline et
  l'annulation d'un tri groupé demandent de nouveaux points d'entrée.
- Sans annulation, trier toute une règle garde un bouton « Appliquer à N détections » :
  l'action touche aussi les détections que les filtres cachent.
- L'API simulée peut s'écarter du vrai backend. Elle est typée avec `types.ts`, ce qui
  attrape les changements de champ, pas ceux de comportement. Un parcours sur un vrai
  backend reste nécessaire avant une version.
- Deux densités cohabitent tant que les autres écrans ne sont pas repris.

## Alternatives écartées

- **Garder les pages et resserrer la liste** : gagne des lignes, mais la preuve continue
  de couvrir la liste, qui est le vrai frein au tri.
- **Une bibliothèque de composants ou Tailwind** : menus et dialogues tout faits, contre
  une dépendance à suivre et une réécriture de tous les écrans. Le navigateur fournit
  déjà le dialogue modal ; il manquait un menu, 155 lignes.
- **Les tests sur un vrai backend dans la CI** : plus fidèles, mais ils demandent
  PostgreSQL, des collectes et des moteurs d'analyse pour vérifier une touche. Les tests
  d'intégration Go couvrent déjà l'API.
- **Un raccourci qui trie sans confirmation dès maintenant** : rapide, mais une frappe de
  trop trierait 1 300 détections sans retour possible. Il viendra avec l'annulation.
