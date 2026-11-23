# 0011. Base d'IOC et chasse rétroactive comme moteur d'analyse

- Statut : Acceptée
- Date : 2026-11-23

## Contexte

Au fil d'une enquête, on accumule des indicateurs (IP, domaines, hashes, URL,
chemins, comptes) issus de l'analyse, d'un CERT ou d'un fournisseur. Il faut les
chercher dans **toutes les données déjà importées**, puis dans **chaque nouvelle
collecte**, sans y penser.

Les mises à jour de règles relancent déjà les moteurs (ADR 0004). Il manque le
même mécanisme pour les indicateurs saisis par les analystes.

## Décision

**Stockage.** Une table `iocs` contient type, valeur, description, sévérité,
source, activation, et une portée : un dossier, ou toute la plateforme si
`case_id` est vide. Un IOC global touche toutes les collectes : il est réservé
aux administrateurs. Il en va de même pour les suppressions globales de
l'ADR 0010. La valeur est normalisée selon le type (minuscules pour
domaines et hashes). Le couple portée + type + valeur est unique. L'import se
fait en masse par CSV ou par une liste collée (une valeur par ligne, type
deviné).

**Recherche par un moteur.** La chasse est un **moteur d'analyse** de plus,
`ioc`. Il bénéficie donc de tout l'existant : passages, versions, remplacement
(ADR 0006), détections, tri (ADR 0010), vues du dossier (ADR 0009). Un passage
sur une collecte :

- prend les IOC actifs qui s'appliquent : globaux, et ceux du dossier de la
  collecte ;
- cherche chaque IOC dans `events.message` et dans les détections des autres
  moteurs (titre, cible, détail). La correspondance respecte les frontières du
  type : `10.1.2.3` ne correspond pas à `10.1.2.30`, un domaine correspond
  aussi à ses sous-domaines, un hash doit être entouré de caractères non
  hexadécimaux. Les expressions régulières utilisent l'index trigrammes ;
- crée une détection par événement correspondant, avec la règle
  `IOC <type> : <valeur>`, la sévérité de l'IOC, et l'artefact et l'IOC en
  détail. C'est plafonné à 500 par IOC et par collecte, le total réel étant
  indiqué dans les statistiques ;
- enregistre comme version l'empreinte de l'ensemble d'IOC utilisé.

**Déclenchement automatique.**

- La création, la modification, la suppression ou l'import d'un IOC relance le
  moteur sur les collectes concernées : celles du dossier, ou toutes les
  collectes prêtes pour un IOC global. Ce n'est pas soumis au réglage
  `auto_reanalyze`, car l'action vient de l'analyste et coûte peu.
- La fin réussie de tout autre moteur sur une collecte relance le moteur `ioc`
  sur cette collecte, puisque les événements ou détections viennent de changer.
  Une nouvelle collecte est donc chassée automatiquement dès qu'elle est
  analysée.
- Le moteur `ioc` n'est pas lancé directement à l'ingestion : il suit les autres.
- Comme pour les autres moteurs, l'interface signale une collecte dont la chasse
  a été faite avec un ensemble d'IOC périmé.

## Conséquences

- Les correspondances d'IOC se trient, se suppriment et s'affichent dans la
  timeline et le pivot du dossier comme toute autre détection.
- Les relances sont fréquentes mais légères. `Start` ne met jamais deux passages
  en file pour le même moteur et la même collecte.
- La recherche ne lit pas `events.data` : un indicateur qui n'apparaît que dans
  le détail JSON d'un événement n'est pas trouvé. C'est une limite connue,
  acceptée pour rester sur l'index trigrammes. Les détections, elles, sont
  cherchées dans leur détail complet.
- Pas de plages CIDR, d'expressions régulières saisies par l'utilisateur ni
  d'import STIX/MISP dans cette version : extensions possibles du moteur.
- Les fichiers collectés ne sont pas hachés. Un hash n'est trouvé que s'il
  figure déjà dans un événement ou une détection, par exemple une sortie
  Velociraptor qui calcule les hashes.

## Alternatives écartées

- **Table de correspondances séparée (`ioc_matches`)** : il faudrait dupliquer
  le tri, l'affichage et les compteurs déjà offerts par les détections.
- **Recherche à la volée, sans stockage** : pas d'alerte sur les nouvelles
  collectes, et un coût payé à chaque consultation.
- **Correspondance en Go sur tout le contenu des événements** : couvre `data`,
  mais lit chaque événement de la collecte à chaque passage. On pourra y venir
  avec un automate multi-motifs si le besoin se confirme.
