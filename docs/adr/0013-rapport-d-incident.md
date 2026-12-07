# 0013. Rapport d'incident généré à partir du tri

- Statut : Acceptée
- Date : 2026-12-07

## Contexte

Une enquête se termine par un livrable : un rapport qui dit ce qui s'est passé,
sur quelles machines, quand, avec quels indicateurs, et sur quelle base
technique. Jusqu'ici, l'analyste recopiait à la main les détections, les
horodatages et les IOC depuis l'interface. Recopier coûte du temps et
introduit des erreurs : mauvais fuseau, IOC cliquable, détection oubliée.

La plateforme sait déjà distinguer ce qui est établi de ce qui ne l'est pas :
le tri des détections (ADR 0010) porte un statut « vrai positif » et une note
d'analyse, et chaque passage d'analyse enregistre les versions des règles
(ADR 0006). Le rapport doit s'appuyer sur ces données et ne rien affirmer de
plus.

## Décision

La plateforme génère le rapport d'incident d'un dossier à la demande
(`GET /api/cases/{id}/report`), en deux formats tirés du même modèle :

- une page HTML autonome, mise en page pour l'impression : le PDF s'obtient
  avec « Enregistrer en PDF » du navigateur ;
- un fichier Markdown, pour reprendre le texte dans l'outil de rédaction de
  l'équipe.

Le rapport ne retient que les détections triées **vrai positif**, avec la
note de l'analyste. Il contient la synthèse par gravité et la période
d'activité confirmée, les machines et l'empreinte SHA-256 de chaque collecte,
les détections regroupées par règle, une chronologie limitée à 500 lignes,
les IOC du dossier plus les IOC globaux qui y ont trouvé une correspondance,
et pour chaque machine les moteurs passés et leurs versions de règles.

Les détections encore à qualifier ne sont pas listées, mais leur nombre est
annoncé : le rapport est alors marqué « provisoire ». Les faux positifs,
bénins et règles supprimées sont comptés. Les heures sont en UTC. Les IP,
domaines et URL sont neutralisés (`hxxp`, `[.]`). Chaque génération est
inscrite au journal d'audit.

Le rendu est fait par un paquet sans accès à la base (`internal/report`) ;
l'API assemble les données. Le serveur MCP expose `case_report`, qui renvoie
le Markdown à un agent chargé de rédiger le rapport final.

## Conséquences

- Le contenu du rapport dépend de la qualité du tri : une détection réelle
  non triée n'y figure pas. L'avertissement « provisoire » rend ce cas
  visible plutôt que silencieux.
- Le rapport est un instantané : il n'est pas stocké, il se régénère. Deux
  générations à des dates différentes peuvent différer si le tri a changé
  entre-temps. La date de génération figure en tête.
- Pas de format DOCX ni de PDF généré côté serveur : on évite une dépendance
  lourde (moteur de rendu, polices) dans l'image. Le Markdown couvre
  l'édition, l'impression du navigateur couvre le PDF.
- Le rapport est accessible au rôle lecteur, comme les détections qu'il
  reprend.

## Alternatives écartées

- **PDF côté serveur** (Chromium sans interface, wkhtmltopdf) : plusieurs
  centaines de Mo dans l'image et une surface d'attaque supplémentaire pour
  un résultat identique à l'impression du navigateur.
- **DOCX** : utile pour certaines équipes, mais nécessite une bibliothèque
  dédiée. Le Markdown se convertit en DOCX avec pandoc si besoin.
- **Inclure toutes les détections ouvertes** : un rapport doit présenter ce
  qui est établi. Mélanger le non trié noierait les faits.
- **Rapport rédigé et stocké dans la plateforme** (éditeur intégré) : beaucoup
  plus lourd ; l'édition se fait mieux dans les outils existants de l'équipe.
