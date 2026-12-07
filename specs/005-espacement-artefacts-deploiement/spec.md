# 005 — Espace entre les cadres du plan de déploiement

- **Demande** : 2026-12-07, Emmanuel
- **Statut** : implémentée sur `master` (Test, s10). Non vérifiée par Emmanuel. Valid et Prod non promues.

## Demande

> Je pense que l'exportation a toujours un problème de manque d'espace entre
> les cadres dans la partie de déploiement.

## Cause

Dans l'onglet Déploiement d'un certificat, la carte « Deployment journal »
empile les artefacts du plan (commandes, PEM, clé, « Other formats »,
avertissements) dans `#deploy-artifacts`, un simple corps de carte : aucune
règle ne les séparait, leurs cadres se touchaient.

## Exigences

1. Les cadres de `#deploy-artifacts` sont séparés de 12 px.
2. Un long PEM défile dans son cadre et n'élargit pas la carte.
3. Sans plan généré, les zones vides (`#deploy-artifacts`, `#deploy-summary`)
   n'occupent pas de place.

## Vérification

Aperçu local du front (sans backend), cinq artefacts injectés : écart mesuré
de 12 px entre chaque cadre, largeur identique (449 px dans une carte de
477 px). Non vérifié avec un vrai plan sur Test.
