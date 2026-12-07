# 006 — Serveur ACME

- **Demande** : 2026-12-07, Emmanuel
- **Statut** : implémentée sur `master` (Test, s10). Valid et Prod non promues.

## Demande

> est-ce que l'on pourrait avoir un déploiement automatique en utilisant ACME sur
> des serveurs (en reconfigurant le logiciel) ?

Puis : « Effectuez cette tâche ici : Serveur ACME dans Akamana ».

Deux demandes d'interface arrivées pendant le travail, livrées avec :

> dans la partie monitoring, laisse un espace entre le point et le OK

> pour les « statistiques », pas besoin de faire des cadres si large. […] en mode
> borne kilométrique : Healthy apparait au dessus, sur fond vert, puis en dessous,
> le chiffre est grand et centré.

## Décisions d'Emmanuel

| Question | Choix |
|----------|-------|
| Qui a droit à quel nom ? | Une clé par machine (External Account Binding), créée par un administrateur, bornée à une liste de noms. Pas de défi réseau. |
| Quelle autorité signe ? | Celle choisie dans les réglages ; ACME reste coupé tant qu'un full_admin ne l'a pas activé. |
| Durée des certificats | 90 jours par défaut. |

## Exigences

1. `GET /acme/directory` et les routes RFC 8555 (nonce, compte, commande,
   autorisation, finalisation, certificat, révocation) répondent quand ACME est
   activé ; 404 sinon, sans écriture en base.
2. Chaque requête est un JWS vérifié : signature (ES256, ES384, RS256) sous la clé
   du compte, URL signée égale à l'URL appelée, jeton anti-rejeu à usage unique.
3. Un compte ne se crée qu'avec une clé de liaison valide (HS256), liée à la clé
   publique du compte. Sans elle : `externalAccountRequired`.
4. Une commande ne porte que des noms de la clé de liaison, comparés exactement ;
   sinon `rejectedIdentifier`. Recontrôlé à la finalisation.
5. La CSR doit porter exactement les noms de la commande, une signature valide et
   une clé assez forte. Seuls les noms de la commande entrent dans le certificat.
6. La clé privée ne passe jamais par Akamana ; le certificat est rangé dans la liste
   TLS sans clé privée, rattaché à la machine, auteur `acme:<nom de la clé>`.
7. Révoquer une clé de liaison coupe ses comptes immédiatement.
8. Akamana ne fait aucune requête sortante pour ACME.
9. Réglages : full_admin connecté. Clés : humain gestionnaire TLS. La clé HMAC n'est
   montrée qu'à la création et stockée chiffrée.
10. Émission, création de compte, révocation, création et révocation de clé sont
    dans le journal d'audit.
11. 30 commandes par compte et par heure au plus.
12. Monitoring : un espace sépare la pastille du statut ; les compteurs sont des
    bornes étroites (bandeau coloré avec le libellé, grand chiffre centré dessous).

## Hors périmètre

- Changement de clé de compte (`key-change`), pré-autorisation, liste des commandes.
- Défis http-01 / dns-01 réels.
- Limite de débit sur les appels anonymes (`new-nonce`) : chaque réponse écrit un
  jeton en base, purgé après 15 minutes.

## Vérification

Voir `tasks.md`.
