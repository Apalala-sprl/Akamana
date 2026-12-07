# 002 — Un certificat TLS ne se révoque qu'une fois

- **Demande** : 2026-12-07, Emmanuel (relayée par une session Claude Code sur ws0001)
- **Statut** : implémentée sur `master` (Test, s10). Non vérifiée par Emmanuel. Valid et Prod non promues.

## Demande

> Un certificat déjà révoqué peut être révoqué de nouveau, ce qui crée des
> doublons dans la CRL.

Constat en prod le 2026-12-07 : `GET /api/v1/crl` contient quatre entrées pour
la série `A9C99648029597E262C92A947D08E6AB` (tls_key_id
`943d5b5a-0337-4c3f-b15e-367cda261a7a`, ancien `ai.apalala.be`). Emmanuel l'a
révoqué depuis l'interface, en cliquant probablement plusieurs fois.

## Cause

- `revoke_tls` (`POST /crl/revoke`) faisait un `UPDATE tls_keys` puis un
  `INSERT INTO crl_entries` sans regarder si le certificat était déjà révoqué.
- `crl_entries` n'a aucune contrainte d'unicité.
- Le bouton « Révoquer » restait actif sur un certificat révoqué.
- La génération de la CRL X.509 (`crypto::build_crl_der`) reprenait chaque
  ligne, donc chaque doublon.
- Chaque clic réécrivait aussi `tls_keys.revoked_at` avec l'heure du clic.

## Exigences

1. `POST /crl/revoke` sur un certificat déjà révoqué répond `409`
   `{"error": "certificate already revoked"}` et n'ajoute rien. L'UPDATE est
   conditionnel (`AND is_revoked = false`) et se fait dans une transaction avec
   l'INSERT : de deux requêtes simultanées, une seule passe.
2. La migration `029_crl_unique_tls_key.sql` dédoublonne `crl_entries` (garde
   l'entrée la plus ancienne par `tls_key_id`), réaligne `tls_keys.revoked_at`
   sur elle, puis pose l'index unique `uq_crl_tls_key (tls_key_id)`. Une
   violation de cet index est aussi rendue en 409.
3. La CRL X.509 ne liste chaque série qu'une fois, à sa date de révocation la
   plus ancienne (`dedup_crl_rows`).
4. Interface : le bouton « Révoquer » est désactivé pour un certificat révoqué.
   Un 409 affiche « This certificate is already revoked. », traduit dans
   `web/i18n-fr.js` (« Ce certificat est déjà révoqué. »).
5. OpenAPI et `docs/api_reference.md` documentent `POST /crl/revoke` et le 409.

## Hors champ

- Révocation d'une racine (`/certificates/root/{id}/revoke`) et des clés SSH :
  non touchées.

## Critère de fin

Sur Test : la migration passe au démarrage, une seconde révocation répond 409,
le bouton est grisé sur un certificat révoqué, `cargo test` passe en entier.
Les quatre doublons de prod disparaîtront à la promotion, par la migration.
