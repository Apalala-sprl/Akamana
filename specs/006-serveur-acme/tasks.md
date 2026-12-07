# 006 — Tâches

- [x] T1 Migration `031_acme.sql` (clés de liaison, comptes, jetons, commandes), enregistrée dans `db.rs`
- [x] T2 `backend/src/acme.rs` : JWS, empreinte RFC 7638, jetons anti-rejeu, liaison de compte, commandes, CSR, certificat, révocation
- [x] T3 `crypto::generate_tls_material` : signer une clé publique fournie (`subject_public_key`)
- [x] T4 API d'administration `/api/v1/acme/{settings,eab-keys}`
- [x] T5 Interface : Réglages → « ACME server » (activation, AC, validité, clés par machine, commandes prêtes à coller), dictionnaire français
- [x] T6 Monitoring : espace pastille / statut, compteurs en borne
- [x] T7 Tests unitaires (9) : empreinte RFC 7638, HMAC RFC 4231, signature ES256 et altérations, noms, commande, CSR ; `cargo fmt`, `clippy --all-targets -D warnings`, 71 tests
- [x] T8 `docs/acme.md`, renvoi dans `docs/api_reference.md`
- [x] T9 Essai de bout en bout en local (MariaDB jetable + backend, client ACME d'épreuve en Python) : 38 contrôles réussis — émission, refus d'un nom non autorisé, rejeu, liaison volée, CSR élargie, révocation, clé révoquée, audit
- [x] T9b Déployé sur Test : migration 031 appliquée, `/acme/directory` répond 404 « non activé »
- [x] T9c Essai sur Test avec certbot, par Emmanuel (2026-12-07) : certificat émis pour `pki.example.com`, expire le 2027-03-07 ; refus d'un nom non autorisé non essayé avec certbot
- [ ] T9d Interface vérifiée en aperçu statique seulement (pas connectée à un backend)
- [ ] T10 Validation par Emmanuel, puis promotion Valid / Prod (Emmanuel seul)
