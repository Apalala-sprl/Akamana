# 006 — Tâches

- [x] T1 Migration `031_acme.sql` (clés de liaison, comptes, jetons, commandes), enregistrée dans `db.rs`
- [x] T2 `backend/src/acme.rs` : JWS, empreinte RFC 7638, jetons anti-rejeu, liaison de compte, commandes, CSR, certificat, révocation
- [x] T3 `crypto::generate_tls_material` : signer une clé publique fournie (`subject_public_key`)
- [x] T4 API d'administration `/api/v1/acme/{settings,eab-keys}`
- [x] T5 Interface : Réglages → « ACME server » (activation, AC, validité, clés par machine, commandes prêtes à coller), dictionnaire français
- [x] T6 Monitoring : espace pastille / statut, compteurs en borne
- [x] T7 Tests unitaires (9) : empreinte RFC 7638, HMAC RFC 4231, signature ES256 et altérations, noms, commande, CSR ; `cargo fmt`, `clippy --all-targets -D warnings`, 71 tests
- [x] T8 `docs/acme.md`, renvoi dans `docs/api_reference.md`
- [ ] T9 Essai sur Test avec un vrai client ACME : émission pour un nom autorisé, refus pour un nom non autorisé
- [ ] T10 Validation par Emmanuel, puis promotion Valid / Prod (Emmanuel seul)
