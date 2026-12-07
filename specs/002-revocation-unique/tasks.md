# 002 — Tâches

- [x] T1 `AppError::Conflict` → 409
- [x] T2 `revoke_tls` : UPDATE conditionnel + INSERT en transaction, 409 si déjà révoqué ou violation d'unicité
- [x] T3 Migration 029 : dédoublonnage, réalignement de `tls_keys.revoked_at`, index unique `uq_crl_tls_key`
- [x] T4 CRL X.509 : `dedup_crl_rows` (une série, date la plus ancienne)
- [x] T5 Interface : bouton Révoquer désactivé si `is_revoked`, message 409 traduit, busters bumpés
- [x] T6 Tests : `conflict_maps_to_409`, `a_second_revocation_is_a_conflict`, `migration_029_dedups_before_adding_the_unique_index`, `each_serial_appears_once_at_its_earliest_revocation`
- [x] T7 OpenAPI (`/crl/revoke`), `docs/openapi.yaml`, `docs/api_reference.md`
- [x] T8 `cargo fmt --check`, `cargo clippy --all-targets -D warnings`, `cargo test` complets (40 tests)
- [ ] T9 Vérification sur Test : migration appliquée, index présent, 409 sur seconde révocation
- [ ] T10 Validation par Emmanuel, puis promotion Valid / Prod (Emmanuel seul) — dédoublonne les 4 entrées de prod
