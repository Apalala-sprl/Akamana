# 001 — Tâches

- [x] T1 Vérifier le stockage des dates en base (`tls_keys.valid_from` / `valid_to` : présents)
- [x] T2 `GET /certificates/tls/{id}` : ajouter `valid_from`, `valid_to` (`tls_detail_json`)
- [x] T3 `GET /certificates/tree` : ajouter `serial_hex` (`tree_leaf_json`)
- [x] T4 Tests unitaires `tls_detail_exposes_dates_and_serial`, `tree_leaf_exposes_dates_and_serial`
- [x] T5 Interface : ligne « Émis le · Expire le · Série » sous chaque nœud de l'arbre TLS (`buildCertDatesMeta`)
- [x] T6 i18n : `Issued`, `Serial` dans `web/i18n-fr.js` ; busters `style.css`, `i18n-fr.js`, `app.js` bumpés
- [x] T7 OpenAPI : routes `/certificates/tls`, `/certificates/tls/{id}`, `/certificates/tree` + schémas ; `docs/openapi.yaml` régénéré
- [x] T8 `docs/api_reference.md` : champs de date documentés
- [x] T9 `cargo fmt --check`, `cargo clippy --all-targets -D warnings`, `cargo test` complets (WSL)
- [ ] T10 Vérification sur https://akamana.test.apalala.be après déploiement
- [ ] T11 Validation par Emmanuel, puis promotion Valid / Prod (Emmanuel seul)
