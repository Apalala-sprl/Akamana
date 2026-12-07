# 004 — Tâches

- [x] T1 `AppError::Remote`, masquage de `Internal` (`public_internal_message`), journalisation des erreurs internes et de base
- [x] T2 Import TLS : `ensure_key_matches_certificate`, `cert_level` contrôlé, `require_human`
- [x] T3 Commandes d'installation de la racine : empreinte SHA-256, `safeBaseUrl`
- [x] T4 Sauvegardes : marque HMAC (`.ezbak` et dump en clair), refus sans marque, `accept_unverified`, audit `verified`, restauration réservée à un humain
- [x] T5 Mineurs : `X-Export-Password`, cache CRL 30 s, limites SAN, rétention SFTP, délais de notification
- [x] T6 Interface : confirmation pour une sauvegarde non vérifiée, 4 messages traduits, busters `app.js?v=64`, `i18n-fr.js?v=16`
- [x] T7 Documentation : `docs/backup_and_restore.md`, `docs/api_reference.md` (rattrape aussi T14 de la spec 003 pour `api_reference.md`)
- [x] T8 `cargo fmt --check`, `cargo clippy --all-targets -D warnings`, `cargo test` complets (62 tests), `verifier-web.py`
- [x] T9 `backend/openapi.json` / `docs/openapi.yaml` : `cert_level` (intermédiaire refusé aux jetons) et limites de `sans` ; les autres routes touchées ne sont pas dans la surface machine
- [ ] T10 Vérification sur Test : sauvegarde puis restauration (vérifiée), restauration d'une ancienne sauvegarde (confirmation), commande d'installation de la racine sur un hôte Linux, export `.pfx`
- [ ] T11 Validation par Emmanuel, puis promotion Valid / Prod (Emmanuel seul)
- [ ] T12 Points laissés ouverts (voir spec) : conteneur en root, AAD, dépôt de clé atomique, rotation de la KEK
