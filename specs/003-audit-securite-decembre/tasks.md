# 003 — Tâches

- [x] T1 Cartographie et relecture (auth, PKI, déploiement, sauvegardes, front, CI)
- [x] T2 Clés privées : sortie réservée au rôle de gestion humain, tracée ; `cert_level` contrôlé ; racine révoquée et AC SSH inactive refusées
- [x] T3 Déploiement : `ensure_deploy_binding_allowed`, identifiants et destinations distantes réservés au `full_admin`, AC refusée dans `resolve_target`
- [x] T4 Sessions : rôle relu en base, `sessions_valid_after`, jetons d'API plafonnés et supprimés avec le compte (migration 030)
- [x] T5 OIDC : correspondance exacte des groupes, configuration exigée, JWKS limité
- [x] T6 MFA : anti-rejeu TOTP (`totp_last_step`), défi WebAuthn à usage unique
- [x] T7 Comptes : changement de mot de passe limité en débit, rôle validé, dernier `full_admin` protégé, liens de réinitialisation limités
- [x] T8 Réseau : `resolved_client_ip` (entrée la plus à droite non déclarée), 401 journalisés, événements de sécurité sans webhook
- [x] T9 Commandes : certbot (liste blanche), restauration (commandes client refusées, environnement vide), sauvegarde en clair refusée, bornes KDF
- [x] T10 Divers : `download_basename`, secret d'exemple refusé, erreur CRL masquée
- [x] T11 Interface : nouvelle session après changement de mot de passe, 10 messages traduits, busters `app.js?v=63`, `i18n-fr.js?v=15`
- [x] T12 Documentation : `.env.example`, `docs/environments.md` (`TRUSTED_PROXY_IPS`)
- [x] T13 `cargo fmt --check`, `cargo clippy --all-targets -D warnings`, `cargo test` complets (56 tests)
- [x] T14 `docs/api_reference.md` : réponse de `POST /users/me/password`, intermédiaire réservé à un humain (fait avec la spec 004, OpenAPI compris pour `cert_level`)
- [x] T15 Test (s10) : `TRUSTED_PROXY_IPS=127.0.0.1,172.30.0.1` dans `config/akamana.env` (sauvegarde `.bak-20261207`), stack redéployée le 2026-12-07 ; le journal porte l’adresse réelle du client et ignore un `X-Forwarded-For` forgé
- [ ] T16 Vérification sur Test : migration 030 appliquée, connexion, changement de mot de passe, émission d'un certificat par jeton
- [ ] T17 Validation par Emmanuel, `TRUSTED_PROXY_IPS` de Valid et Prod, puis promotion (Emmanuel seul)
- [ ] T18 Failles laissées ouvertes : liste remise à Emmanuel hors dépôt, à planifier
