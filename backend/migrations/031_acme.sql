-- Serveur ACME (RFC 8555). Un client (certbot, acme.sh, Caddy) obtient et
-- renouvelle seul ses certificats, sans défi réseau : son droit vient d'une
-- clé de liaison (External Account Binding) créée par un administrateur pour
-- une machine de l'inventaire et une liste de noms.

-- Clé de liaison. `hmac_key_enc` est chiffrée avec la KEK, la clé n'est
-- montrée qu'une fois, à la création. `allowed_names_json` borne ce que les
-- comptes nés de cette clé peuvent demander.
CREATE TABLE IF NOT EXISTS acme_eab_keys (
    id CHAR(36) PRIMARY KEY,
    machine_id CHAR(36) NOT NULL,
    name VARCHAR(255) NOT NULL,
    hmac_key_enc TEXT NOT NULL,
    allowed_names_json TEXT NOT NULL,
    created_by VARCHAR(255) NOT NULL,
    created_at DATETIME NOT NULL,
    last_used_at DATETIME NULL,
    revoked_at DATETIME NULL,
    KEY idx_acme_eab_machine (machine_id)
);

-- Compte ACME : la clé publique du client, identifiée par son empreinte
-- (RFC 7638), rattachée à la clé de liaison qui l'a autorisé.
CREATE TABLE IF NOT EXISTS acme_accounts (
    id CHAR(36) PRIMARY KEY,
    eab_key_id CHAR(36) NOT NULL,
    jwk_thumbprint VARCHAR(64) NOT NULL,
    jwk_json TEXT NOT NULL,
    status VARCHAR(16) NOT NULL,
    contact_json TEXT NULL,
    created_at DATETIME NOT NULL,
    UNIQUE KEY uq_acme_account_thumbprint (jwk_thumbprint),
    KEY idx_acme_account_eab (eab_key_id)
);

-- Jetons anti-rejeu, à usage unique : consommés par un DELETE qui doit
-- toucher une ligne.
CREATE TABLE IF NOT EXISTS acme_nonces (
    nonce VARCHAR(64) PRIMARY KEY,
    created_at DATETIME NOT NULL,
    KEY idx_acme_nonce_created (created_at)
);

-- Commande de certificat. `tls_key_id` désigne le certificat émis, rangé
-- avec les autres dans `tls_keys` (sans clé privée : elle reste chez le client).
CREATE TABLE IF NOT EXISTS acme_orders (
    id CHAR(36) PRIMARY KEY,
    account_id CHAR(36) NOT NULL,
    identifiers_json TEXT NOT NULL,
    status VARCHAR(16) NOT NULL,
    tls_key_id CHAR(36) NULL,
    created_at DATETIME NOT NULL,
    expires_at DATETIME NOT NULL,
    KEY idx_acme_order_account (account_id, created_at),
    KEY idx_acme_order_tls_key (tls_key_id)
)
