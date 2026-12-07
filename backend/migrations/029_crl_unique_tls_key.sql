-- Une seule entrée de CRL par certificat. revoke_tls n'empêchait pas de
-- révoquer deux fois : chaque clic sur « Révoquer » ajoutait une ligne (quatre
-- pour l'ancien ai.apalala.be le 2026-12-07).
--
-- 1. Dédoublonnage : on garde, par tls_key_id, l'entrée la plus ancienne (la
--    vraie date de révocation), et à date égale le plus petit id.
DELETE c1 FROM crl_entries c1
    JOIN crl_entries c2
      ON c1.tls_key_id = c2.tls_key_id
     AND (c1.revoked_at > c2.revoked_at
          OR (c1.revoked_at = c2.revoked_at AND c1.id > c2.id));

-- 2. Chaque clic réécrivait aussi tls_keys.revoked_at avec l'heure du clic.
--    On le réaligne sur l'entrée conservée.
UPDATE tls_keys tk
    JOIN crl_entries ce ON ce.tls_key_id = tk.id
     SET tk.revoked_at = ce.revoked_at
   WHERE tk.is_revoked = true
     AND (tk.revoked_at IS NULL OR tk.revoked_at <> ce.revoked_at);

-- 3. La contrainte, posée après le ménage sans quoi elle échouerait.
ALTER TABLE crl_entries ADD UNIQUE INDEX IF NOT EXISTS uq_crl_tls_key (tls_key_id)
