-- Coupure de session : un jeton de session émis avant cet instant est refusé.
-- Posée à chaque changement de mot de passe (par l'utilisateur, par un
-- administrateur, par lien de réinitialisation) et par « déconnecter toutes mes
-- sessions ». NULL : aucune coupure, tout jeton non expiré vaut.
ALTER TABLE users ADD COLUMN IF NOT EXISTS sessions_valid_after DATETIME NULL;

-- Dernier pas de temps TOTP accepté (compteur RFC 6238). Un code d'un pas
-- inférieur ou égal est refusé : un code à usage unique ne sert qu'une fois.
ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_last_step BIGINT NULL
