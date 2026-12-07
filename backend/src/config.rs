use anyhow::{anyhow, Result};
use std::net::IpAddr;

/// Valeurs d'exemple livrées dans `.env.example`, refusées au démarrage.
const EXAMPLE_JWT_SECRET: &str = "change-this-long-random-secret-min-32-chars";
const EXAMPLE_KEK_B64: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

#[derive(Clone, Debug)]
pub enum AuthMode {
    Local,
    Oidc,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub bind_addr: String,
    pub database_url: String,
    pub jwt_secret: String,
    pub jwt_exp_minutes: i64,
    pub key_encryption_key_b64: String,
    pub root_common_name: String,
    pub root_valid_years: i64,
    pub auth_mode: AuthMode,
    pub oidc_issuer: Option<String>,
    pub oidc_audience: Option<String>,
    pub oidc_jwks_url: Option<String>,
    pub oidc_role_claim: Option<String>,
    pub bootstrap_admin_username: String,
    pub bootstrap_admin_password: String,
    pub allowed_origins: Vec<String>,
    pub trusted_proxy_ips: Vec<String>,
    /// When true, a local account that has no second factor cannot finish a
    /// login: it is handed a short-lived enrollment token instead and must set
    /// up TOTP first.
    pub require_mfa: bool,
    /// Product name shown in the browser tab, the top bar and the login screen.
    pub app_title: String,
}

impl Config {
    pub fn from_env() -> Result<Self> {
        dotenvy::dotenv().ok();

        let auth_mode = match std::env::var("AUTH_MODE")
            .unwrap_or_else(|_| "local".to_string())
            .as_str()
        {
            "local" => AuthMode::Local,
            "oidc" => AuthMode::Oidc,
            _ => return Err(anyhow!("AUTH_MODE must be local or oidc")),
        };

        // En mode OIDC, un émetteur ou une audience non renseignés ne sont pas
        // vérifiés du tout : tout jeton signé par une clé du JWKS passerait,
        // y compris un jeton destiné à une autre application du même
        // fournisseur. On refuse de démarrer plutôt que de l'accepter.
        if matches!(auth_mode, AuthMode::Oidc) {
            for key in ["OIDC_ISSUER", "OIDC_AUDIENCE", "OIDC_JWKS_URL"] {
                let set = std::env::var(key)
                    .map(|v| !v.trim().is_empty())
                    .unwrap_or(false);
                if !set {
                    return Err(anyhow!("AUTH_MODE=oidc requires {key} to be set"));
                }
            }
        }

        let jwt_secret = std::env::var("JWT_SECRET")?;
        // Les valeurs de `.env.example` sont publiques : qui a lu le dépôt
        // signe un jeton de session avec ce secret. Un déploiement qui l'a
        // gardé (copie du fichier d'exemple sans rien changer) ne démarre pas.
        if jwt_secret == EXAMPLE_JWT_SECRET {
            return Err(anyhow!(
                "JWT_SECRET is the value from .env.example; generate a random secret (e.g. openssl rand -hex 32)"
            ));
        }
        let kek = std::env::var("KEY_ENCRYPTION_KEY_B64")?;
        if kek.trim() == EXAMPLE_KEK_B64 {
            // Signalé, pas refusé : les clés privées déjà en base sont
            // chiffrées avec cette clé, et refuser de démarrer les rendrait
            // inaccessibles sans rien protéger de plus. À remplacer par une
            // rotation (rechiffrement) — voir docs/security.
            tracing::error!(
                "KEY_ENCRYPTION_KEY_B64 is the all-zero key from .env.example: stored private keys are effectively unencrypted. Rotate the key."
            );
        }
        if jwt_secret.len() < 32 {
            // Avertissement et non refus : un déploiement existant ne doit pas
            // tomber à la mise à jour. Le secret signe toutes les sessions.
            tracing::warn!(
                "JWT_SECRET is only {} characters long; use at least 32 random characters (install.sh generates 64)",
                jwt_secret.len()
            );
        }

        let bootstrap_password = std::env::var("BOOTSTRAP_ADMIN_PASSWORD")?;
        if bootstrap_password.len() < 15 {
            return Err(anyhow!(
                "BOOTSTRAP_ADMIN_PASSWORD must be at least 15 characters"
            ));
        }
        if bootstrap_password == "ChangeMeNow!" || bootstrap_password == "admin" {
            return Err(anyhow!(
                "BOOTSTRAP_ADMIN_PASSWORD must not be a default or common password"
            ));
        }

        let allowed_origins: Vec<String> = std::env::var("ALLOWED_ORIGINS")
            .unwrap_or_else(|_| "*".to_string())
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        // Par défaut, la boucle locale : le backend n'écoute que derrière le
        // nginx du même conteneur. Sans ce défaut, toutes les requêtes
        // semblaient venir de 127.0.0.1 — huit mots de passe faux, d'où qu'ils
        // viennent, verrouillaient la connexion de tout le monde.
        let trusted_proxy_ips: Vec<String> = std::env::var("TRUSTED_PROXY_IPS")
            .unwrap_or_else(|_| "127.0.0.1,::1".to_string())
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        Ok(Self {
            bind_addr: std::env::var("BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".to_string()),
            database_url: std::env::var("DATABASE_URL")?,
            jwt_secret,
            jwt_exp_minutes: std::env::var("JWT_EXP_MINUTES")
                .ok()
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(30),
            key_encryption_key_b64: kek,
            root_common_name: std::env::var("ROOT_COMMON_NAME")
                .unwrap_or_else(|_| "Akamana Root CA".to_string()),
            root_valid_years: std::env::var("ROOT_VALID_YEARS")
                .ok()
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(10),
            auth_mode,
            oidc_issuer: std::env::var("OIDC_ISSUER").ok(),
            oidc_audience: std::env::var("OIDC_AUDIENCE").ok(),
            oidc_jwks_url: std::env::var("OIDC_JWKS_URL").ok(),
            oidc_role_claim: std::env::var("OIDC_ROLE_CLAIM").ok(),
            bootstrap_admin_username: std::env::var("BOOTSTRAP_ADMIN_USERNAME")
                .unwrap_or_else(|_| "admin".to_string()),
            bootstrap_admin_password: bootstrap_password,
            allowed_origins,
            trusted_proxy_ips,
            require_mfa: std::env::var("REQUIRE_MFA")
                .map(|v| v == "true" || v == "1")
                .unwrap_or(false),
            app_title: std::env::var("APP_TITLE")
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| "Akamana".to_string()),
        })
    }

    pub fn is_trusted_proxy(&self, ip: &str) -> bool {
        if self.trusted_proxy_ips.is_empty() {
            return false;
        }
        let Ok(target_ip) = ip.parse::<IpAddr>() else {
            return false;
        };
        for proxy in &self.trusted_proxy_ips {
            if let Ok(proxy_ip) = proxy.parse::<IpAddr>() {
                if proxy_ip == target_ip {
                    return true;
                }
            }
        }
        false
    }

    /// L'adresse du client, vue à travers les proxys de confiance.
    ///
    /// `x-forwarded-for` se lit de droite à gauche : chaque proxy *ajoute*
    /// l'adresse qu'il a vue (`$proxy_add_x_forwarded_for` côté nginx), donc
    /// tout ce qui est à gauche vient du client et peut être inventé. On retient
    /// la première adresse, en partant de la droite, qui n'est pas un proxy de
    /// confiance. Prendre l'entrée la plus à gauche — l'ancien comportement —
    /// laissait n'importe qui choisir son adresse, donc contourner le
    /// verrouillage par IP et signer les journaux d'une adresse d'emprunt.
    pub fn resolved_client_ip(&self, forwarded_for: Option<&str>, direct_ip: &str) -> String {
        if !self.is_trusted_proxy(direct_ip) {
            return direct_ip.to_string();
        }
        let Some(xff) = forwarded_for else {
            return direct_ip.to_string();
        };
        for hop in xff.rsplit(',').map(str::trim) {
            // Une entrée qui n'est pas une adresse IP ne peut venir que d'un
            // en-tête forgé : on s'arrête au dernier maillon connu.
            if hop.parse::<IpAddr>().is_err() {
                break;
            }
            if !self.is_trusted_proxy(hop) {
                return hop.to_string();
            }
        }
        direct_ip.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg_with_proxies(proxies: &[&str]) -> Config {
        Config {
            bind_addr: String::new(),
            database_url: String::new(),
            jwt_secret: String::new(),
            jwt_exp_minutes: 30,
            key_encryption_key_b64: String::new(),
            root_common_name: String::new(),
            root_valid_years: 10,
            auth_mode: AuthMode::Local,
            oidc_issuer: None,
            oidc_audience: None,
            oidc_jwks_url: None,
            oidc_role_claim: None,
            bootstrap_admin_username: String::new(),
            bootstrap_admin_password: String::new(),
            allowed_origins: Vec::new(),
            trusted_proxy_ips: proxies.iter().map(|p| p.to_string()).collect(),
            require_mfa: false,
            app_title: String::new(),
        }
    }

    #[test]
    fn un_client_direct_ne_choisit_pas_son_adresse() {
        let cfg = cfg_with_proxies(&["127.0.0.1"]);
        assert_eq!(
            cfg.resolved_client_ip(Some("1.2.3.4"), "203.0.113.9"),
            "203.0.113.9"
        );
    }

    #[test]
    fn l_adresse_ajoutee_par_le_proxy_gagne_sur_celle_que_le_client_invente() {
        let cfg = cfg_with_proxies(&["127.0.0.1"]);
        // Le client envoie `X-Forwarded-For: 1.2.3.4`, nginx ajoute la vraie.
        assert_eq!(
            cfg.resolved_client_ip(Some("1.2.3.4, 203.0.113.9"), "127.0.0.1"),
            "203.0.113.9"
        );
        assert_eq!(
            cfg.resolved_client_ip(Some("203.0.113.9"), "127.0.0.1"),
            "203.0.113.9"
        );
    }

    #[test]
    fn deux_proxys_de_confiance_en_chaine_sont_traverses() {
        let cfg = cfg_with_proxies(&["127.0.0.1", "10.0.0.2"]);
        assert_eq!(
            cfg.resolved_client_ip(Some("6.6.6.6, 203.0.113.9, 10.0.0.2"), "127.0.0.1"),
            "203.0.113.9"
        );
    }

    #[test]
    fn un_en_tete_illisible_retombe_sur_l_adresse_directe() {
        let cfg = cfg_with_proxies(&["127.0.0.1"]);
        assert_eq!(
            cfg.resolved_client_ip(Some("n'importe quoi"), "127.0.0.1"),
            "127.0.0.1"
        );
        assert_eq!(cfg.resolved_client_ip(None, "127.0.0.1"), "127.0.0.1");
    }
}
