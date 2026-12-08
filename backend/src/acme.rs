//! Serveur ACME (RFC 8555).
//!
//! Un serveur de l'inventaire obtient et renouvelle seul son certificat avec un
//! client standard (certbot, acme.sh, Caddy, Traefik) pointé sur
//! `<base>/acme/directory`.
//!
//! **Qui a droit à quoi.** Il n'y a pas de défi réseau. Un administrateur crée
//! une clé de liaison (External Account Binding, RFC 8555 §7.3.4) pour une
//! machine et une liste de noms ; le client s'enregistre avec elle, et son
//! compte ne peut demander que ces noms. Les autorisations d'une commande
//! naissent donc déjà valides. Akamana ne fait aucune requête sortante, et
//! contrôler le port 80 d'un nom ne donne aucun droit.
//!
//! **Ce qui est vérifié à chaque requête.** Une requête ACME est un JWS : la
//! signature (ES256, ES384 ou RS256) sous la clé du compte, l'URL signée égale
//! à l'URL appelée, un jeton anti-rejeu à usage unique. Ces routes vivent hors
//! de `/api/` : elles ne portent pas de jeton Bearer, le JWS en tient lieu.
//!
//! **La clé privée** reste sur le serveur client : il envoie une demande de
//! signature (CSR), Akamana signe sa clé publique et range le certificat dans
//! `tls_keys` sans clé privée. Seuls les noms de la commande entrent dans le
//! certificat ; les extensions demandées par la CSR sont ignorées.

use crate::{
    auth::AuthenticatedUser,
    crypto::{decrypt_secret, encrypt_secret, generate_tls_material, GenerateTlsMaterialParams},
    errors::{AppError, AppResult},
    routes::api::{audit, can_manage_tls, read_setting_value, require_human},
    AppState,
};
use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use chrono::{Duration, Utc};
use openssl::{
    bn::BigNum,
    ec::{EcGroup, EcKey},
    ecdsa::EcdsaSig,
    hash::MessageDigest,
    nid::Nid,
    pkey::{Id, PKey, Public},
    rsa::Rsa,
    sign::{Signer, Verifier},
    x509::{X509Builder, X509Req, X509},
};
use rand::RngCore;
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

/// Durée de vie d'un jeton anti-rejeu.
const NONCE_TTL_MINUTES: i64 = 15;
/// Durée pendant laquelle une commande peut être finalisée.
const ORDER_TTL_MINUTES: i64 = 60;
/// Commandes par compte et par heure : un client en boucle ne remplit pas
/// l'inventaire de certificats.
const MAX_ORDERS_PER_HOUR: i64 = 30;
const MAX_NAMES: usize = 100;
const DEFAULT_VALID_DAYS: i64 = 90;
const DISABLED: &str = "ACME is not enabled on this server";
/// 397 jours : au-delà, les navigateurs refusent un certificat serveur.
const MAX_VALID_DAYS: i64 = 397;

pub fn router() -> Router<AppState> {
    Router::new()
        // Protocole ACME : public, authentifié par JWS.
        .route("/acme/directory", get(directory))
        .route("/acme/new-nonce", get(new_nonce_endpoint))
        .route("/acme/new-account", post(new_account))
        .route("/acme/acct/:id", post(account))
        .route("/acme/new-order", post(new_order))
        .route("/acme/order/:id", post(order))
        .route("/acme/order/:id/finalize", post(finalize))
        .route("/acme/authz/:order_id/:index", post(authorization))
        .route("/acme/chall/:order_id/:index", post(challenge))
        .route("/acme/cert/:order_id", post(certificate))
        .route("/acme/revoke-cert", post(revoke_cert))
        .route("/acme/key-change", post(key_change))
        // Administration : derrière `auth_guard`, comme le reste de `/api/`.
        .route(
            "/api/v1/acme/settings",
            get(get_settings).put(save_settings),
        )
        .route(
            "/api/v1/acme/eab-keys",
            get(list_eab_keys).post(create_eab_key),
        )
        .route("/api/v1/acme/eab-keys/:id", delete(revoke_eab_key))
}

// ---------------------------------------------------------------------------
// Erreurs ACME (RFC 7807 + RFC 8555 §6.7)
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct Problem {
    status: StatusCode,
    kind: &'static str,
    detail: String,
}

impl Problem {
    fn new(status: StatusCode, kind: &'static str, detail: impl Into<String>) -> Self {
        Self {
            status,
            kind,
            detail: detail.into(),
        }
    }
    fn malformed(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "malformed", detail)
    }
    fn unauthorized(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "unauthorized", detail)
    }
    fn internal(context: &str, err: impl std::fmt::Display) -> Self {
        tracing::error!("acme_internal_error: {context}: {err}");
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "serverInternal",
            "internal error",
        )
    }
}

impl From<sqlx::Error> for Problem {
    fn from(e: sqlx::Error) -> Self {
        Self::internal("database", e)
    }
}

impl From<AppError> for Problem {
    fn from(e: AppError) -> Self {
        match e {
            AppError::Validation(m) => Self::malformed(m),
            AppError::NotFound => Self::new(StatusCode::NOT_FOUND, "malformed", "not found"),
            other => Self::internal("application", other),
        }
    }
}

/// Une erreur OpenSSL en lisant ce que le client a envoyé (clé, signature,
/// CSR) : c'est sa donnée qui est mal formée.
impl From<openssl::error::ErrorStack> for Problem {
    fn from(_: openssl::error::ErrorStack) -> Self {
        Self::malformed("invalid key, signature or certificate request encoding")
    }
}

type AcmeResult<T> = Result<T, Problem>;

enum Body {
    Json(Value),
    Pem(String),
    Empty,
}

struct Reply {
    status: StatusCode,
    location: Option<String>,
    body: Body,
}

impl Reply {
    fn json(status: StatusCode, body: Value) -> Self {
        Self {
            status,
            location: None,
            body: Body::Json(body),
        }
    }
    fn at(mut self, location: String) -> Self {
        self.location = Some(location);
        self
    }
}

/// Toute réponse ACME, erreur comprise, porte un jeton frais (`Replay-Nonce`)
/// et le lien vers l'annuaire.
async fn finish(state: &AppState, base: &str, result: AcmeResult<Reply>) -> Response {
    // Serveur ACME coupé : aucune écriture en base pour un appel anonyme.
    let disabled = matches!(&result, Err(p) if p.detail == DISABLED);
    let nonce = if disabled {
        None
    } else {
        issue_nonce(state).await.ok()
    };
    let (status, location, body) = match result {
        Ok(r) => (r.status, r.location, r.body),
        Err(p) => (
            p.status,
            None,
            Body::Json(json!({
                "type": format!("urn:ietf:params:acme:error:{}", p.kind),
                "detail": p.detail,
                "status": p.status.as_u16(),
            })),
        ),
    };
    let is_error = status.is_client_error() || status.is_server_error();
    let mut resp = match body {
        Body::Json(v) => {
            let mut r = (status, v.to_string()).into_response();
            let ct = if is_error {
                "application/problem+json"
            } else {
                "application/json"
            };
            r.headers_mut()
                .insert(header::CONTENT_TYPE, HeaderValue::from_static(ct));
            r
        }
        Body::Pem(p) => {
            let mut r = (status, p).into_response();
            r.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/pem-certificate-chain"),
            );
            r
        }
        Body::Empty => status.into_response(),
    };
    let headers = resp.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Some(n) = nonce.and_then(|n| HeaderValue::from_str(&n).ok()) {
        headers.insert("replay-nonce", n);
    }
    if let Ok(v) = HeaderValue::from_str(&format!("<{base}/acme/directory>;rel=\"index\"")) {
        headers.insert(header::LINK, v);
    }
    if let Some(v) = location.and_then(|l| HeaderValue::from_str(&l).ok()) {
        headers.insert(header::LOCATION, v);
    }
    resp
}

// ---------------------------------------------------------------------------
// Réglages
// ---------------------------------------------------------------------------

struct AcmeConfig {
    root_id: i32,
    valid_days: i64,
}

/// ACME ne répond que si un `full_admin` l'a activé et a choisi l'autorité qui
/// signe : rien ne s'émet par surprise après une mise à jour.
async fn load_config(state: &AppState) -> AcmeResult<AcmeConfig> {
    let disabled = || Problem::new(StatusCode::NOT_FOUND, "malformed", DISABLED);
    if read_setting_value(state, "acme_enabled").await.as_deref() != Some("true") {
        return Err(disabled());
    }
    let root_id = read_setting_value(state, "acme_root_id")
        .await
        .and_then(|v| v.parse::<i32>().ok())
        .ok_or_else(disabled)?;
    let valid_days = read_setting_value(state, "acme_valid_days")
        .await
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(DEFAULT_VALID_DAYS)
        .clamp(1, MAX_VALID_DAYS);
    Ok(AcmeConfig {
        root_id,
        valid_days,
    })
}

/// Adresse publique du service, sans barre finale. Elle sert à construire les
/// URL rendues au client et à vérifier l'URL qu'il a signée : le réglage
/// `public_base_url` fait foi, l'en-tête `Host` n'est qu'un repli.
async fn base_url(state: &AppState, headers: &HeaderMap) -> String {
    if let Some(base) = read_setting_value(state, "public_base_url").await {
        let base = base.trim().trim_end_matches('/').to_string();
        if base.starts_with("https://") || base.starts_with("http://") {
            return base;
        }
        if !base.is_empty() {
            return format!("https://{base}");
        }
    }
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost");
    format!("https://{host}")
}

// ---------------------------------------------------------------------------
// Jetons anti-rejeu
// ---------------------------------------------------------------------------

async fn issue_nonce(state: &AppState) -> AcmeResult<String> {
    let mut raw = [0_u8; 16];
    rand::thread_rng().fill_bytes(&mut raw);
    let nonce = B64.encode(raw);
    let now = Utc::now().naive_utc();
    // Le ménage se fait ici : la table ne garde que les jetons encore valables.
    sqlx::query("DELETE FROM acme_nonces WHERE created_at < ?")
        .bind(now - Duration::minutes(NONCE_TTL_MINUTES))
        .execute(&state.pool)
        .await?;
    sqlx::query("INSERT INTO acme_nonces (nonce, created_at) VALUES (?, ?)")
        .bind(&nonce)
        .bind(now)
        .execute(&state.pool)
        .await?;
    Ok(nonce)
}

/// Un jeton ne sert qu'une fois : le DELETE doit toucher une ligne.
async fn consume_nonce(state: &AppState, nonce: &str) -> AcmeResult<()> {
    let deleted = sqlx::query("DELETE FROM acme_nonces WHERE nonce = ? AND created_at >= ?")
        .bind(nonce)
        .bind(Utc::now().naive_utc() - Duration::minutes(NONCE_TTL_MINUTES))
        .execute(&state.pool)
        .await?;
    if deleted.rows_affected() == 1 {
        Ok(())
    } else {
        Err(Problem::new(
            StatusCode::BAD_REQUEST,
            "badNonce",
            "unknown, expired or already used nonce",
        ))
    }
}

// ---------------------------------------------------------------------------
// JWS
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct Flattened {
    protected: String,
    payload: String,
    signature: String,
}

#[derive(Deserialize)]
struct Protected {
    alg: String,
    nonce: Option<String>,
    url: Option<String>,
    jwk: Option<Value>,
    kid: Option<String>,
}

fn b64_decode(field: &str, value: &str) -> AcmeResult<Vec<u8>> {
    B64.decode(value.trim_end_matches('='))
        .map_err(|_| Problem::malformed(format!("{field} is not valid base64url")))
}

fn jwk_field<'a>(jwk: &'a Value, name: &str) -> AcmeResult<&'a str> {
    let v = jwk
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| Problem::malformed(format!("JWK is missing `{name}`")))?;
    // Ces valeurs sont recopiées dans le JSON canonique de l'empreinte : elles
    // ne doivent contenir que l'alphabet base64url (ou un nom de courbe).
    if v.is_empty()
        || v.len() > 1024
        || !v
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(Problem::malformed(format!(
            "JWK field `{name}` is not valid"
        )));
    }
    Ok(v)
}

fn jwk_bignum(jwk: &Value, name: &str) -> AcmeResult<BigNum> {
    Ok(BigNum::from_slice(&b64_decode(
        name,
        jwk_field(jwk, name)?,
    )?)?)
}

/// Clé publique d'un compte, depuis son JWK. RSA d'au moins 2048 bits, ou
/// courbe P-256 / P-384.
fn jwk_public_key(jwk: &Value) -> AcmeResult<PKey<Public>> {
    match jwk.get("kty").and_then(Value::as_str) {
        Some("RSA") => {
            let rsa = Rsa::from_public_components(jwk_bignum(jwk, "n")?, jwk_bignum(jwk, "e")?)?;
            if rsa.size() * 8 < 2048 {
                return Err(Problem::new(
                    StatusCode::BAD_REQUEST,
                    "badPublicKey",
                    "RSA account keys must be at least 2048 bits",
                ));
            }
            Ok(PKey::from_rsa(rsa)?)
        }
        Some("EC") => {
            let nid = match jwk_field(jwk, "crv")? {
                "P-256" => Nid::X9_62_PRIME256V1,
                "P-384" => Nid::SECP384R1,
                _ => {
                    return Err(Problem::new(
                        StatusCode::BAD_REQUEST,
                        "badPublicKey",
                        "only the P-256 and P-384 curves are accepted",
                    ))
                }
            };
            let group = EcGroup::from_curve_name(nid)?;
            let (x, y) = (jwk_bignum(jwk, "x")?, jwk_bignum(jwk, "y")?);
            let key = EcKey::from_public_key_affine_coordinates(&group, &x, &y)?;
            key.check_key()?;
            Ok(PKey::from_ec_key(key)?)
        }
        _ => Err(Problem::new(
            StatusCode::BAD_REQUEST,
            "badPublicKey",
            "account keys must be RSA or EC",
        )),
    }
}

/// Empreinte RFC 7638 : SHA-256 du JWK réduit à ses champs obligatoires, dans
/// l'ordre alphabétique, sans espace.
fn jwk_thumbprint(jwk: &Value) -> AcmeResult<String> {
    let canonical = match jwk.get("kty").and_then(Value::as_str) {
        Some("RSA") => format!(
            "{{\"e\":\"{}\",\"kty\":\"RSA\",\"n\":\"{}\"}}",
            jwk_field(jwk, "e")?,
            jwk_field(jwk, "n")?
        ),
        Some("EC") => format!(
            "{{\"crv\":\"{}\",\"kty\":\"EC\",\"x\":\"{}\",\"y\":\"{}\"}}",
            jwk_field(jwk, "crv")?,
            jwk_field(jwk, "x")?,
            jwk_field(jwk, "y")?
        ),
        _ => return Err(Problem::malformed("unsupported JWK key type")),
    };
    Ok(B64.encode(openssl::sha::sha256(canonical.as_bytes())))
}

/// Vérifie la signature d'un JWS sous la clé publique donnée.
fn verify_jws_signature(
    alg: &str,
    key: &PKey<Public>,
    signing_input: &[u8],
    signature: &[u8],
) -> AcmeResult<bool> {
    let bad_alg = || {
        Problem::new(
            StatusCode::BAD_REQUEST,
            "badSignatureAlgorithm",
            "supported signature algorithms: ES256, ES384, RS256",
        )
    };
    let (digest, ecdsa_half) = match (alg, key.id()) {
        ("RS256", Id::RSA) => (MessageDigest::sha256(), None),
        ("ES256", Id::EC) => (MessageDigest::sha256(), Some(32)),
        ("ES384", Id::EC) => (MessageDigest::sha384(), Some(48)),
        _ => return Err(bad_alg()),
    };
    // Un JWS porte une signature ECDSA brute (r || s) ; OpenSSL attend du DER.
    let der;
    let signature = match ecdsa_half {
        Some(half) => {
            if signature.len() != half * 2 {
                return Ok(false);
            }
            let r = BigNum::from_slice(&signature[..half])?;
            let s = BigNum::from_slice(&signature[half..])?;
            der = EcdsaSig::from_private_components(r, s)?.to_der()?;
            der.as_slice()
        }
        None => signature,
    };
    let mut verifier = Verifier::new(digest, key)?;
    verifier.update(signing_input)?;
    // Une signature mal encodée est une signature fausse, pas une panne.
    Ok(verifier.verify(signature).unwrap_or(false))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> AcmeResult<Vec<u8>> {
    let pkey = PKey::hmac(key)?;
    let mut signer = Signer::new(MessageDigest::sha256(), &pkey)?;
    signer.update(data)?;
    Ok(signer.sign_to_vec()?)
}

#[derive(sqlx::FromRow, Clone)]
struct AccountRow {
    id: String,
    eab_key_id: String,
    jwk_json: String,
    status: String,
}

/// Ce qu'une requête signée a établi.
struct Signed {
    /// Compte existant (requête signée par `kid`).
    account: Option<AccountRow>,
    /// Clé publique fournie (requête signée par `jwk` : création de compte).
    jwk: Option<Value>,
    /// Corps décodé ; vide pour un « POST-as-GET ».
    payload: Vec<u8>,
}

impl Signed {
    fn account(&self) -> AcmeResult<&AccountRow> {
        self.account
            .as_ref()
            .ok_or_else(|| Problem::malformed("this request must be signed with an account (kid)"))
    }
    fn json(&self) -> AcmeResult<Value> {
        if self.payload.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&self.payload)
            .map_err(|_| Problem::malformed("the payload is not valid JSON"))
    }
}

/// Vérifie un JWS reçu sur `path` : forme, URL signée, jeton anti-rejeu,
/// compte ou clé, signature.
async fn verify_request(
    state: &AppState,
    base: &str,
    path: &str,
    body: &[u8],
) -> AcmeResult<Signed> {
    let jws: Flattened = serde_json::from_slice(body)
        .map_err(|_| Problem::malformed("the body is not a flattened JWS"))?;
    let protected: Protected = serde_json::from_slice(&b64_decode("protected", &jws.protected)?)
        .map_err(|_| Problem::malformed("the protected header is not valid"))?;

    // L'URL signée doit être celle qui est appelée : un JWS capté sur une
    // route ne se rejoue pas sur une autre.
    let expected_url = format!("{base}{path}");
    if protected.url.as_deref() != Some(expected_url.as_str()) {
        return Err(Problem::unauthorized(format!(
            "the signed url does not match the request url ({expected_url})"
        )));
    }
    let nonce = protected
        .nonce
        .as_deref()
        .ok_or_else(|| Problem::new(StatusCode::BAD_REQUEST, "badNonce", "missing nonce"))?;
    consume_nonce(state, nonce).await?;

    let (account, jwk) = match (protected.kid.as_deref(), protected.jwk) {
        (Some(kid), None) => {
            let prefix = format!("{base}/acme/acct/");
            let id = kid
                .strip_prefix(prefix.as_str())
                .ok_or_else(|| Problem::unauthorized("unknown account"))?;
            let row: Option<AccountRow> = sqlx::query_as(
                "SELECT a.id, a.eab_key_id, a.jwk_json, a.status FROM acme_accounts a \
                 JOIN acme_eab_keys k ON k.id = a.eab_key_id \
                 WHERE a.id = ? AND k.revoked_at IS NULL",
            )
            .bind(id)
            .fetch_optional(&state.pool)
            .await?;
            let row = row.ok_or_else(|| {
                Problem::new(
                    StatusCode::BAD_REQUEST,
                    "accountDoesNotExist",
                    "unknown account, or its binding key was revoked",
                )
            })?;
            if row.status != "valid" {
                return Err(Problem::unauthorized("this account is deactivated"));
            }
            (Some(row), None)
        }
        (None, Some(jwk)) => (None, Some(jwk)),
        _ => {
            return Err(Problem::malformed(
                "the protected header must carry exactly one of `kid` and `jwk`",
            ))
        }
    };

    let key_json: Value = match (&account, &jwk) {
        (Some(a), _) => serde_json::from_str(&a.jwk_json)
            .map_err(|e| Problem::internal("stored account key", e))?,
        (None, Some(j)) => j.clone(),
        (None, None) => return Err(Problem::malformed("no key")),
    };
    let key = jwk_public_key(&key_json)?;
    let signing_input = format!("{}.{}", jws.protected, jws.payload);
    let signature = b64_decode("signature", &jws.signature)?;
    if !verify_jws_signature(&protected.alg, &key, signing_input.as_bytes(), &signature)? {
        return Err(Problem::unauthorized("the JWS signature is not valid"));
    }

    Ok(Signed {
        account,
        jwk,
        payload: b64_decode("payload", &jws.payload)?,
    })
}

// ---------------------------------------------------------------------------
// Noms autorisés
// ---------------------------------------------------------------------------

/// Met un nom sous sa forme de comparaison et refuse ce qui n'est ni un nom
/// DNS (joker en tête admis), ni une adresse IP.
fn normalize_name(raw: &str) -> Option<String> {
    let name = raw.trim().trim_end_matches('.').to_lowercase();
    if name.is_empty() || name.len() > 253 {
        return None;
    }
    if name.parse::<std::net::IpAddr>().is_ok() {
        return Some(name);
    }
    let host = name.strip_prefix("*.").unwrap_or(&name);
    let labels_ok = host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    });
    labels_ok.then_some(name)
}

fn normalize_names(raw: &[String]) -> AppResult<Vec<String>> {
    let mut names: Vec<String> = Vec::new();
    for r in raw {
        if r.trim().is_empty() {
            continue;
        }
        let n = normalize_name(r).ok_or_else(|| {
            AppError::Validation(
                "allowed_names: each entry must be a DNS name (a leading *. is accepted) or an IP address".to_string(),
            )
        })?;
        if !names.contains(&n) {
            names.push(n);
        }
    }
    if names.len() > MAX_NAMES {
        return Err(AppError::Validation(format!(
            "allowed_names: at most {MAX_NAMES} names"
        )));
    }
    Ok(names)
}

/// Les identifiants d'une commande, sous forme `(type, valeur)`, à condition
/// que chacun figure dans les noms autorisés de la clé de liaison. La
/// comparaison est exacte : `*.exemple.be` n'autorise que ce joker, pas les
/// noms qu'il couvre.
fn checked_identifiers(payload: &Value, allowed: &[String]) -> AcmeResult<Vec<(String, String)>> {
    let list = payload
        .get("identifiers")
        .and_then(Value::as_array)
        .filter(|l| !l.is_empty())
        .ok_or_else(|| Problem::malformed("the order has no identifiers"))?;
    if list.len() > MAX_NAMES {
        return Err(Problem::malformed(format!(
            "at most {MAX_NAMES} identifiers per order"
        )));
    }
    let mut out: Vec<(String, String)> = Vec::new();
    for item in list {
        let kind = item.get("type").and_then(Value::as_str).unwrap_or("");
        let value = item
            .get("value")
            .and_then(Value::as_str)
            .and_then(normalize_name)
            .ok_or_else(|| Problem::malformed("an identifier has no usable value"))?;
        let is_ip = value.parse::<std::net::IpAddr>().is_ok();
        match (kind, is_ip) {
            ("dns", false) | ("ip", true) => {}
            _ => {
                return Err(Problem::new(
                    StatusCode::BAD_REQUEST,
                    "unsupportedIdentifier",
                    "identifiers must be of type dns or ip",
                ))
            }
        }
        if !allowed.contains(&value) {
            return Err(Problem::new(
                StatusCode::FORBIDDEN,
                "rejectedIdentifier",
                format!("this account is not allowed to request `{value}`"),
            ));
        }
        let entry = (kind.to_string(), value);
        if !out.contains(&entry) {
            out.push(entry);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// CSR
// ---------------------------------------------------------------------------

/// Nom commun et noms alternatifs d'une CSR, en minuscules.
fn csr_names(req: &X509Req) -> AcmeResult<(Option<String>, Vec<String>)> {
    let cn = req
        .subject_name()
        .entries_by_nid(Nid::COMMONNAME)
        .next()
        .and_then(|e| e.data().to_string().ok())
        .and_then(|s| normalize_name(&s));
    let mut sans: Vec<String> = Vec::new();
    // OpenSSL ne sait lire les noms alternatifs que sur un certificat : les
    // extensions de la CSR sont posées sur un certificat de travail, jamais
    // signé ni rendu.
    if let Ok(extensions) = req.extensions() {
        let mut builder = X509Builder::new()?;
        for ext in extensions {
            let _ = builder.append_extension(ext);
        }
        let scratch: X509 = builder.build();
        if let Some(names) = scratch.subject_alt_names() {
            for name in names {
                let value = if let Some(dns) = name.dnsname() {
                    Some(dns.to_string())
                } else {
                    name.ipaddress().and_then(|raw| match raw.len() {
                        4 => <[u8; 4]>::try_from(raw)
                            .ok()
                            .map(|b| std::net::IpAddr::from(b).to_string()),
                        16 => <[u8; 16]>::try_from(raw)
                            .ok()
                            .map(|b| std::net::IpAddr::from(b).to_string()),
                        _ => None,
                    })
                };
                let value = value.as_deref().and_then(normalize_name).ok_or_else(|| {
                    Problem::new(
                        StatusCode::BAD_REQUEST,
                        "badCSR",
                        "the certificate request holds a name that is neither DNS nor IP",
                    )
                })?;
                if !sans.contains(&value) {
                    sans.push(value);
                }
            }
        }
    }
    Ok((cn, sans))
}

/// Type et taille de la clé d'une CSR, sous les libellés d'Akamana. Refuse
/// une clé trop faible ou d'un type inattendu.
fn csr_key_profile(key: &PKey<Public>) -> AcmeResult<(&'static str, i32)> {
    let bits = i32::try_from(key.bits()).unwrap_or(i32::MAX);
    let weak = |what: &str| Problem::new(StatusCode::BAD_REQUEST, "badCSR", what.to_string());
    match key.id() {
        Id::RSA if bits >= 2048 => Ok(("rsa", bits)),
        Id::RSA => Err(weak("RSA keys must be at least 2048 bits")),
        Id::EC if bits >= 256 => Ok(("ecdsa_p256", bits)),
        Id::EC => Err(weak("EC keys must be at least 256 bits")),
        Id::ED25519 => Ok(("ed25519", 256)),
        _ => Err(weak("the key must be RSA, EC or Ed25519")),
    }
}

/// Contrôle une CSR contre les noms de la commande : signature valide, noms
/// alternatifs égaux à ceux de la commande, nom commun parmi eux s'il existe.
fn check_csr(der: &[u8], order_names: &[String]) -> AcmeResult<(PKey<Public>, String)> {
    let bad = |what: &str| Problem::new(StatusCode::BAD_REQUEST, "badCSR", what.to_string());
    let req =
        X509Req::from_der(der).map_err(|_| bad("the certificate request is not valid DER"))?;
    let key = req
        .public_key()
        .map_err(|_| bad("the certificate request has no usable public key"))?;
    if !req.verify(&key).unwrap_or(false) {
        return Err(bad("the certificate request signature is not valid"));
    }
    let (cn, mut sans) = csr_names(&req)?;
    if sans.is_empty() {
        // Ancienne forme : un seul nom, porté par le nom commun.
        if let Some(cn) = &cn {
            sans.push(cn.clone());
        }
    }
    let mut wanted: Vec<String> = order_names.to_vec();
    wanted.sort();
    sans.sort();
    if sans != wanted {
        return Err(bad(
            "the names in the certificate request are not exactly those of the order",
        ));
    }
    if let Some(cn) = &cn {
        if !order_names.contains(cn) {
            return Err(bad(
                "the common name of the certificate request is not one of the order's names",
            ));
        }
    }
    let common_name = cn.unwrap_or_else(|| order_names.first().cloned().unwrap_or_default());
    Ok((key, common_name))
}

// ---------------------------------------------------------------------------
// Objets ACME
// ---------------------------------------------------------------------------

#[derive(sqlx::FromRow)]
struct OrderRow {
    id: String,
    account_id: String,
    identifiers_json: String,
    status: String,
    tls_key_id: Option<String>,
    expires_at: chrono::NaiveDateTime,
}

fn order_identifiers(row: &OrderRow) -> Vec<(String, String)> {
    serde_json::from_str(&row.identifiers_json).unwrap_or_default()
}

fn order_json(base: &str, row: &OrderRow) -> Value {
    let identifiers = order_identifiers(row);
    let expired = row.status == "ready" && row.expires_at < Utc::now().naive_utc();
    let mut obj = json!({
        "status": if expired { "invalid" } else { row.status.as_str() },
        "expires": row.expires_at.and_utc().to_rfc3339(),
        "identifiers": identifiers.iter().map(|(t, v)| json!({"type": t, "value": v})).collect::<Vec<_>>(),
        "authorizations": (0..identifiers.len()).map(|i| format!("{base}/acme/authz/{}/{i}", row.id)).collect::<Vec<_>>(),
        "finalize": format!("{base}/acme/order/{}/finalize", row.id),
    });
    if row.status == "valid" {
        obj["certificate"] = json!(format!("{base}/acme/cert/{}", row.id));
    }
    obj
}

fn challenge_json(base: &str, order_id: &str, index: usize) -> Value {
    json!({
        // Le droit vient de la clé de liaison : ce défi est déjà réussi, il
        // n'existe que parce que les clients en attendent un.
        "type": "http-01",
        "url": format!("{base}/acme/chall/{order_id}/{index}"),
        "status": "valid",
        "token": B64.encode(openssl::sha::sha256(format!("{order_id}/{index}").as_bytes())),
        "validated": Utc::now().to_rfc3339(),
    })
}

async fn load_order(state: &AppState, id: &str, account: &AccountRow) -> AcmeResult<OrderRow> {
    let row: Option<OrderRow> = sqlx::query_as(
        "SELECT id, account_id, identifiers_json, status, tls_key_id, expires_at FROM acme_orders WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(&state.pool)
    .await?;
    // Une commande d'un autre compte n'existe pas pour celui-ci.
    row.filter(|r| r.account_id == account.id)
        .ok_or_else(|| Problem::new(StatusCode::NOT_FOUND, "malformed", "unknown order"))
}

#[derive(sqlx::FromRow)]
struct EabRow {
    id: String,
    machine_id: String,
    name: String,
    hmac_key_enc: String,
    allowed_names_json: String,
}

async fn load_eab(state: &AppState, id: &str) -> AcmeResult<Option<EabRow>> {
    Ok(sqlx::query_as(
        "SELECT id, machine_id, name, hmac_key_enc, allowed_names_json FROM acme_eab_keys WHERE id = ? AND revoked_at IS NULL",
    )
    .bind(id)
    .fetch_optional(&state.pool)
    .await?)
}

fn eab_names(row: &EabRow) -> Vec<String> {
    serde_json::from_str(&row.allowed_names_json).unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Protocole
// ---------------------------------------------------------------------------

async fn directory(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let base = base_url(&state, &headers).await;
    let result = load_config(&state).await.map(|_| {
        Reply::json(
            StatusCode::OK,
            json!({
                "newNonce": format!("{base}/acme/new-nonce"),
                "newAccount": format!("{base}/acme/new-account"),
                "newOrder": format!("{base}/acme/new-order"),
                "revokeCert": format!("{base}/acme/revoke-cert"),
                "keyChange": format!("{base}/acme/key-change"),
                "meta": { "externalAccountRequired": true },
            }),
        )
    });
    finish(&state, &base, result).await
}

async fn new_nonce_endpoint(
    State(state): State<AppState>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    let base = base_url(&state, &headers).await;
    let result = load_config(&state).await.map(|_| Reply {
        status: if method == Method::HEAD {
            StatusCode::OK
        } else {
            StatusCode::NO_CONTENT
        },
        location: None,
        body: Body::Empty,
    });
    finish(&state, &base, result).await
}

fn account_json(base: &str, row: &AccountRow) -> Value {
    json!({
        "status": row.status,
        "orders": format!("{base}/acme/acct/{}/orders", row.id),
    })
}

/// Vérifie la liaison de compte externe : un JWS HS256 dont le `kid` désigne
/// une clé de liaison, dont le corps est la clé publique du compte, et dont
/// l'URL est celle de la création de compte.
async fn verify_eab(
    state: &AppState,
    eab: &Value,
    account_jwk: &Value,
    expected_url: &str,
) -> AcmeResult<EabRow> {
    let refused = |detail: &str| {
        Problem::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            format!("external account binding refused: {detail}"),
        )
    };
    let field = |name: &str| {
        eab.get(name).and_then(Value::as_str).ok_or_else(|| {
            Problem::malformed(format!("externalAccountBinding is missing `{name}`"))
        })
    };
    let (protected_b64, payload_b64, signature_b64) =
        (field("protected")?, field("payload")?, field("signature")?);
    let protected: Value = serde_json::from_slice(&b64_decode("eab protected", protected_b64)?)
        .map_err(|_| Problem::malformed("externalAccountBinding header is not valid JSON"))?;
    if protected.get("alg").and_then(Value::as_str) != Some("HS256") {
        return Err(refused("only HS256 is accepted"));
    }
    if protected.get("url").and_then(Value::as_str) != Some(expected_url) {
        return Err(refused("the url does not match"));
    }
    let kid = protected
        .get("kid")
        .and_then(Value::as_str)
        .ok_or_else(|| refused("missing key identifier"))?;
    let row = load_eab(state, kid)
        .await?
        .ok_or_else(|| refused("unknown or revoked key identifier"))?;

    let key_b64 = decrypt_secret(&state.cfg, &row.hmac_key_enc)?;
    let key = b64_decode("eab key", &key_b64)?;
    let expected = hmac_sha256(&key, format!("{protected_b64}.{payload_b64}").as_bytes())?;
    let found = b64_decode("eab signature", signature_b64)?;
    if expected.len() != found.len() || !openssl::memcmp::eq(&expected, &found) {
        return Err(refused("the signature is not valid"));
    }
    // Le corps signé doit être la clé du compte : la liaison ne se transporte
    // pas vers une autre clé.
    let bound: Value = serde_json::from_slice(&b64_decode("eab payload", payload_b64)?)
        .map_err(|_| Problem::malformed("externalAccountBinding payload is not valid JSON"))?;
    if jwk_thumbprint(&bound)? != jwk_thumbprint(account_jwk)? {
        return Err(refused("it is bound to another account key"));
    }
    Ok(row)
}

async fn new_account(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let base = base_url(&state, &headers).await;
    let result = new_account_inner(&state, &base, &body).await;
    finish(&state, &base, result).await
}

async fn new_account_inner(state: &AppState, base: &str, body: &[u8]) -> AcmeResult<Reply> {
    load_config(state).await?;
    let signed = verify_request(state, base, "/acme/new-account", body).await?;
    let jwk = signed
        .jwk
        .as_ref()
        .ok_or_else(|| Problem::malformed("a new account request must carry its key (jwk)"))?;
    let payload = signed.json()?;
    let thumbprint = jwk_thumbprint(jwk)?;

    let existing: Option<AccountRow> = sqlx::query_as(
        "SELECT a.id, a.eab_key_id, a.jwk_json, a.status FROM acme_accounts a \
         JOIN acme_eab_keys k ON k.id = a.eab_key_id \
         WHERE a.jwk_thumbprint = ? AND a.status = 'valid' AND k.revoked_at IS NULL",
    )
    .bind(&thumbprint)
    .fetch_optional(&state.pool)
    .await?;
    if let Some(row) = existing {
        return Ok(Reply::json(StatusCode::OK, account_json(base, &row))
            .at(format!("{base}/acme/acct/{}", row.id)));
    }
    if payload.get("onlyReturnExisting").and_then(Value::as_bool) == Some(true) {
        return Err(Problem::new(
            StatusCode::BAD_REQUEST,
            "accountDoesNotExist",
            "no account exists for this key",
        ));
    }
    let eab = payload.get("externalAccountBinding").ok_or_else(|| {
        Problem::new(
            StatusCode::UNAUTHORIZED,
            "externalAccountRequired",
            "this server only registers accounts bound to an Akamana ACME key (EAB)",
        )
    })?;
    let key_row = verify_eab(state, eab, jwk, &format!("{base}/acme/new-account")).await?;

    let row = AccountRow {
        id: Uuid::new_v4().to_string(),
        eab_key_id: key_row.id.clone(),
        jwk_json: jwk.to_string(),
        status: "valid".to_string(),
    };
    let now = Utc::now().naive_utc();
    // Une clé déjà connue (compte désactivé, ou lié à une clé révoquée)
    // reprend sa ligne plutôt que de buter sur l'index unique.
    sqlx::query(
        "INSERT INTO acme_accounts (id, eab_key_id, jwk_thumbprint, jwk_json, status, contact_json, created_at) \
         VALUES (?, ?, ?, ?, 'valid', ?, ?) \
         ON DUPLICATE KEY UPDATE id = VALUES(id), eab_key_id = VALUES(eab_key_id), jwk_json = VALUES(jwk_json), status = 'valid', contact_json = VALUES(contact_json), created_at = VALUES(created_at)",
    )
    .bind(&row.id)
    .bind(&row.eab_key_id)
    .bind(&thumbprint)
    .bind(&row.jwk_json)
    .bind(payload.get("contact").map(Value::to_string))
    .bind(now)
    .execute(&state.pool)
    .await?;
    sqlx::query("UPDATE acme_eab_keys SET last_used_at = ? WHERE id = ?")
        .bind(now)
        .bind(&key_row.id)
        .execute(&state.pool)
        .await?;
    audit(
        state,
        &format!("acme:{}", key_row.name),
        "acme.account_created",
        "acme_account",
        &row.id,
        json!({"eab_key_id": key_row.id, "machine_id": key_row.machine_id}),
    )
    .await?;
    Ok(Reply::json(StatusCode::CREATED, account_json(base, &row))
        .at(format!("{base}/acme/acct/{}", row.id)))
}

async fn account(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let base = base_url(&state, &headers).await;
    let result = async {
        load_config(&state).await?;
        let signed = verify_request(&state, &base, &format!("/acme/acct/{id}"), &body).await?;
        let mut row = signed.account()?.clone();
        if row.id != id {
            return Err(Problem::unauthorized("this is another account"));
        }
        if signed.json()?.get("status").and_then(Value::as_str) == Some("deactivated") {
            sqlx::query("UPDATE acme_accounts SET status = 'deactivated' WHERE id = ?")
                .bind(&row.id)
                .execute(&state.pool)
                .await?;
            row.status = "deactivated".to_string();
        }
        Ok(Reply::json(StatusCode::OK, account_json(&base, &row)))
    }
    .await;
    finish(&state, &base, result).await
}

async fn new_order(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let base = base_url(&state, &headers).await;
    let result = async {
        load_config(&state).await?;
        let signed = verify_request(&state, &base, "/acme/new-order", &body).await?;
        let account = signed.account()?;
        let key_row = load_eab(&state, &account.eab_key_id)
            .await?
            .ok_or_else(|| Problem::unauthorized("the binding key of this account was revoked"))?;
        let identifiers = checked_identifiers(&signed.json()?, &eab_names(&key_row))?;

        let now = Utc::now().naive_utc();
        let recent: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM acme_orders WHERE account_id = ? AND created_at >= ?",
        )
        .bind(&account.id)
        .bind(now - Duration::hours(1))
        .fetch_one(&state.pool)
        .await?;
        if recent.0 >= MAX_ORDERS_PER_HOUR {
            return Err(Problem::new(
                StatusCode::TOO_MANY_REQUESTS,
                "rateLimited",
                format!("at most {MAX_ORDERS_PER_HOUR} orders per hour and per account"),
            ));
        }

        let row = OrderRow {
            id: Uuid::new_v4().to_string(),
            account_id: account.id.clone(),
            identifiers_json: serde_json::to_string(&identifiers)
                .map_err(|e| Problem::internal("identifiers", e))?,
            // Les autorisations naissent valides : la commande est prête.
            status: "ready".to_string(),
            tls_key_id: None,
            expires_at: now + Duration::minutes(ORDER_TTL_MINUTES),
        };
        sqlx::query(
            "INSERT INTO acme_orders (id, account_id, identifiers_json, status, created_at, expires_at) VALUES (?, ?, ?, 'ready', ?, ?)",
        )
        .bind(&row.id)
        .bind(&row.account_id)
        .bind(&row.identifiers_json)
        .bind(now)
        .bind(row.expires_at)
        .execute(&state.pool)
        .await?;
        Ok(Reply::json(StatusCode::CREATED, order_json(&base, &row))
            .at(format!("{base}/acme/order/{}", row.id)))
    }
    .await;
    finish(&state, &base, result).await
}

async fn order(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let base = base_url(&state, &headers).await;
    let result = async {
        load_config(&state).await?;
        let signed = verify_request(&state, &base, &format!("/acme/order/{id}"), &body).await?;
        let row = load_order(&state, &id, signed.account()?).await?;
        Ok(Reply::json(StatusCode::OK, order_json(&base, &row))
            .at(format!("{base}/acme/order/{}", row.id)))
    }
    .await;
    finish(&state, &base, result).await
}

/// Une autorisation ou son défi : toujours valides, voir l'en-tête du module.
async fn authorization_or_challenge(
    state: &AppState,
    base: &str,
    kind: &str,
    order_id: &str,
    index: usize,
    body: &[u8],
) -> AcmeResult<Reply> {
    load_config(state).await?;
    let path = format!("/acme/{kind}/{order_id}/{index}");
    let signed = verify_request(state, base, &path, body).await?;
    let row = load_order(state, order_id, signed.account()?).await?;
    let identifiers = order_identifiers(&row);
    let (id_type, id_value) = identifiers
        .get(index)
        .ok_or_else(|| Problem::new(StatusCode::NOT_FOUND, "malformed", "unknown authorization"))?;
    let chall = challenge_json(base, order_id, index);
    if kind == "chall" {
        return Ok(Reply::json(StatusCode::OK, chall));
    }
    let wildcard = id_value.starts_with("*.");
    let mut authz = json!({
        "status": "valid",
        "expires": row.expires_at.and_utc().to_rfc3339(),
        "identifier": { "type": id_type, "value": id_value.strip_prefix("*.").unwrap_or(id_value) },
        "challenges": [chall],
    });
    if wildcard {
        authz["wildcard"] = json!(true);
    }
    Ok(Reply::json(StatusCode::OK, authz))
}

async fn authorization(
    State(state): State<AppState>,
    Path((order_id, index)): Path<(String, usize)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let base = base_url(&state, &headers).await;
    let result = authorization_or_challenge(&state, &base, "authz", &order_id, index, &body).await;
    finish(&state, &base, result).await
}

async fn challenge(
    State(state): State<AppState>,
    Path((order_id, index)): Path<(String, usize)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let base = base_url(&state, &headers).await;
    let result = authorization_or_challenge(&state, &base, "chall", &order_id, index, &body).await;
    finish(&state, &base, result).await
}

async fn finalize(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let base = base_url(&state, &headers).await;
    let result = finalize_inner(&state, &base, &id, &body).await;
    finish(&state, &base, result).await
}

async fn finalize_inner(state: &AppState, base: &str, id: &str, body: &[u8]) -> AcmeResult<Reply> {
    let cfg = load_config(state).await?;
    let path = format!("/acme/order/{id}/finalize");
    let signed = verify_request(state, base, &path, body).await?;
    let account = signed.account()?;
    let mut row = load_order(state, id, account).await?;
    let not_ready = || {
        Problem::new(
            StatusCode::FORBIDDEN,
            "orderNotReady",
            "this order is not ready to be finalized (already finalized, or expired)",
        )
    };
    if row.status != "ready" || row.expires_at < Utc::now().naive_utc() {
        return Err(not_ready());
    }
    let key_row = load_eab(state, &account.eab_key_id)
        .await?
        .ok_or_else(|| Problem::unauthorized("the binding key of this account was revoked"))?;

    // Les droits ont pu être réduits depuis la commande : on recontrôle.
    let allowed = eab_names(&key_row);
    let names: Vec<String> = order_identifiers(&row)
        .into_iter()
        .map(|(_, v)| v)
        .collect();
    if let Some(lost) = names.iter().find(|n| !allowed.contains(n)) {
        return Err(Problem::new(
            StatusCode::FORBIDDEN,
            "rejectedIdentifier",
            format!("this account is no longer allowed to request `{lost}`"),
        ));
    }

    let csr_b64 = signed
        .json()?
        .get("csr")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| Problem::malformed("the finalize request has no csr"))?;
    let (public_key, common_name) = check_csr(&b64_decode("csr", &csr_b64)?, &names)?;
    let (cipher, key_length) = csr_key_profile(&public_key)?;

    let revoked: Option<(bool,)> = sqlx::query_as("SELECT is_revoked FROM root_ca WHERE id = ?")
        .bind(cfg.root_id)
        .fetch_optional(&state.pool)
        .await?;
    if revoked != Some((false,)) {
        return Err(Problem::internal(
            "issuer",
            "the configured ACME issuer is missing or revoked",
        ));
    }

    // Verrou : de deux finalisations simultanées, une seule passe.
    let claimed = sqlx::query(
        "UPDATE acme_orders SET status = 'processing' WHERE id = ? AND status = 'ready'",
    )
    .bind(&row.id)
    .execute(&state.pool)
    .await?;
    if claimed.rows_affected() != 1 {
        return Err(not_ready());
    }

    let issued = issue_certificate(
        state,
        &cfg,
        &key_row,
        &row.id,
        &public_key,
        &common_name,
        &names,
        cipher,
        key_length,
    )
    .await;
    match issued {
        Ok(tls_key_id) => {
            sqlx::query("UPDATE acme_orders SET status = 'valid', tls_key_id = ? WHERE id = ?")
                .bind(&tls_key_id)
                .bind(&row.id)
                .execute(&state.pool)
                .await?;
            row.status = "valid".to_string();
            row.tls_key_id = Some(tls_key_id);
            Ok(Reply::json(StatusCode::OK, order_json(base, &row))
                .at(format!("{base}/acme/order/{}", row.id)))
        }
        Err(e) => {
            sqlx::query("UPDATE acme_orders SET status = 'invalid' WHERE id = ?")
                .bind(&row.id)
                .execute(&state.pool)
                .await?;
            Err(e)
        }
    }
}

/// Signe la clé publique de la CSR et range le certificat dans `tls_keys`,
/// sans clé privée.
#[allow(clippy::too_many_arguments)]
async fn issue_certificate(
    state: &AppState,
    cfg: &AcmeConfig,
    key_row: &EabRow,
    order_id: &str,
    public_key: &PKey<Public>,
    common_name: &str,
    names: &[String],
    cipher: &str,
    key_length: i32,
) -> AcmeResult<String> {
    let material = generate_tls_material(
        &state.pool,
        &state.cfg,
        GenerateTlsMaterialParams {
            root_id: cfg.root_id,
            common_name,
            valid_days: cfg.valid_days,
            is_ca: false,
            cipher: Some(cipher),
            key_length: Some(key_length),
            sans: names,
            purpose: "server",
            subject_public_key: Some(public_key),
        },
    )
    .await?;
    let id = Uuid::new_v4().to_string();
    let actor = format!("acme:{}", key_row.name);
    let now = Utc::now().naive_utc();
    sqlx::query(
        "INSERT INTO tls_keys (id, machine_id, root_ca_id, parent_cert_id, common_name, serial_hex, cert_pem, private_key_enc, valid_from, valid_to, created_by, created_at, is_revoked, cert_level, cipher, key_length, usages_json, sans_json, eku_purpose, allow_private_key_export) VALUES (?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, false, 'leaf', ?, ?, ?, ?, 'server', false)",
    )
    .bind(&id)
    .bind(&key_row.machine_id)
    .bind(cfg.root_id)
    .bind(common_name)
    .bind(&material.serial_hex)
    .bind(&material.cert_pem)
    // Pas de clé privée : elle n'a jamais quitté le serveur client.
    .bind(encrypt_secret(&state.cfg, "")?)
    .bind(material.valid_from.naive_utc())
    .bind(material.valid_to.naive_utc())
    .bind(&actor)
    .bind(now)
    .bind(cipher)
    .bind(key_length)
    .bind(json!(["digitalSignature", "keyEncipherment"]).to_string())
    .bind(serde_json::to_string(names).unwrap_or_else(|_| "[]".to_string()))
    .execute(&state.pool)
    .await?;
    sqlx::query(
        "INSERT IGNORE INTO tls_key_machines (tls_key_id, machine_id, created_at) VALUES (?, ?, ?)",
    )
    .bind(&id)
    .bind(&key_row.machine_id)
    .bind(now)
    .execute(&state.pool)
    .await?;
    sqlx::query("UPDATE acme_eab_keys SET last_used_at = ? WHERE id = ?")
        .bind(now)
        .bind(&key_row.id)
        .execute(&state.pool)
        .await?;
    audit(
        state,
        &actor,
        "acme.certificate_issued",
        "tls_key",
        &id,
        json!({
            "order_id": order_id,
            "eab_key_id": key_row.id,
            "machine_id": key_row.machine_id,
            "common_name": common_name,
            "names": names,
            "serial_hex": material.serial_hex,
            "root_id": cfg.root_id,
            "valid_days": cfg.valid_days,
        }),
    )
    .await?;
    Ok(id)
}

async fn certificate(
    State(state): State<AppState>,
    Path(order_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let base = base_url(&state, &headers).await;
    let result = async {
        load_config(&state).await?;
        let path = format!("/acme/cert/{order_id}");
        let signed = verify_request(&state, &base, &path, &body).await?;
        let row = load_order(&state, &order_id, signed.account()?).await?;
        let tls_key_id = row.tls_key_id.ok_or_else(|| {
            Problem::new(StatusCode::NOT_FOUND, "malformed", "no certificate for this order yet")
        })?;
        let found: Option<(String, String)> = sqlx::query_as(
            "SELECT t.cert_pem, r.cert_pem FROM tls_keys t JOIN root_ca r ON r.id = t.root_ca_id WHERE t.id = ?",
        )
        .bind(&tls_key_id)
        .fetch_optional(&state.pool)
        .await?;
        let (leaf, issuer) = found.ok_or_else(|| {
            Problem::new(StatusCode::NOT_FOUND, "malformed", "this certificate was deleted")
        })?;
        // La feuille d'abord, puis son émetteur : c'est le « fullchain » que
        // le client pose devant son serveur.
        let mut chain = leaf.trim_end().to_string();
        chain.push('\n');
        chain.push_str(issuer.trim_end());
        chain.push('\n');
        Ok(Reply {
            status: StatusCode::OK,
            location: None,
            body: Body::Pem(chain),
        })
    }
    .await;
    finish(&state, &base, result).await
}

/// Révocation par le compte qui a obtenu le certificat.
async fn revoke_cert(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let base = base_url(&state, &headers).await;
    let result = async {
        load_config(&state).await?;
        let signed = verify_request(&state, &base, "/acme/revoke-cert", &body).await?;
        let account = signed.account()?;
        let der_b64 = signed
            .json()?
            .get("certificate")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| Problem::malformed("the revocation request has no certificate"))?;
        let cert = X509::from_der(&b64_decode("certificate", &der_b64)?)?;
        let serial_hex = cert.serial_number().to_bn()?.to_hex_str()?.to_string();

        let found: Option<(String, i32, chrono::NaiveDateTime)> = sqlx::query_as(
            "SELECT t.id, t.root_ca_id, t.valid_to FROM tls_keys t \
             JOIN acme_orders o ON o.tls_key_id = t.id \
             WHERE t.serial_hex = ? AND o.account_id = ?",
        )
        .bind(&serial_hex)
        .bind(&account.id)
        .fetch_optional(&state.pool)
        .await?;
        let (tls_key_id, root_ca_id, not_after) = found.ok_or_else(|| {
            Problem::unauthorized("this account did not obtain that certificate")
        })?;

        let now = Utc::now().naive_utc();
        let reason = "revoked by its ACME account";
        let mut tx = state.pool.begin().await?;
        let updated = sqlx::query(
            "UPDATE tls_keys SET is_revoked = true, revoked_at = ?, revoked_reason = ? WHERE id = ? AND is_revoked = false",
        )
        .bind(now)
        .bind(reason)
        .bind(&tls_key_id)
        .execute(&mut *tx)
        .await?;
        if updated.rows_affected() != 1 {
            return Err(Problem::new(
                StatusCode::BAD_REQUEST,
                "alreadyRevoked",
                "this certificate is already revoked",
            ));
        }
        sqlx::query("INSERT INTO crl_entries (id, tls_key_id, serial_hex, revoked_at, reason, created_by, created_at, root_ca_id, not_after) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")
            .bind(Uuid::new_v4().to_string())
            .bind(&tls_key_id)
            .bind(&serial_hex)
            .bind(now)
            .bind(reason)
            .bind(format!("acme:{}", account.id))
            .bind(now)
            .bind(root_ca_id)
            .bind(not_after)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        crate::crypto::invalidate_crl_cache();
        audit(
            &state,
            &format!("acme:{}", account.id),
            "acme.certificate_revoked",
            "tls_key",
            &tls_key_id,
            json!({"serial_hex": serial_hex}),
        )
        .await?;
        Ok(Reply {
            status: StatusCode::OK,
            location: None,
            body: Body::Empty,
        })
    }
    .await;
    finish(&state, &base, result).await
}

async fn key_change(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let base = base_url(&state, &headers).await;
    let result = load_config(&state).await.and_then(|_| {
        Err(Problem::malformed(
            "account key rollover is not supported: register a new account with its binding key",
        ))
    });
    finish(&state, &base, result).await
}

// ---------------------------------------------------------------------------
// Administration
// ---------------------------------------------------------------------------

async fn get_settings(
    State(state): State<AppState>,
    headers: HeaderMap,
    auth_user: AuthenticatedUser,
) -> AppResult<Json<Value>> {
    require_human(&auth_user)?;
    if !can_manage_tls(&auth_user.role) {
        return Err(AppError::Forbidden);
    }
    let base = base_url(&state, &headers).await;
    Ok(Json(json!({
        "enabled": read_setting_value(&state, "acme_enabled").await.as_deref() == Some("true"),
        "root_id": read_setting_value(&state, "acme_root_id").await.and_then(|v| v.parse::<i32>().ok()),
        "valid_days": read_setting_value(&state, "acme_valid_days")
            .await
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(DEFAULT_VALID_DAYS)
            .clamp(1, MAX_VALID_DAYS),
        "max_valid_days": MAX_VALID_DAYS,
        "directory_url": format!("{base}/acme/directory"),
    })))
}

#[derive(Deserialize)]
struct SaveSettings {
    enabled: bool,
    root_id: Option<i32>,
    valid_days: Option<i64>,
}

/// Activer ACME, c'est autoriser des machines à faire signer des certificats
/// par une autorité : réservé au `full_admin` connecté.
async fn save_settings(
    State(state): State<AppState>,
    auth_user: AuthenticatedUser,
    Json(payload): Json<SaveSettings>,
) -> AppResult<Json<Value>> {
    require_human(&auth_user)?;
    if auth_user.role != "full_admin" {
        return Err(AppError::Forbidden);
    }
    let valid_days = payload.valid_days.unwrap_or(DEFAULT_VALID_DAYS);
    if !(1..=MAX_VALID_DAYS).contains(&valid_days) {
        return Err(AppError::Validation(format!(
            "valid_days must be between 1 and {MAX_VALID_DAYS}"
        )));
    }
    if payload.enabled {
        let root_id = payload.root_id.ok_or_else(|| {
            AppError::Validation("Choose the CA that signs ACME certificates.".to_string())
        })?;
        let row: Option<(bool,)> = sqlx::query_as("SELECT is_revoked FROM root_ca WHERE id = ?")
            .bind(root_id)
            .fetch_optional(&state.pool)
            .await?;
        match row {
            None => return Err(AppError::Validation("Unknown root CA.".to_string())),
            Some((true,)) => {
                return Err(AppError::Validation(
                    "This root CA is revoked: it can no longer issue certificates.".to_string(),
                ))
            }
            Some((false,)) => {}
        }
    }
    let now = Utc::now().naive_utc();
    let values = [
        ("acme_enabled", payload.enabled.to_string()),
        (
            "acme_root_id",
            payload.root_id.map(|v| v.to_string()).unwrap_or_default(),
        ),
        ("acme_valid_days", valid_days.to_string()),
    ];
    for (key, value) in &values {
        sqlx::query(
            "INSERT INTO settings (key_name, value_text, updated_by, updated_at) VALUES (?, ?, ?, ?) ON DUPLICATE KEY UPDATE value_text = VALUES(value_text), updated_by = VALUES(updated_by), updated_at = VALUES(updated_at)",
        )
        .bind(key)
        .bind(value)
        .bind(&auth_user.username)
        .bind(now)
        .execute(&state.pool)
        .await?;
    }
    audit(
        &state,
        &auth_user.username,
        "acme.settings_saved",
        "settings",
        "acme",
        json!({"enabled": payload.enabled, "root_id": payload.root_id, "valid_days": valid_days}),
    )
    .await?;
    Ok(Json(json!({"status": "saved"})))
}

async fn list_eab_keys(
    State(state): State<AppState>,
    auth_user: AuthenticatedUser,
) -> AppResult<Json<Value>> {
    type Row = (
        String,
        String,
        String,
        Option<String>,
        String,
        String,
        chrono::NaiveDateTime,
        Option<chrono::NaiveDateTime>,
        Option<chrono::NaiveDateTime>,
        i64,
    );
    require_human(&auth_user)?;
    if !can_manage_tls(&auth_user.role) {
        return Err(AppError::Forbidden);
    }
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT k.id, k.name, k.machine_id, m.hostname, k.allowed_names_json, k.created_by, k.created_at, k.last_used_at, k.revoked_at, \
         (SELECT COUNT(*) FROM acme_accounts a WHERE a.eab_key_id = k.id AND a.status = 'valid') \
         FROM acme_eab_keys k LEFT JOIN machines m ON m.id = k.machine_id ORDER BY k.created_at DESC",
    )
    .fetch_all(&state.pool)
    .await?;
    let items: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            json!({
                "id": r.0,
                "name": r.1,
                "machine_id": r.2,
                "machine_hostname": r.3,
                "allowed_names": serde_json::from_str::<Vec<String>>(&r.4).unwrap_or_default(),
                "created_by": r.5,
                "created_at": r.6.and_utc().to_rfc3339(),
                "last_used_at": r.7.map(|d| d.and_utc().to_rfc3339()),
                "revoked_at": r.8.map(|d| d.and_utc().to_rfc3339()),
                "accounts": r.9,
            })
        })
        .collect();
    Ok(Json(json!({ "items": items })))
}

#[derive(Deserialize)]
struct CreateEabKey {
    machine_id: String,
    name: Option<String>,
    allowed_names: Option<Vec<String>>,
    /// Installer tout de suite sur la machine : Akamana y lance certbot par
    /// SSH, avec l'identifiant rattaché à la machine.
    install: Option<bool>,
}

/// Temps laissé à certbot pour s'enregistrer et obtenir le certificat.
const INSTALL_TIMEOUT_SECS: u64 = 180;
const INSTALL_OUTPUT_MAX: usize = 4000;

/// La commande certbot qui enregistre le compte et obtient le certificat.
/// Chaque valeur est citée pour le shell distant ; les noms sont déjà passés
/// par `normalize_names`.
fn certbot_command(directory_url: &str, key_id: &str, hmac_key: &str, names: &[String]) -> String {
    use crate::deploy::shell_quote;
    let mut cmd = format!(
        "certbot certonly --non-interactive --standalone --server {} --eab-kid {} --eab-hmac-key {} --agree-tos --register-unsafely-without-email",
        shell_quote(directory_url),
        shell_quote(key_id),
        shell_quote(hmac_key),
    );
    for name in names {
        cmd.push_str(" -d ");
        cmd.push_str(&shell_quote(name));
    }
    cmd
}

/// Lance certbot sur la machine et rend un compte rendu pour l'interface. Un
/// échec (pas d'identifiant SSH, certbot absent, sudo refusé) ne défait pas la
/// clé : elle reste utilisable à la main.
async fn install_on_machine(
    state: &AppState,
    machine_id: &str,
    directory_url: &str,
    key_id: &str,
    hmac_key: &str,
    names: &[String],
) -> Value {
    let command = certbot_command(directory_url, key_id, hmac_key, names);
    let outcome = crate::deploy::run_privileged_command(
        state,
        machine_id,
        &command,
        std::time::Duration::from_secs(INSTALL_TIMEOUT_SECS),
    )
    .await;
    let (status, exit_code, output) = match outcome {
        Ok((0, output)) => ("success", Some(0), output),
        Ok((code, output)) => ("failed", Some(code), output),
        Err(e) => ("failed", None, e.to_string()),
    };
    // La sortie retourne à l'écran et dans le journal : la clé n'y figure pas.
    let output: String = output
        .replace(hmac_key, "***")
        .chars()
        .take(INSTALL_OUTPUT_MAX)
        .collect();
    json!({ "status": status, "exit_code": exit_code, "output": output })
}

/// Crée une clé de liaison pour une machine. La clé HMAC n'est rendue qu'ici.
async fn create_eab_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    auth_user: AuthenticatedUser,
    Json(payload): Json<CreateEabKey>,
) -> AppResult<Json<Value>> {
    require_human(&auth_user)?;
    if !can_manage_tls(&auth_user.role) {
        return Err(AppError::Forbidden);
    }
    let machine: Option<(String,)> = sqlx::query_as("SELECT hostname FROM machines WHERE id = ?")
        .bind(&payload.machine_id)
        .fetch_optional(&state.pool)
        .await?;
    let (hostname,) =
        machine.ok_or_else(|| AppError::Validation("Unknown machine.".to_string()))?;

    let mut names = normalize_names(&payload.allowed_names.unwrap_or_default())?;
    if names.is_empty() {
        // Par défaut : le nom de la machine dans l'inventaire.
        names = normalize_names(std::slice::from_ref(&hostname))?;
    }
    if names.is_empty() {
        return Err(AppError::Validation(
            "allowed_names: give at least one name this machine may request".to_string(),
        ));
    }
    let name = payload
        .name
        .as_deref()
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .unwrap_or(&hostname)
        .chars()
        // `created_by` et `actor` tiennent 64 caractères, préfixe « acme: » compris.
        .take(48)
        .collect::<String>();

    let id = Uuid::new_v4().to_string();
    let mut raw = [0_u8; 32];
    rand::thread_rng().fill_bytes(&mut raw);
    let hmac_key = B64.encode(raw);
    sqlx::query(
        "INSERT INTO acme_eab_keys (id, machine_id, name, hmac_key_enc, allowed_names_json, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&payload.machine_id)
    .bind(&name)
    .bind(encrypt_secret(&state.cfg, &hmac_key)?)
    .bind(serde_json::to_string(&names).unwrap_or_else(|_| "[]".to_string()))
    .bind(&auth_user.username)
    .bind(Utc::now().naive_utc())
    .execute(&state.pool)
    .await?;
    audit(
        &state,
        &auth_user.username,
        "acme.eab_key_created",
        "acme_eab_key",
        &id,
        json!({"machine_id": payload.machine_id, "name": name, "allowed_names": names}),
    )
    .await?;

    let base = base_url(&state, &headers).await;
    let directory_url = format!("{base}/acme/directory");
    let install = if payload.install == Some(true) {
        let report = install_on_machine(
            &state,
            &payload.machine_id,
            &directory_url,
            &id,
            &hmac_key,
            &names,
        )
        .await;
        audit(
            &state,
            &auth_user.username,
            "acme.client_installed",
            "acme_eab_key",
            &id,
            json!({
                "machine_id": payload.machine_id,
                "status": report["status"],
                "exit_code": report["exit_code"],
            }),
        )
        .await?;
        Some(report)
    } else {
        None
    };
    Ok(Json(json!({
        "id": id,
        "name": name,
        "hmac_key": hmac_key,
        "allowed_names": names,
        "directory_url": directory_url,
        "install": install,
    })))
}

/// Révoque une clé de liaison : ses comptes ne peuvent plus rien demander.
/// Les certificats déjà émis restent valides jusqu'à leur révocation.
async fn revoke_eab_key(
    State(state): State<AppState>,
    Path(id): Path<String>,
    auth_user: AuthenticatedUser,
) -> AppResult<Json<Value>> {
    require_human(&auth_user)?;
    if !can_manage_tls(&auth_user.role) {
        return Err(AppError::Forbidden);
    }
    let now = Utc::now().naive_utc();
    let updated =
        sqlx::query("UPDATE acme_eab_keys SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL")
            .bind(now)
            .bind(&id)
            .execute(&state.pool)
            .await?;
    if updated.rows_affected() != 1 {
        return Err(AppError::NotFound);
    }
    let accounts = sqlx::query("UPDATE acme_accounts SET status = 'revoked' WHERE eab_key_id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await?;
    audit(
        &state,
        &auth_user.username,
        "acme.eab_key_revoked",
        "acme_eab_key",
        &id,
        json!({"accounts_revoked": accounts.rows_affected()}),
    )
    .await?;
    Ok(Json(json!({"status": "revoked"})))
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::{
        ec::EcKey,
        pkey::Private,
        stack::Stack,
        x509::{extension::SubjectAlternativeName, X509NameBuilder, X509ReqBuilder},
    };
    use std::fmt::Write as _;

    fn p256() -> PKey<Private> {
        let group = match EcGroup::from_curve_name(Nid::X9_62_PRIME256V1) {
            Ok(g) => g,
            Err(e) => panic!("group: {e}"),
        };
        match EcKey::generate(&group).and_then(PKey::from_ec_key) {
            Ok(k) => k,
            Err(e) => panic!("key: {e}"),
        }
    }

    /// JWK public d'une clé P-256, comme un client l'enverrait.
    fn jwk_of(key: &PKey<Private>) -> Value {
        let ec = match key.ec_key() {
            Ok(k) => k,
            Err(e) => panic!("ec: {e}"),
        };
        let group = ec.group();
        let (Ok(mut x), Ok(mut y)) = (BigNum::new(), BigNum::new()) else {
            panic!("bignum")
        };
        let mut ctx = match openssl::bn::BigNumContext::new() {
            Ok(c) => c,
            Err(e) => panic!("ctx: {e}"),
        };
        if let Err(e) = ec
            .public_key()
            .affine_coordinates(group, &mut x, &mut y, &mut ctx)
        {
            panic!("coordinates: {e}");
        }
        let pad = |n: &BigNum| match n.to_vec_padded(32) {
            Ok(v) => B64.encode(v),
            Err(e) => panic!("pad: {e}"),
        };
        json!({"kty": "EC", "crv": "P-256", "x": pad(&x), "y": pad(&y)})
    }

    /// Signature JWS ES256 (r || s brut).
    fn es256(key: &PKey<Private>, input: &[u8]) -> Vec<u8> {
        let digest = openssl::sha::sha256(input);
        let ec = match key.ec_key() {
            Ok(k) => k,
            Err(e) => panic!("ec: {e}"),
        };
        let sig = match EcdsaSig::sign(&digest, &ec) {
            Ok(s) => s,
            Err(e) => panic!("sign: {e}"),
        };
        let mut out = Vec::new();
        for part in [sig.r(), sig.s()] {
            match part.to_vec_padded(32) {
                Ok(v) => out.extend(v),
                Err(e) => panic!("pad: {e}"),
            }
        }
        out
    }

    fn csr(key: &PKey<Private>, cn: Option<&str>, sans: &[&str]) -> Vec<u8> {
        let build = || -> Result<Vec<u8>, openssl::error::ErrorStack> {
            let mut b = X509ReqBuilder::new()?;
            b.set_pubkey(key)?;
            let mut name = X509NameBuilder::new()?;
            if let Some(cn) = cn {
                name.append_entry_by_nid(Nid::COMMONNAME, cn)?;
            }
            b.set_subject_name(&name.build())?;
            if !sans.is_empty() {
                let mut san = SubjectAlternativeName::new();
                for s in sans {
                    if s.parse::<std::net::IpAddr>().is_ok() {
                        san.ip(s);
                    } else {
                        san.dns(s);
                    }
                }
                let mut stack = Stack::new()?;
                stack.push(san.build(&b.x509v3_context(None))?)?;
                b.add_extensions(&stack)?;
            }
            b.sign(key, MessageDigest::sha256())?;
            b.build().to_der()
        };
        match build() {
            Ok(der) => der,
            Err(e) => panic!("csr: {e}"),
        }
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(std::string::ToString::to_string).collect()
    }

    #[test]
    fn thumbprint_matches_the_rfc_7638_example() {
        // Exemple de la RFC 7638, section 3.1.
        let jwk = json!({
            "kty": "RSA",
            "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
            "e": "AQAB",
            "alg": "RS256",
            "kid": "2011-04-29"
        });
        assert_eq!(
            jwk_thumbprint(&jwk).ok().as_deref(),
            Some("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs")
        );
    }

    #[test]
    fn a_jwk_field_cannot_break_out_of_the_canonical_json() {
        let jwk = json!({"kty": "EC", "crv": "P-256\",\"x\":\"", "x": "AA", "y": "AA"});
        assert!(jwk_thumbprint(&jwk).is_err());
    }

    #[test]
    fn es256_signature_is_verified_and_tampering_is_caught() {
        let key = p256();
        let public = match jwk_public_key(&jwk_of(&key)) {
            Ok(k) => k,
            Err(e) => panic!("jwk: {e:?}"),
        };
        let input = b"protected.payload";
        let sig = es256(&key, input);
        assert!(matches!(
            verify_jws_signature("ES256", &public, input, &sig),
            Ok(true)
        ));
        assert!(matches!(
            verify_jws_signature("ES256", &public, b"protected.other", &sig),
            Ok(false)
        ));
        // Une autre clé ne valide pas la signature.
        let other = match jwk_public_key(&jwk_of(&p256())) {
            Ok(k) => k,
            Err(e) => panic!("jwk: {e:?}"),
        };
        assert!(matches!(
            verify_jws_signature("ES256", &other, input, &sig),
            Ok(false)
        ));
        // Longueur fausse, algorithme inattendu ou « none » : refusés.
        assert!(matches!(
            verify_jws_signature("ES256", &public, input, &sig[..63]),
            Ok(false)
        ));
        assert!(verify_jws_signature("RS256", &public, input, &sig).is_err());
        assert!(verify_jws_signature("none", &public, input, &[]).is_err());
        assert!(verify_jws_signature("HS256", &public, input, &sig).is_err());
    }

    #[test]
    fn names_are_normalized_or_refused() {
        assert_eq!(
            normalize_name(" Web01.Example.BE. ").as_deref(),
            Some("web01.example.be")
        );
        assert_eq!(
            normalize_name("*.example.be").as_deref(),
            Some("*.example.be")
        );
        assert_eq!(
            normalize_name("192.168.1.10").as_deref(),
            Some("192.168.1.10")
        );
        for bad in [
            "", "a..b", "-a.be", "a b.be", "a/b", "*.*.be", "a.*.be", "é.be",
        ] {
            assert!(normalize_name(bad).is_none(), "accepted: {bad}");
        }
    }

    #[test]
    fn an_order_only_holds_allowed_names() {
        let allowed = names(&["web01.example.be", "*.apps.example.be", "10.0.0.5"]);
        let ok = json!({"identifiers": [
            {"type": "dns", "value": "WEB01.example.be"},
            {"type": "dns", "value": "*.apps.example.be"},
            {"type": "ip", "value": "10.0.0.5"},
        ]});
        assert_eq!(
            checked_identifiers(&ok, &allowed).map(|v| v.len()).ok(),
            Some(3)
        );

        let other = json!({"identifiers": [{"type": "dns", "value": "db01.example.be"}]});
        assert_eq!(
            checked_identifiers(&other, &allowed).err().map(|p| p.kind),
            Some("rejectedIdentifier")
        );
        // Un joker autorisé ne couvre pas les noms qu'il recouvre.
        let covered = json!({"identifiers": [{"type": "dns", "value": "a.apps.example.be"}]});
        assert!(checked_identifiers(&covered, &allowed).is_err());
        // Type et valeur doivent concorder.
        let mismatch = json!({"identifiers": [{"type": "dns", "value": "10.0.0.5"}]});
        assert_eq!(
            checked_identifiers(&mismatch, &allowed)
                .err()
                .map(|p| p.kind),
            Some("unsupportedIdentifier")
        );
        assert!(checked_identifiers(&json!({"identifiers": []}), &allowed).is_err());
    }

    #[test]
    fn a_csr_must_carry_exactly_the_order_names() {
        let key = p256();
        let order = names(&["web01.example.be", "www.example.be"]);

        let good = csr(
            &key,
            Some("web01.example.be"),
            &["web01.example.be", "www.example.be"],
        );
        assert_eq!(
            check_csr(&good, &order).map(|(_, cn)| cn).ok().as_deref(),
            Some("web01.example.be")
        );
        // Sans nom commun : le premier nom de la commande.
        let no_cn = csr(&key, None, &["www.example.be", "web01.example.be"]);
        assert!(check_csr(&no_cn, &order).is_ok());

        // Un nom de plus, un nom de moins, un nom commun étranger : refusés.
        let extra = csr(
            &key,
            None,
            &["web01.example.be", "www.example.be", "db01.example.be"],
        );
        assert!(check_csr(&extra, &order).is_err());
        let fewer = csr(&key, None, &["web01.example.be"]);
        assert!(check_csr(&fewer, &order).is_err());
        let foreign_cn = csr(
            &key,
            Some("db01.example.be"),
            &["web01.example.be", "www.example.be"],
        );
        assert!(check_csr(&foreign_cn, &order).is_err());

        // Ancienne forme : nom commun seul.
        let cn_only = csr(&key, Some("web01.example.be"), &[]);
        assert!(check_csr(&cn_only, &names(&["web01.example.be"])).is_ok());

        // Adresse IP.
        let ip = csr(&key, None, &["10.0.0.5"]);
        assert!(check_csr(&ip, &names(&["10.0.0.5"])).is_ok());

        assert!(check_csr(b"not a csr", &order).is_err());
    }

    #[test]
    fn a_csr_with_a_broken_signature_is_refused() {
        let key = p256();
        let mut der = csr(&key, None, &["web01.example.be"]);
        if let Some(last) = der.last_mut() {
            *last ^= 0x01;
        }
        assert!(check_csr(&der, &names(&["web01.example.be"])).is_err());
    }

    #[test]
    fn csr_key_profile_names_the_key_and_refuses_weak_ones() {
        let public = match jwk_public_key(&jwk_of(&p256())) {
            Ok(k) => k,
            Err(e) => panic!("jwk: {e:?}"),
        };
        assert_eq!(csr_key_profile(&public).ok(), Some(("ecdsa_p256", 256)));
        let weak = match Rsa::generate(1024).and_then(|r| {
            let n = r.n().to_owned()?;
            let e = r.e().to_owned()?;
            PKey::from_rsa(Rsa::from_public_components(n, e)?)
        }) {
            Ok(k) => k,
            Err(e) => panic!("rsa: {e}"),
        };
        assert!(csr_key_profile(&weak).is_err());
    }

    #[test]
    fn the_certbot_command_quotes_every_value() {
        let cmd = certbot_command(
            "https://akamana.example/acme/directory",
            "kid-1",
            "abc_DEF-123",
            &names(&["web01.example.be", "*.apps.example.be"]),
        );
        assert!(cmd.starts_with("certbot certonly --non-interactive --standalone "));
        assert!(cmd.contains("--server 'https://akamana.example/acme/directory'"));
        assert!(cmd.contains("--eab-kid 'kid-1' --eab-hmac-key 'abc_DEF-123'"));
        // Le joker reste entre quotes : le shell distant ne le développe pas.
        assert!(cmd.ends_with("-d 'web01.example.be' -d '*.apps.example.be'"));
        // Une adresse d'annuaire piégée ne sort pas de ses quotes.
        let hostile = certbot_command("https://x/'; rm -rf / #", "k", "h", &names(&["a.be"]));
        assert!(hostile.contains(r"--server 'https://x/'\''; rm -rf / #'"));
    }

    #[test]
    fn hmac_matches_the_rfc_4231_vector() {
        // RFC 4231, cas de test 2.
        let mac = match hmac_sha256(b"Jefe", b"what do ya want for nothing?") {
            Ok(m) => m,
            Err(e) => panic!("hmac: {e:?}"),
        };
        let hex: String = mac.iter().fold(String::new(), |mut acc, b| {
            let _ = write!(acc, "{b:02x}");
            acc
        });
        assert_eq!(
            hex,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }
}
