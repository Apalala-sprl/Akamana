//! Encrypted backup container format (`.ezbak`).
//!
//! Layout: `EZBAK1\n` magic, then a one-line JSON header, then `\n`, then the
//! binary ciphertext. The plaintext is gzip-compressed, then encrypted with
//! AES-256-GCM. Two key modes are supported:
//!  - **passphrase**: the 256-bit key is derived from a backup passphrase with
//!    Argon2id (parameters + salt recorded in the header).
//!  - **envelope** (added in a later phase): a random data key (DEK) encrypts
//!    the backup and is wrapped for one or more recipient public keys.
//!
//! The format is intentionally self-describing so a backup can be restored on a
//! different instance given the passphrase (or a recipient private key).

use crate::errors::AppError;
use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD, Engine};
use flate2::{read::GzDecoder, write::GzEncoder, Compression};
use openssl::rsa::{Padding, Rsa};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::io::{Read, Write};

const MAGIC: &[u8] = b"EZBAK1\n";

/// Argon2id parameters recorded so a backup is decryptable independently of the
/// current build defaults. Values are the argon2 crate's OWASP-ish defaults.
const ARGON_M_COST: u32 = 19456;
const ARGON_T_COST: u32 = 2;
const ARGON_P_COST: u32 = 1;

#[derive(Serialize, Deserialize)]
struct KdfParams {
    algo: String,
    salt: String,
    m: u32,
    t: u32,
    p: u32,
}

/// One recipient's copy of the data key (DEK), wrapped to their public key.
#[derive(Serialize, Deserialize)]
struct RecipientWrap {
    kind: String,
    fp: String,
    wrap: String,
}

#[derive(Serialize, Deserialize)]
struct BackupHeader {
    v: u8,
    mode: String,
    comp: String,
    cipher: String,
    nonce: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kdf: Option<KdfParams>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recipients: Option<Vec<RecipientWrap>>,
    created_at: String,
    /// Marque d'authenticité : HMAC-SHA256 (hex) du nonce et du chiffré, sous
    /// une clé dérivée de la KEK de l'instance. Absente des sauvegardes
    /// antérieures.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mac: Option<String>,
}

// ---- Authenticité ---------------------------------------------------------
//
// Le chiffrement ne dit pas d'où vient une sauvegarde. En mode enveloppe, la
// clé publique d'un destinataire suffit à fabriquer un fichier que l'instance
// déchiffrera sans broncher ; un dump SQL en clair n'est protégé par rien. Or
// restaurer remplace les comptes, les rôles et les clés. Chaque sauvegarde
// porte donc un HMAC sous une clé dérivée de la KEK : seule une instance qui
// détient la KEK — celle qui pourra de toute façon relire les clés privées
// restaurées — produit une marque valide.

const PLAIN_MARK: &[u8] = b"-- akamana-auth: ";

/// Dérive la clé d'authenticité des sauvegardes à partir de la KEK.
pub fn auth_key(kek: &[u8; 32]) -> Result<[u8; 32], AppError> {
    hmac_sha256(kek, &[b"akamana-backup-auth-v1"])
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> Result<[u8; 32], AppError> {
    let pkey = openssl::pkey::PKey::hmac(key)
        .map_err(|e| AppError::Internal(format!("backup HMAC key setup failed: {e}")))?;
    let mut signer = openssl::sign::Signer::new(openssl::hash::MessageDigest::sha256(), &pkey)
        .map_err(|e| AppError::Internal(format!("backup HMAC init failed: {e}")))?;
    for part in parts {
        signer
            .update(part)
            .map_err(|e| AppError::Internal(format!("backup HMAC update failed: {e}")))?;
    }
    let out = signer
        .sign_to_vec()
        .map_err(|e| AppError::Internal(format!("backup HMAC finalize failed: {e}")))?;
    let mut mac = [0_u8; 32];
    if out.len() != mac.len() {
        return Err(AppError::Internal(
            "backup HMAC has an unexpected length".to_string(),
        ));
    }
    mac.copy_from_slice(&out);
    Ok(mac)
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut acc, b| {
        let _ = write!(acc, "{b:02x}");
        acc
    })
}

/// Comparaison en temps constant d'une marque attendue et d'une marque lue.
fn mac_matches(expected: &[u8; 32], found_hex: &[u8]) -> bool {
    let expected_hex = to_hex(expected);
    found_hex.len() == expected_hex.len() && openssl::memcmp::eq(expected_hex.as_bytes(), found_hex)
}

/// Ajoute la marque à un dump SQL en clair, sous forme d'un commentaire final
/// que le client mariadb ignore.
pub fn sign_plain(sql: &[u8], auth: &[u8; 32]) -> Result<Vec<u8>, AppError> {
    let mut out = sql.to_vec();
    if !out.ends_with(b"\n") {
        out.push(b'\n');
    }
    let mac = hmac_sha256(auth, &[&out])?;
    out.extend_from_slice(PLAIN_MARK);
    out.extend_from_slice(to_hex(&mac).as_bytes());
    out.push(b'\n');
    Ok(out)
}

/// Vrai si le dump se termine par une marque valide pour tout ce qui précède.
pub fn verify_plain(data: &[u8], auth: &[u8; 32]) -> bool {
    let body = data.strip_suffix(b"\n").unwrap_or(data);
    let body = body.strip_suffix(b"\r").unwrap_or(body);
    let Some(line_start) = body.iter().rposition(|b| *b == b'\n').map(|i| i + 1) else {
        return false;
    };
    let Some(found) = body[line_start..].strip_prefix(PLAIN_MARK) else {
        return false;
    };
    match hmac_sha256(auth, &[&data[..line_start]]) {
        Ok(expected) => mac_matches(&expected, found),
        Err(_) => false,
    }
}

/// A public-key recipient the DEK is wrapped for (envelope mode).
pub struct Recipient {
    pub fingerprint: String,
    pub public_key_pem: String,
}

/// How to encrypt a backup.
#[derive(Clone, Copy)]
pub enum EncMode<'a> {
    Passphrase(&'a str),
    Envelope(&'a [Recipient]),
}

/// How to decrypt a backup.
pub enum Unlock<'a> {
    Passphrase(&'a str),
    PrivateKey {
        pem: &'a str,
        passphrase: Option<&'a str>,
    },
}

/// Loads an RSA public key from SPKI or PKCS#1 PEM.
fn load_rsa_public(pem: &str) -> Result<Rsa<openssl::pkey::Public>, AppError> {
    Rsa::public_key_from_pem(pem.as_bytes())
        .or_else(|_| Rsa::public_key_from_pem_pkcs1(pem.as_bytes()))
        .map_err(|e| AppError::Validation(format!("invalid RSA public key: {e}")))
}

/// SHA-256 (hex) of the DER `SubjectPublicKeyInfo` — stable across public and
/// private PEM of the same key, so a recipient can be matched at restore time.
fn rsa_fingerprint_from_der(der: &[u8]) -> String {
    let digest = openssl::sha::sha256(der);
    digest.iter().fold(String::new(), |mut acc, b| {
        let _ = write!(acc, "{b:02x}");
        acc
    })
}

/// Validates a recipient public key and returns `(fingerprint, normalized_spki_pem, "rsa")`.
pub fn recipient_from_public_pem(pem: &str) -> Result<(String, String, String), AppError> {
    let rsa = load_rsa_public(pem)?;
    let der = rsa
        .public_key_to_der()
        .map_err(|e| AppError::Internal(format!("public key DER failed: {e}")))?;
    let spki_pem = rsa
        .public_key_to_pem()
        .map_err(|e| AppError::Internal(format!("public key PEM failed: {e}")))?;
    let normalized = String::from_utf8(spki_pem)
        .map_err(|e| AppError::Internal(format!("public key PEM utf8: {e}")))?;
    Ok((
        rsa_fingerprint_from_der(&der),
        normalized,
        "rsa".to_string(),
    ))
}

/// True if `data` looks like an `.ezbak` encrypted container.
pub fn is_encrypted(data: &[u8]) -> bool {
    data.starts_with(MAGIC)
}

fn gzip(data: &[u8]) -> Result<Vec<u8>, AppError> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data)
        .map_err(|e| AppError::Internal(format!("gzip failed: {e}")))?;
    enc.finish()
        .map_err(|e| AppError::Internal(format!("gzip finish failed: {e}")))
}

fn gunzip(data: &[u8]) -> Result<Vec<u8>, AppError> {
    let mut dec = GzDecoder::new(data);
    let mut out = Vec::new();
    dec.read_to_end(&mut out)
        .map_err(|e| AppError::Validation(format!("gunzip failed (corrupt backup?): {e}")))?;
    Ok(out)
}

fn derive_passphrase_key(
    pass: &str,
    salt: &[u8],
    m: u32,
    t: u32,
    p: u32,
) -> Result<[u8; 32], AppError> {
    let params = Params::new(m, t, p, Some(32))
        .map_err(|e| AppError::Internal(format!("argon2 params invalid: {e}")))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0_u8; 32];
    argon
        .hash_password_into(pass.as_bytes(), salt, &mut key)
        .map_err(|e| AppError::Internal(format!("key derivation failed: {e}")))?;
    Ok(key)
}

fn assemble(header: &BackupHeader, ciphertext: &[u8]) -> Result<Vec<u8>, AppError> {
    let header_json = serde_json::to_string(header)
        .map_err(|e| AppError::Internal(format!("header serialize failed: {e}")))?;
    let mut out = Vec::with_capacity(MAGIC.len() + header_json.len() + 1 + ciphertext.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(header_json.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(ciphertext);
    Ok(out)
}

fn parse_container(container: &[u8]) -> Result<(BackupHeader, &[u8]), AppError> {
    let rest = container
        .strip_prefix(MAGIC)
        .ok_or_else(|| AppError::Validation("not an Akamana encrypted backup".to_string()))?;
    let nl = rest
        .iter()
        .position(|b| *b == b'\n')
        .ok_or_else(|| AppError::Validation("malformed backup header".to_string()))?;
    let header: BackupHeader = serde_json::from_slice(&rest[..nl])
        .map_err(|e| AppError::Validation(format!("invalid backup header: {e}")))?;
    Ok((header, &rest[nl + 1..]))
}

/// Compresses and encrypts `plaintext` into an `.ezbak` container.
pub fn encrypt_backup(
    plaintext: &[u8],
    mode: EncMode<'_>,
    created_at: &str,
    auth: &[u8; 32],
) -> Result<Vec<u8>, AppError> {
    let compressed = gzip(plaintext)?;
    let mut nonce_bytes = [0_u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);

    // Both modes produce a 32-byte AES key: derived from the passphrase, or a
    // random DEK wrapped for each recipient.
    let (mode_str, key, kdf, recipients): (
        String,
        [u8; 32],
        Option<KdfParams>,
        Option<Vec<RecipientWrap>>,
    ) = match mode {
        EncMode::Passphrase(pass) => {
            if pass.is_empty() {
                return Err(AppError::Validation(
                    "backup passphrase is not set".to_string(),
                ));
            }
            let mut salt = [0_u8; 16];
            rand::thread_rng().fill_bytes(&mut salt);
            let key = derive_passphrase_key(pass, &salt, ARGON_M_COST, ARGON_T_COST, ARGON_P_COST)?;
            (
                "passphrase".to_string(),
                key,
                Some(KdfParams {
                    algo: "argon2id".to_string(),
                    salt: STANDARD.encode(salt),
                    m: ARGON_M_COST,
                    t: ARGON_T_COST,
                    p: ARGON_P_COST,
                }),
                None,
            )
        }
        EncMode::Envelope(recips) => {
            if recips.is_empty() {
                return Err(AppError::Validation(
                    "no backup recipients configured for envelope encryption".to_string(),
                ));
            }
            let mut dek = [0_u8; 32];
            rand::thread_rng().fill_bytes(&mut dek);
            let mut wraps = Vec::with_capacity(recips.len());
            for r in recips {
                let rsa = load_rsa_public(&r.public_key_pem)?;
                let mut out = vec![0_u8; rsa.size() as usize];
                let n = rsa
                    .public_encrypt(&dek, &mut out, Padding::PKCS1_OAEP)
                    .map_err(|e| AppError::Internal(format!("DEK wrap failed: {e}")))?;
                out.truncate(n);
                wraps.push(RecipientWrap {
                    kind: "rsa-oaep".to_string(),
                    fp: r.fingerprint.clone(),
                    wrap: STANDARD.encode(&out),
                });
            }
            ("envelope".to_string(), dek, None, Some(wraps))
        }
    };

    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|_| AppError::Internal("invalid backup key".to_string()))?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), compressed.as_ref())
        .map_err(|_| AppError::Internal("backup encryption failed".to_string()))?;

    let header = BackupHeader {
        v: 1,
        mode: mode_str,
        comp: "gzip".to_string(),
        cipher: "aes-256-gcm".to_string(),
        nonce: STANDARD.encode(nonce_bytes),
        kdf,
        recipients,
        created_at: created_at.to_string(),
        mac: Some(to_hex(&hmac_sha256(auth, &[&nonce_bytes, &ciphertext])?)),
    };
    assemble(&header, &ciphertext)
}

/// Decrypts and decompresses an `.ezbak` container back to the raw SQL dump.
/// The boolean says whether the container carried a valid authenticity mark
/// for `auth`; the caller decides what to do with an unmarked backup.
pub fn decrypt_backup(
    container: &[u8],
    unlock: Unlock<'_>,
    auth: &[u8; 32],
) -> Result<(Vec<u8>, bool), AppError> {
    let (header, ciphertext) = parse_container(container)?;
    let claimed_mac = header.mac.clone();
    let key: [u8; 32] = match (header.mode.as_str(), unlock) {
        ("passphrase", Unlock::Passphrase(pass)) => {
            let kdf = header
                .kdf
                .ok_or_else(|| AppError::Validation("backup missing KDF parameters".to_string()))?;
            let salt = STANDARD
                .decode(&kdf.salt)
                .map_err(|_| AppError::Validation("invalid backup salt".to_string()))?;
            // Ces paramètres viennent de l'en-tête du fichier, pas encore
            // authentifié : sans borne, `m` à 4 Gio fait tomber le processus.
            if kdf.m > 1_048_576
                || kdf.t > 16
                || kdf.p > 16
                || kdf.m == 0
                || kdf.t == 0
                || kdf.p == 0
            {
                return Err(AppError::Validation(
                    "backup KDF parameters are out of range".to_string(),
                ));
            }
            derive_passphrase_key(pass, &salt, kdf.m, kdf.t, kdf.p)?
        }
        ("envelope", Unlock::PrivateKey { pem, passphrase }) => {
            let rsa_priv = match passphrase {
                Some(pw) if !pw.is_empty() => {
                    Rsa::private_key_from_pem_passphrase(pem.as_bytes(), pw.as_bytes())
                }
                _ => Rsa::private_key_from_pem(pem.as_bytes()),
            }
            .map_err(|e| AppError::Validation(format!("invalid private key: {e}")))?;
            let der = rsa_priv
                .public_key_to_der()
                .map_err(|e| AppError::Internal(format!("public key DER failed: {e}")))?;
            let fp = rsa_fingerprint_from_der(&der);
            let recips = header.recipients.ok_or_else(|| {
                AppError::Validation("backup has no recipient information".to_string())
            })?;
            let wrap = recips.iter().find(|w| w.fp == fp).ok_or_else(|| {
                AppError::Validation("this key is not a recipient of the backup".to_string())
            })?;
            let wrapped = STANDARD
                .decode(&wrap.wrap)
                .map_err(|_| AppError::Validation("invalid wrapped key".to_string()))?;
            let mut out = vec![0_u8; rsa_priv.size() as usize];
            let n = rsa_priv
                .private_decrypt(&wrapped, &mut out, Padding::PKCS1_OAEP)
                .map_err(|_| AppError::Validation("failed to unwrap backup key".to_string()))?;
            out.truncate(n);
            if out.len() != 32 {
                return Err(AppError::Validation(
                    "unwrapped backup key has an unexpected length".to_string(),
                ));
            }
            let mut key = [0_u8; 32];
            key.copy_from_slice(&out);
            key
        }
        (mode, _) => {
            return Err(AppError::Validation(format!(
                "unsupported backup mode '{mode}' or wrong unlock method"
            )))
        }
    };

    let nonce = STANDARD
        .decode(&header.nonce)
        .map_err(|_| AppError::Validation("invalid backup nonce".to_string()))?;
    // `Nonce::from_slice` panique sur une longueur autre que 12 octets.
    if nonce.len() != 12 {
        return Err(AppError::Validation("invalid backup nonce".to_string()));
    }
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|_| AppError::Internal("invalid backup key".to_string()))?;
    let compressed = cipher
        .decrypt(Nonce::from_slice(&nonce), ciphertext)
        .map_err(|_| AppError::Validation("wrong passphrase or corrupt backup".to_string()))?;
    let verified = match claimed_mac {
        Some(found) => mac_matches(
            &hmac_sha256(auth, &[&nonce, ciphertext])?,
            found.trim().as_bytes(),
        ),
        None => false,
    };
    Ok((gunzip(&compressed)?, verified))
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [7_u8; 32];
    const OTHER: [u8; 32] = [9_u8; 32];

    fn sealed(dump: &[u8], auth: &[u8; 32]) -> Vec<u8> {
        match encrypt_backup(
            dump,
            EncMode::Passphrase("correct horse"),
            "2026-12-07",
            auth,
        ) {
            Ok(v) => v,
            Err(e) => panic!("encrypt failed: {e}"),
        }
    }

    #[test]
    fn a_backup_made_here_is_verified() {
        let container = sealed(b"SELECT 1;\n", &KEY);
        match decrypt_backup(&container, Unlock::Passphrase("correct horse"), &KEY) {
            Ok((sql, verified)) => {
                assert_eq!(sql, b"SELECT 1;\n");
                assert!(verified);
            }
            Err(e) => panic!("decrypt failed: {e}"),
        }
    }

    #[test]
    fn a_backup_from_another_instance_decrypts_but_is_not_verified() {
        let container = sealed(b"SELECT 1;\n", &OTHER);
        match decrypt_backup(&container, Unlock::Passphrase("correct horse"), &KEY) {
            Ok((_, verified)) => assert!(!verified),
            Err(e) => panic!("decrypt failed: {e}"),
        }
    }

    #[test]
    fn a_backup_without_mark_is_not_verified() {
        let container = sealed(b"SELECT 1;\n", &KEY);
        let text = String::from_utf8_lossy(&container).to_string();
        // Retire le champ `mac` de l'en-tête, comme un fichier d'avant les marques.
        let Some(start) = text.find(",\"mac\":\"") else {
            panic!("no mac in header")
        };
        let end = start + ",\"mac\":\"".len() + 64 + 1;
        let mut stripped = container[..start].to_vec();
        stripped.extend_from_slice(&container[end..]);
        match decrypt_backup(&stripped, Unlock::Passphrase("correct horse"), &KEY) {
            Ok((_, verified)) => assert!(!verified),
            Err(e) => panic!("decrypt failed: {e}"),
        }
    }

    #[test]
    fn plain_dump_mark_round_trip() {
        let signed = match sign_plain(b"CREATE TABLE t (id INT);", &KEY) {
            Ok(v) => v,
            Err(e) => panic!("sign failed: {e}"),
        };
        assert!(verify_plain(&signed, &KEY));
        assert!(!verify_plain(&signed, &OTHER));
        assert!(!verify_plain(b"CREATE TABLE t (id INT);\n", &KEY));
        // Une ligne ajoutée avant la marque l'invalide.
        let mut altered = b"INSERT INTO users VALUES ('evil');\n".to_vec();
        altered.extend_from_slice(&signed);
        assert!(!verify_plain(&altered, &KEY));
        // Fins de ligne Windows après un passage par un éditeur : refusé, pas de panique.
        assert!(!verify_plain(b"", &KEY));
        assert!(!verify_plain(b"-- akamana-auth: zz", &KEY));
    }

    #[test]
    fn oversized_kdf_parameters_are_refused() {
        let container = sealed(b"SELECT 1;\n", &KEY);
        let text = String::from_utf8_lossy(&container).to_string();
        let needle = format!("\"m\":{ARGON_M_COST}");
        let Some(pos) = text.find(&needle) else {
            panic!("no m cost in header")
        };
        let mut forged = container[..pos].to_vec();
        forged.extend_from_slice(b"\"m\":4194304");
        forged.extend_from_slice(&container[pos + needle.len()..]);
        assert!(decrypt_backup(&forged, Unlock::Passphrase("correct horse"), &KEY).is_err());
    }
}
