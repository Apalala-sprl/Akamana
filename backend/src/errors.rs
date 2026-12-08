use axum::{http::StatusCode, response::IntoResponse, Json};
use serde::Serialize;

#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("authentication failed")]
    Auth,
    /// 401 avec un message précis : « pas de passkey sur ce compte », « code
    /// refusé »… `Auth` tout court dit « bearer token invalide », ce qui égare
    /// quand on est en train de se connecter. Le message ne doit rien révéler
    /// de plus que ce que l'appelant sait déjà.
    #[error("authentication failed: {0}")]
    AuthMessage(String),
    #[error("authorization failed")]
    Forbidden,
    #[error("not found")]
    NotFound,
    #[error("validation failed: {0}")]
    Validation(String),
    #[error("too many requests: {0}")]
    TooManyRequests(String),
    /// 409 : l'opération contredit l'état actuel de la ressource (révoquer un
    /// certificat déjà révoqué, par exemple).
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("database failure")]
    Database(#[from] sqlx::Error),
    /// Échec d'une opération sur un hôte distant (SSH, SFTP, certbot,
    /// restauration) : le message est le diagnostic que l'opérateur attend —
    /// « connexion refusée », la sortie de la commande distante — et il lui
    /// est renvoyé tel quel.
    #[error("remote operation failed: {0}")]
    Remote(String),
    /// Défaut interne. Le détail (pile OpenSSL, sortie d'un outil, chemin)
    /// part au journal ; le client ne reçoit que le libellé, voir
    /// `public_internal_message`.
    #[error("internal error: {0}")]
    Internal(String),
}

/// Ce qu'un client voit d'une erreur interne : le libellé écrit dans le code,
/// jamais ce qui suit le premier « : » — c'est là que se trouve le texte de
/// la bibliothèque ou de l'outil appelé.
fn public_internal_message(detail: &str) -> String {
    let label = detail.split(": ").next().unwrap_or("").trim();
    let plain = !label.is_empty()
        && label.len() <= 80
        && label
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_' | '\'' | '#' | '.'));
    if plain {
        label.to_string()
    } else {
        "internal error".to_string()
    }
}

#[derive(Serialize)]
struct ErrorResponse {
    error: String,
}

impl IntoResponse for AppError {
    fn into_response(self) -> axum::response::Response {
        let (status, msg) = match self {
            Self::Auth => (
                StatusCode::UNAUTHORIZED,
                "invalid or missing bearer token".to_string(),
            ),
            Self::AuthMessage(m) => (StatusCode::UNAUTHORIZED, m),
            Self::Forbidden => (
                StatusCode::FORBIDDEN,
                "insufficient permissions".to_string(),
            ),
            Self::NotFound => (StatusCode::NOT_FOUND, "resource not found".to_string()),
            Self::Validation(m) => (StatusCode::BAD_REQUEST, m),
            Self::TooManyRequests(m) => (StatusCode::TOO_MANY_REQUESTS, m),
            Self::Conflict(m) => (StatusCode::CONFLICT, m),
            Self::Database(e) => {
                tracing::error!("database_error: {e}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "database operation failed".to_string(),
                )
            }
            Self::Remote(m) => (StatusCode::INTERNAL_SERVER_ERROR, m),
            Self::Internal(m) => {
                tracing::error!("internal_error: {m}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    public_internal_message(&m),
                )
            }
        };

        (status, Json(ErrorResponse { error: msg })).into_response()
    }
}

pub type AppResult<T> = Result<T, AppError>;

/// Rend une erreur de validation SANS jamais recopier la valeur soumise.
///
/// `ValidationErrors::to_string()` sérialise les paramètres de chaque
/// contrainte avec leur `Debug`, et ces paramètres contiennent `value` :
/// exactement la donnée que l'utilisateur vient de taper. Sur `/auth/login`,
/// un mot de passe trop long revenait donc au navigateur en clair, dans le
/// corps de la réponse 400, et le bandeau d'erreur l'affichait tel quel.
///
/// Le problème n'était pas propre à la connexion : les 59 points de validation
/// de l'API partageaient ce `to_string()`, y compris ceux qui reçoivent des
/// clés privées PEM et des secrets de déploiement.
///
/// On ne garde donc que le nom du champ et la contrainte violée. Le message
/// reste actionnable — « password: length must be between 12 and 256 » dit
/// tout ce qu'il faut — sans renvoyer la donnée.
pub fn message_validation(errs: &validator::ValidationErrors) -> String {
    let mut parts: Vec<String> = Vec::new();
    for (champ, erreurs) in errs.field_errors() {
        for err in erreurs {
            parts.push(format!("{champ}: {}", contrainte(err)));
        }
    }
    parts.sort();
    parts.dedup();
    if parts.is_empty() {
        // Jamais de repli sur to_string() : ce serait rouvrir la fuite.
        "validation failed".to_string()
    } else {
        parts.join("; ")
    }
}

fn contrainte(err: &validator::ValidationError) -> String {
    if let Some(m) = &err.message {
        return m.to_string();
    }
    // `value` est volontairement absent de ce lookup : c'est la donnée soumise.
    let param = |clef: &str| err.params.get(clef).map(std::string::ToString::to_string);
    match err.code.as_ref() {
        "length" => match (param("min"), param("max")) {
            (Some(min), Some(max)) => format!("length must be between {min} and {max}"),
            (Some(min), None) => format!("length must be at least {min}"),
            (None, Some(max)) => format!("length must be at most {max}"),
            (None, None) => "invalid length".to_string(),
        },
        "range" => match (param("min"), param("max")) {
            (Some(min), Some(max)) => format!("must be between {min} and {max}"),
            (Some(min), None) => format!("must be at least {min}"),
            (None, Some(max)) => format!("must be at most {max}"),
            (None, None) => "out of range".to_string(),
        },
        "email" => "must be a valid email address".to_string(),
        "url" => "must be a valid URL".to_string(),
        "required" => "is required".to_string(),
        autre => autre.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::{public_internal_message, AppError};
    use axum::{http::StatusCode, response::IntoResponse};

    #[test]
    fn an_internal_error_shows_its_label_only() {
        assert_eq!(
            public_internal_message("leaf sign failed: error:0A000086:SSL routines"),
            "leaf sign failed"
        );
        assert_eq!(
            public_internal_message("mariadb-dump failed: Access denied for user 'x'@'10.0.0.3'"),
            "mariadb-dump failed"
        );
        assert_eq!(
            public_internal_message("could not parse DATABASE_URL"),
            "could not parse DATABASE_URL"
        );
        // Un libellé qui contient autre chose que du texte simple n'est pas un libellé.
        assert_eq!(public_internal_message("/data/x <y>"), "internal error");
        assert_eq!(public_internal_message(""), "internal error");
    }

    #[test]
    fn conflict_maps_to_409() {
        let resp = AppError::Conflict("certificate already revoked".into()).into_response();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
    }
}
