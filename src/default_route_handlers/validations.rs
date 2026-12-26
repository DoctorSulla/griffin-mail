use crate::AppState;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tracing::{Level, event};
use uuid::Uuid;

static TURNSTILE_CLIENT: LazyLock<reqwest::Client> = LazyLock::new(|| {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("Unable to build Turnstile HTTP client")
});

#[derive(Serialize, Deserialize)]
struct CfValidationRequest {
    secret: String,
    response: String,
    idempotency_key: Uuid,
}

#[derive(Serialize, Deserialize)]
struct CfValidationResponse {
    success: bool,
    #[serde(rename = "error-codes", default)]
    error_codes: Vec<String>,
}

use super::ErrorList;

pub async fn validate_cf_token(
    cf_token: &Option<String>,
    state: Arc<AppState>,
) -> Result<bool, ErrorList> {
    verify_cf_token_with_endpoint(
        cf_token,
        state.config.server.turnstile_secret.as_deref(),
        &state.config.server.turnstile_verify_url,
    )
    .await
}

async fn verify_cf_token_with_endpoint(
    cf_token: &Option<String>,
    turnstile_secret: Option<&str>,
    endpoint: &str,
) -> Result<bool, ErrorList> {
    let Some(token) = cf_token.as_ref().filter(|t| !t.trim().is_empty()) else {
        return Err(ErrorList::InvalidTurnstileToken);
    };

    let Some(secret) = turnstile_secret else {
        event!(Level::WARN, "Turnstile secret is not configured");
        return Err(ErrorList::InvalidTurnstileToken);
    };

    let cf_validation_request = CfValidationRequest {
        secret: secret.to_string(),
        response: token.clone(),
        idempotency_key: Uuid::new_v4(),
    };

    let res: CfValidationResponse = TURNSTILE_CLIENT
        .post(endpoint)
        .json(&cf_validation_request)
        .send()
        .await
        .map_err(|error| {
            event!(Level::WARN, error = ?error, "Turnstile siteverify request failed");
            ErrorList::InvalidTurnstileToken
        })?
        .json()
        .await
        .map_err(|error| {
            event!(Level::WARN, error = ?error, "Failed to parse Turnstile siteverify response");
            ErrorList::InvalidTurnstileToken
        })?;

    if res.success {
        Ok(true)
    } else {
        event!(
            Level::WARN,
            error_codes = ?res.error_codes,
            "Turnstile token rejected by siteverify"
        );
        Err(ErrorList::InvalidTurnstileToken)
    }
}

pub fn validate_email(email: &str) -> Result<bool, ErrorList> {
    if email.contains('@') && email.len() > 3 && email.len() <= 254 {
        return Ok(true);
    }
    Err(ErrorList::InvalidEmail)
}

pub fn validate_password(password: &str) -> Result<bool, ErrorList> {
    if password.len() >= 8 && password.len() < 100 {
        return Ok(true);
    }
    Err(ErrorList::InvalidPassword)
}

pub fn validate_username(username: &str) -> Result<bool, ErrorList> {
    if username.len() >= 3 && username.len() < 100 {
        return Ok(true);
    }
    Err(ErrorList::InvalidUsername)
}

pub async fn is_unique(
    username: &String,
    email: &String,
    state: Arc<AppState>,
) -> Result<bool, ErrorList> {
    event!(
        Level::INFO,
        "Checking if username of {} or email of {} is registered",
        &username,
        &email
    );

    let username = sqlx::query("SELECT 1 FROM users WHERE username=$1")
        .bind(username)
        .fetch_optional(&state.db_connection_pool)
        .await;

    if let Ok(user) = username
        && user.is_some()
    {
        event!(
            Level::INFO,
            "Attempted registration with duplicate username"
        );
        return Err(ErrorList::UsernameAlreadyRegistered);
    }

    let email = sqlx::query("SELECT email FROM users WHERE email=$1")
        .bind(email)
        .fetch_optional(&state.db_connection_pool)
        .await;

    if let Ok(email) = email
        && email.is_some()
    {
        event!(Level::INFO, "Attempted registration with duplicate email");
        return Err(ErrorList::EmailAlreadyRegistered);
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Json, Router, routing::post};
    use std::sync::Mutex;

    async fn spawn_mock_siteverify(
        success: bool,
    ) -> (String, Arc<Mutex<Option<CfValidationRequest>>>) {
        let captured = Arc::new(Mutex::new(None));
        let captured_for_handler = captured.clone();

        let app = Router::new().route(
            "/siteverify",
            post(move |Json(req): Json<CfValidationRequest>| {
                let captured = captured_for_handler.clone();
                async move {
                    *captured.lock().unwrap() = Some(req);
                    Json(CfValidationResponse {
                        success,
                        error_codes: if success {
                            Vec::new()
                        } else {
                            vec!["invalid-input-response".to_string()]
                        },
                    })
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        (format!("http://127.0.0.1:{port}/siteverify"), captured)
    }

    #[test]
    fn password_policy_rejects_empty_passwords() {
        assert!(matches!(
            validate_password(""),
            Err(ErrorList::InvalidPassword)
        ));
    }

    #[tokio::test]
    async fn turnstile_validation_rejects_missing_token() {
        let result = verify_cf_token_with_endpoint(
            &None,
            Some("test-secret"),
            "http://127.0.0.1:1/siteverify",
        )
        .await;

        assert!(matches!(result, Err(ErrorList::InvalidTurnstileToken)));
    }

    #[tokio::test]
    async fn turnstile_validation_rejects_empty_token() {
        let result = verify_cf_token_with_endpoint(
            &Some("   ".to_string()),
            Some("test-secret"),
            "http://127.0.0.1:1/siteverify",
        )
        .await;

        assert!(matches!(result, Err(ErrorList::InvalidTurnstileToken)));
    }

    #[tokio::test]
    async fn turnstile_validation_rejects_missing_secret() {
        let result = verify_cf_token_with_endpoint(
            &Some("test-token".to_string()),
            None,
            "http://127.0.0.1:1/siteverify",
        )
        .await;

        assert!(matches!(result, Err(ErrorList::InvalidTurnstileToken)));
    }

    #[tokio::test]
    async fn turnstile_validation_succeeds_when_siteverify_returns_true() {
        let (endpoint, captured) = spawn_mock_siteverify(true).await;

        let result = verify_cf_token_with_endpoint(
            &Some("valid-token".to_string()),
            Some("test-secret"),
            &endpoint,
        )
        .await;

        assert!(matches!(result, Ok(true)));

        let req = captured
            .lock()
            .unwrap()
            .take()
            .expect("mock siteverify should have received a request");
        assert_eq!(req.secret, "test-secret");
        assert_eq!(req.response, "valid-token");
        assert!(!req.idempotency_key.is_nil());
    }

    #[tokio::test]
    async fn turnstile_validation_rejects_when_siteverify_returns_false() {
        let (endpoint, _captured) = spawn_mock_siteverify(false).await;

        let result = verify_cf_token_with_endpoint(
            &Some("invalid-token".to_string()),
            Some("test-secret"),
            &endpoint,
        )
        .await;

        assert!(matches!(result, Err(ErrorList::InvalidTurnstileToken)));
    }

    #[tokio::test]
    async fn turnstile_validation_rejects_invalid_siteverify_response() {
        let app = Router::new().route("/siteverify", post(|| async { "not json" }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let result = verify_cf_token_with_endpoint(
            &Some("valid-token".to_string()),
            Some("test-secret"),
            &format!("http://127.0.0.1:{port}/siteverify"),
        )
        .await;

        assert!(matches!(result, Err(ErrorList::InvalidTurnstileToken)));
    }
}
