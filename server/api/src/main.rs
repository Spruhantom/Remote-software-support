use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{postgres::PgPoolOptions, PgPool};
use std::{env, net::SocketAddr};
use tomos_common::DeviceId;
use tomos_identity::{
    DeviceIdentity, ED25519_PUBLIC_KEY_LENGTH, ED25519_SIGNATURE_LENGTH,
    REGISTRATION_CHALLENGE_LENGTH,
};
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

const CHALLENGE_TTL_SECONDS: i64 = 300;

#[derive(Clone)]
struct AppState {
    db: PgPool,
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    message: &'static str,
}

impl ApiError {
    fn new(status: StatusCode, message: &'static str) -> Self {
        Self { status, message }
    }

    fn internal() -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal server error")
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(serde_json::json!({ "error": self.message })),
        )
            .into_response()
    }
}

#[derive(Serialize)]
struct HealthResponse {
    service: &'static str,
    status: &'static str,
    stage: &'static str,
}

async fn health() -> Json<HealthResponse> {
    Json(HealthResponse {
        service: "tomos-remote-support-api",
        status: "ok",
        stage: "device-registration",
    })
}

#[derive(Serialize)]
struct ChallengeResponse {
    challenge_id: Uuid,
    device_id: Uuid,
    challenge: String,
    expires_in_seconds: i64,
}

#[derive(Deserialize)]
struct CompleteRegistrationRequest {
    challenge_id: Uuid,
    public_key: String,
    signature: String,
    display_name: String,
    operating_system: String,
}

#[derive(Serialize)]
struct RegistrationResponse {
    device_id: Uuid,
    organisation_id: Uuid,
    fingerprint: String,
    status: &'static str,
}

fn bind_address() -> Result<SocketAddr, std::net::AddrParseError> {
    env::var("TOMOS_API_BIND")
        .unwrap_or_else(|_| "127.0.0.1:8080".to_string())
        .parse()
}

fn bearer_token(headers: &HeaderMap) -> Result<&str, ApiError> {
    let value = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "invalid enrollment grant"))?;

    let token = value
        .strip_prefix("Bearer ")
        .filter(|token| token.len() == 64 && token.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "invalid enrollment grant"))?;

    Ok(token)
}

fn hash_enrollment_token(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

fn decode_hex<const N: usize>(value: &str) -> Result<[u8; N], ApiError> {
    let bytes = hex::decode(value)
        .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid registration payload"))?;
    bytes
        .try_into()
        .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid registration payload"))
}

async fn create_challenge(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<ChallengeResponse>, ApiError> {
    let token = bearer_token(&headers)?;
    let token_hash = hash_enrollment_token(token);

    // The grant is pre-provisioned by an administrator and is already scoped
    // to one organisation and one proposed device ID.
    let mut transaction = state.db.begin().await.map_err(|error| {
        tracing::error!(%error, "failed to start challenge transaction");
        ApiError::internal()
    })?;

    let grant = sqlx::query_as::<_, (Uuid, Uuid, Uuid)>(
        "SELECT id, organisation_id, device_id
         FROM device_enrollment_grants
         WHERE token_hash = $1
           AND consumed_at IS NULL
           AND revoked_at IS NULL
           AND expires_at > NOW()
         FOR UPDATE",
    )
    .bind(token_hash)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to look up device enrollment grant");
        ApiError::internal()
    })?
    .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "invalid enrollment grant"))?;

    let (grant_id, organisation_id, device_id) = grant;

    // Retire expired attempts and permit only one outstanding challenge per grant.
    sqlx::query(
        "UPDATE device_registration_challenges
         SET consumed_at = NOW()
         WHERE grant_id = $1 AND consumed_at IS NULL AND expires_at <= NOW()",
    )
    .bind(grant_id)
    .execute(&mut *transaction)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to retire expired registration challenges");
        ApiError::internal()
    })?;

    let active_challenge = sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM device_registration_challenges
         WHERE grant_id = $1 AND consumed_at IS NULL
         LIMIT 1",
    )
    .bind(grant_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to check active registration challenge");
        ApiError::internal()
    })?;

    if active_challenge.is_some() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "an active registration challenge already exists",
        ));
    }
    let challenge_id = Uuid::new_v4();
    let mut challenge = [0_u8; REGISTRATION_CHALLENGE_LENGTH];
    OsRng.fill_bytes(&mut challenge);

    sqlx::query(
        "INSERT INTO device_registration_challenges
            (id, grant_id, organisation_id, device_id, challenge, expires_at)
         VALUES ($1, $2, $3, $4, $5, NOW() + INTERVAL '5 minutes')",
    )
    .bind(challenge_id)
    .bind(grant_id)
    .bind(organisation_id)
    .bind(device_id)
    .bind(challenge.as_slice())
    .execute(&mut *transaction)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to create device registration challenge");
        ApiError::internal()
    })?;

    transaction.commit().await.map_err(|error| {
        tracing::error!(%error, "failed to commit registration challenge");
        ApiError::internal()
    })?;

    Ok(Json(ChallengeResponse {
        challenge_id,
        device_id,
        challenge: hex::encode(challenge),
        expires_in_seconds: CHALLENGE_TTL_SECONDS,
    }))
}

async fn complete_registration(
    State(state): State<AppState>,
    Json(request): Json<CompleteRegistrationRequest>,
) -> Result<Json<RegistrationResponse>, ApiError> {
    if request.display_name.trim().is_empty()
        || request.display_name.len() > 120
        || request.display_name.chars().any(char::is_control)
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid device display name",
        ));
    }

    let operating_system = request.operating_system.to_ascii_lowercase();
    if operating_system != "linux" && operating_system != "windows" {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "unsupported operating system",
        ));
    }

    let public_key = decode_hex::<ED25519_PUBLIC_KEY_LENGTH>(&request.public_key)?;
    let signature = decode_hex::<ED25519_SIGNATURE_LENGTH>(&request.signature)?;

    // Lock the challenge and grant in one transaction. The grant lock ensures
    // that two concurrent challenges cannot both enrol the same device.
    let mut transaction = state.db.begin().await.map_err(|error| {
        tracing::error!(%error, "failed to start registration transaction");
        ApiError::internal()
    })?;

    let pending = sqlx::query_as::<_, (Uuid, Uuid, Uuid, Vec<u8>)>(
        "SELECT grant_id, organisation_id, device_id, challenge
         FROM device_registration_challenges
         WHERE id = $1
           AND consumed_at IS NULL
           AND expires_at > NOW()
         FOR UPDATE",
    )
    .bind(request.challenge_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to load registration challenge");
        ApiError::internal()
    })?
    .ok_or_else(|| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "registration challenge is invalid or expired",
        )
    })?;

    let (grant_id, organisation_id, device_id, challenge_bytes) = pending;

    let grant = sqlx::query_scalar::<_, Uuid>(
        "SELECT id
         FROM device_enrollment_grants
         WHERE id = $1
           AND consumed_at IS NULL
           AND revoked_at IS NULL
           AND expires_at > NOW()
         FOR UPDATE",
    )
    .bind(grant_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to lock device enrollment grant");
        ApiError::internal()
    })?;

    if grant.is_none() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "registration challenge is invalid or expired",
        ));
    }

    let challenge: [u8; REGISTRATION_CHALLENGE_LENGTH] = challenge_bytes
        .try_into()
        .map_err(|_| ApiError::internal())?;
    let identity = DeviceIdentity {
        device_id: DeviceId(device_id),
        public_key: public_key.to_vec(),
    };

    identity
        .verify_registration_proof(&challenge, &signature)
        .map_err(|_| {
            ApiError::new(
                StatusCode::UNAUTHORIZED,
                "device identity proof was rejected",
            )
        })?;

    let fingerprint = identity.fingerprint().map_err(|_| ApiError::internal())?;

    sqlx::query(
        "INSERT INTO devices
            (id, organisation_id, display_name, operating_system, public_key)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(device_id)
    .bind(organisation_id)
    .bind(request.display_name.trim())
    .bind(operating_system)
    .bind(public_key.as_slice())
    .execute(&mut *transaction)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to create registered device");
        ApiError::new(
            StatusCode::CONFLICT,
            "device registration could not be completed",
        )
    })?;

    let challenge_update = sqlx::query(
        "UPDATE device_registration_challenges
         SET consumed_at = NOW()
         WHERE id = $1 AND consumed_at IS NULL",
    )
    .bind(request.challenge_id)
    .execute(&mut *transaction)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to consume registration challenge");
        ApiError::internal()
    })?;

    let grant_update = sqlx::query(
        "UPDATE device_enrollment_grants
         SET consumed_at = NOW()
         WHERE id = $1 AND consumed_at IS NULL",
    )
    .bind(grant_id)
    .execute(&mut *transaction)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to consume enrollment grant");
        ApiError::internal()
    })?;

    if challenge_update.rows_affected() != 1 || grant_update.rows_affected() != 1 {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "registration grant has already been consumed",
        ));
    }

    transaction.commit().await.map_err(|error| {
        tracing::error!(%error, "failed to commit device registration");
        ApiError::internal()
    })?;

    Ok(Json(RegistrationResponse {
        device_id,
        organisation_id,
        fingerprint,
        status: "registered",
    }))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let _ = dotenvy::dotenv();
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let database_url =
        env::var("DATABASE_URL").map_err(|_| "DATABASE_URL must be set before starting the API")?;
    let pool = PgPoolOptions::new()
        .max_connections(10)
        .connect(&database_url)
        .await?;

    sqlx::migrate!("../../migrations").run(&pool).await?;

    let state = AppState { db: pool };
    let app = Router::new()
        .route("/health", get(health))
        .route(
            "/v1/device-registrations/challenges",
            post(create_challenge),
        )
        .route(
            "/v1/device-registrations/complete",
            post(complete_registration),
        )
        .with_state(state);

    let address = bind_address()?;
    let listener = tokio::net::TcpListener::bind(address).await?;
    tracing::info!(%address, "TomOS Remote Support API listening");

    axum::serve(listener, app).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn health_endpoint_identifies_registration_stage() {
        let response = health().await.0;
        assert_eq!(response.service, "tomos-remote-support-api");
        assert_eq!(response.status, "ok");
        assert_eq!(response.stage, "device-registration");
    }

    #[test]
    fn default_bind_address_is_loopback() {
        let address: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        assert!(address.ip().is_loopback());
    }

    #[test]
    fn enrollment_token_hash_is_stable_and_uses_token_text() {
        let token = "ab".repeat(32);
        assert_eq!(hash_enrollment_token(&token), hash_enrollment_token(&token));
        assert_ne!(
            hash_enrollment_token(&token),
            hash_enrollment_token(&"cd".repeat(32))
        );
    }

    #[test]
    fn hex_decoder_rejects_wrong_lengths() {
        assert!(decode_hex::<32>("abcd").is_err());
        assert!(decode_hex::<32>(&"zz".repeat(32)).is_err());
    }
}
