mod audit_chain;

use argon2::{
    password_hash::{PasswordHash, PasswordHasher, SaltString},
    Argon2, PasswordVerifier,
};
use axum::{
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use sqlx::{postgres::PgPoolOptions, PgPool};
use std::{
    env,
    net::SocketAddr,
    time::{SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tomos_common::DeviceId;
use tomos_identity::{
    DeviceIdentity, ED25519_PUBLIC_KEY_LENGTH, ED25519_SIGNATURE_LENGTH,
    REGISTRATION_CHALLENGE_LENGTH,
};
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

const CHALLENGE_TTL_SECONDS: i64 = 300;
const TECHNICIAN_SESSION_TTL_SECONDS: i64 = 8 * 60 * 60;
const MFA_ENROLMENT_TTL_SECONDS: i64 = 10 * 60;
const TOTP_PERIOD_SECONDS: u64 = 30;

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
        stage: "technician-authentication",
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

#[derive(Deserialize)]
struct CredentialsRequest {
    organisation_id: Uuid,
    email: String,
    password: String,
}

#[derive(Deserialize)]
struct LoginRequest {
    organisation_id: Uuid,
    email: String,
    password: String,
    code: String,
}

#[derive(Deserialize)]
struct CreateTechnicianRequest {
    email: String,
    password: String,
    role: Option<String>,
}

#[derive(Deserialize)]
struct MfaConfirmRequest {
    organisation_id: Uuid,
    email: String,
    code: String,
}

#[derive(Serialize)]
struct MfaSetupResponse {
    secret: String,
    issuer: &'static str,
    account: String,
    expires_in_seconds: i64,
}

#[derive(Serialize)]
struct AuthResponse {
    access_token: String,
    token_type: &'static str,
    expires_in_seconds: i64,
    organisation_id: Uuid,
    user_id: Uuid,
    role: String,
}

#[derive(Serialize)]
struct MfaConfirmResponse {
    #[serde(flatten)]
    session: AuthResponse,
    recovery_codes: Vec<String>,
}

#[derive(Deserialize)]
struct MfaRecoveryRequest {
    organisation_id: Uuid,
    email: String,
    password: String,
    recovery_code: String,
}

#[derive(Serialize)]
struct AccountStatusResponse {
    updated: bool,
}

#[derive(Deserialize)]
struct CreateGrantRequest {
    device_id: Uuid,
    expires_in_seconds: Option<i64>,
}

#[derive(Serialize)]
struct CreateGrantResponse {
    grant_id: Uuid,
    device_id: Uuid,
    token: String,
    expires_in_seconds: i64,
}

#[derive(Serialize)]
struct RevocationResponse {
    revoked: bool,
}

#[derive(Clone)]
struct AuthenticatedTechnician {
    organisation_id: Uuid,
    user_id: Uuid,
    role: String,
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
        .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "invalid bearer token"))?;

    value
        .strip_prefix("Bearer ")
        .filter(|token| token.len() == 64 && token.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "invalid bearer token"))
}

fn hash_token(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

fn decode_hex<const N: usize>(value: &str) -> Result<[u8; N], ApiError> {
    let bytes = hex::decode(value)
        .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid request payload"))?;
    bytes
        .try_into()
        .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "invalid request payload"))
}

fn mfa_encryption_key() -> Result<[u8; 32], ApiError> {
    let encoded = env::var("TOMOS_MFA_ENCRYPTION_KEY")
        .map_err(|_| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "MFA is not configured"))?;
    decode_hex::<32>(&encoded)
        .map_err(|_| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "MFA is not configured"))
}

fn encrypt_mfa_secret(secret: &[u8]) -> Result<Vec<u8>, ApiError> {
    let key = mfa_encryption_key()?;
    let cipher = ChaCha20Poly1305::new_from_slice(&key).map_err(|_| ApiError::internal())?;
    let mut nonce_bytes = [0_u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), secret)
        .map_err(|_| ApiError::internal())?;
    let mut output = nonce_bytes.to_vec();
    output.extend_from_slice(&ciphertext);
    Ok(output)
}

fn decrypt_mfa_secret(encrypted: &[u8]) -> Result<Vec<u8>, ApiError> {
    if encrypted.len() < 12 + 16 {
        return Err(ApiError::internal());
    }
    let key = mfa_encryption_key()?;
    let cipher = ChaCha20Poly1305::new_from_slice(&key).map_err(|_| ApiError::internal())?;
    cipher
        .decrypt(Nonce::from_slice(&encrypted[..12]), &encrypted[12..])
        .map_err(|_| ApiError::internal())
}

fn totp_code(secret: &[u8], timestamp: u64) -> Result<String, ApiError> {
    let counter = timestamp / TOTP_PERIOD_SECONDS;
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(secret).map_err(|_| ApiError::internal())?;
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let binary = (u32::from(digest[offset] & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    Ok(format!("{:06}", binary % 1_000_000))
}

fn matching_totp_step(secret: &[u8], supplied: &str) -> Option<i64> {
    if supplied.len() != 6 || !supplied.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs() as i64;
    let current_step = now / TOTP_PERIOD_SECONDS as i64;
    (-1_i64..=1).find_map(|offset| {
        let step = current_step + offset;
        let timestamp = (step.max(0) as u64) * TOTP_PERIOD_SECONDS;
        totp_code(secret, timestamp)
            .ok()
            .filter(|expected| expected.as_bytes().ct_eq(supplied.as_bytes()).unwrap_u8() == 1)
            .map(|_| step)
    })
}

async fn consume_totp_step(db: &PgPool, user_id: Uuid, step: i64) -> Result<bool, ApiError> {
    let result = sqlx::query(
        "UPDATE users SET last_totp_step = $2
         WHERE id = $1 AND (last_totp_step IS NULL OR last_totp_step < $2)",
    )
    .bind(user_id)
    .bind(step)
    .execute(db)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to record TOTP time step");
        ApiError::internal()
    })?;
    Ok(result.rows_affected() == 1)
}

async fn write_audit_event(
    db: &PgPool,
    organisation_id: Uuid,
    actor_user_id: Option<Uuid>,
    subject_user_id: Option<Uuid>,
    event_type: &'static str,
    metadata: serde_json::Value,
) -> Result<(), ApiError> {
    let mut transaction = db.begin().await.map_err(|error| {
        tracing::error!(%error, event_type, "failed to begin audit transaction");
        ApiError::internal()
    })?;

    sqlx::query(
        "INSERT INTO security_audit_chain_heads (organisation_id)
         VALUES ($1) ON CONFLICT (organisation_id) DO NOTHING",
    )
    .bind(organisation_id)
    .execute(&mut *transaction)
    .await
    .map_err(|error| {
        tracing::error!(%error, event_type, "failed to initialise audit chain");
        ApiError::internal()
    })?;

    let previous_bytes: Vec<u8> = sqlx::query_scalar(
        "SELECT last_event_hash FROM security_audit_chain_heads
         WHERE organisation_id = $1 FOR UPDATE",
    )
    .bind(organisation_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|error| {
        tracing::error!(%error, event_type, "failed to lock audit chain head");
        ApiError::internal()
    })?;
    let previous_hash: [u8; 32] = previous_bytes.try_into().map_err(|_| {
        tracing::error!(event_type, "audit chain head has an invalid hash length");
        ApiError::internal()
    })?;

    let (event_id, occurred_at): (i64, String) = sqlx::query_as(
        "SELECT nextval(pg_get_serial_sequence('security_audit_events', 'id'))::BIGINT,
                to_char(clock_timestamp() AT TIME ZONE 'UTC',
                        'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')",
    )
    .fetch_one(&mut *transaction)
    .await
    .map_err(|error| {
        tracing::error!(%error, event_type, "failed to allocate audit event identity");
        ApiError::internal()
    })?;

    let payload = audit_chain::AuditEventPayload {
        id: event_id,
        organisation_id,
        actor_user_id,
        subject_user_id,
        event_type: event_type.to_string(),
        metadata: metadata.clone(),
        occurred_at: occurred_at.clone(),
    };
    let event_hash = audit_chain::event_hash(&previous_hash, &payload).map_err(|error| {
        tracing::error!(%error, event_type, "failed to hash audit event");
        ApiError::internal()
    })?;

    sqlx::query(
        "INSERT INTO security_audit_events
            (id, organisation_id, actor_user_id, subject_user_id, event_type,
             metadata, occurred_at, chain_version, previous_hash, event_hash)
         VALUES ($1, $2, $3, $4, $5, $6, $7::timestamptz, 1, $8, $9)",
    )
    .bind(event_id)
    .bind(organisation_id)
    .bind(actor_user_id)
    .bind(subject_user_id)
    .bind(event_type)
    .bind(metadata)
    .bind(&occurred_at)
    .bind(previous_hash.as_slice())
    .bind(event_hash.as_slice())
    .execute(&mut *transaction)
    .await
    .map_err(|error| {
        tracing::error!(%error, event_type, "failed to persist chained audit event");
        ApiError::internal()
    })?;

    sqlx::query(
        "UPDATE security_audit_chain_heads
         SET last_event_id = $2, last_event_hash = $3, updated_at = NOW()
         WHERE organisation_id = $1",
    )
    .bind(organisation_id)
    .bind(event_id)
    .bind(event_hash.as_slice())
    .execute(&mut *transaction)
    .await
    .map_err(|error| {
        tracing::error!(%error, event_type, "failed to advance audit chain head");
        ApiError::internal()
    })?;

    transaction.commit().await.map_err(|error| {
        tracing::error!(%error, event_type, "failed to commit chained audit event");
        ApiError::internal()
    })?;
    Ok(())
}

async fn login_is_locked(
    db: &PgPool,
    organisation_id: Uuid,
    email: &str,
) -> Result<bool, ApiError> {
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(
            SELECT 1 FROM technician_login_limits
            WHERE organisation_id = $1 AND email_key = lower(trim($2))
              AND locked_until > NOW()
        )",
    )
    .bind(organisation_id)
    .bind(email)
    .fetch_one(db)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to check login lockout");
        ApiError::internal()
    })
}

async fn record_login_failure(
    db: &PgPool,
    organisation_id: Uuid,
    email: &str,
) -> Result<(), ApiError> {
    sqlx::query(
        "INSERT INTO technician_login_limits
            (organisation_id, email_key, failure_count, window_started_at, locked_until)
         VALUES ($1, lower(trim($2)), 1, NOW(), NULL)
         ON CONFLICT (organisation_id, email_key) DO UPDATE
         SET failure_count = CASE
                WHEN technician_login_limits.window_started_at < NOW() - INTERVAL '15 minutes'
                THEN 1 ELSE technician_login_limits.failure_count + 1 END,
             window_started_at = CASE
                WHEN technician_login_limits.window_started_at < NOW() - INTERVAL '15 minutes'
                THEN NOW() ELSE technician_login_limits.window_started_at END,
             locked_until = CASE
                WHEN technician_login_limits.window_started_at < NOW() - INTERVAL '15 minutes'
                THEN NULL
                WHEN technician_login_limits.failure_count + 1 >= 5
                THEN NOW() + INTERVAL '15 minutes'
                ELSE technician_login_limits.locked_until END",
    )
    .bind(organisation_id)
    .bind(email)
    .execute(db)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to record login failure");
        ApiError::internal()
    })?;
    Ok(())
}

async fn clear_login_failures(
    db: &PgPool,
    organisation_id: Uuid,
    email: &str,
) -> Result<(), ApiError> {
    sqlx::query(
        "DELETE FROM technician_login_limits
         WHERE organisation_id = $1 AND email_key = lower(trim($2))",
    )
    .bind(organisation_id)
    .bind(email)
    .execute(db)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to clear login failures");
        ApiError::internal()
    })?;
    Ok(())
}

fn verify_password(encoded_hash: &str, password: &str) -> bool {
    PasswordHash::new(encoded_hash)
        .map(|parsed| {
            Argon2::default()
                .verify_password(password.as_bytes(), &parsed)
                .is_ok()
        })
        .unwrap_or(false)
}

async fn find_user_by_email(
    db: &PgPool,
    organisation_id: Uuid,
    email: &str,
) -> Result<Option<(Uuid, Uuid, String, String, Option<Vec<u8>>, bool)>, ApiError> {
    sqlx::query_as(
        "SELECT id, organisation_id, password_hash, role, mfa_secret_encrypted,
                (mfa_enabled_at IS NOT NULL)
         FROM users
         WHERE organisation_id = $1
           AND lower(email) = lower($2)
           AND status = 'active'
         LIMIT 1",
    )
    .bind(organisation_id)
    .bind(email.trim())
    .fetch_optional(db)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to look up technician account");
        ApiError::internal()
    })
}

fn create_random_token() -> String {
    let mut bytes = [0_u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

async fn create_session(
    db: &PgPool,
    organisation_id: Uuid,
    user_id: Uuid,
    role: String,
) -> Result<Json<AuthResponse>, ApiError> {
    let token = create_random_token();
    let session_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO technician_sessions
            (id, organisation_id, user_id, token_hash, expires_at)
         VALUES ($1, $2, $3, $4, NOW() + INTERVAL '8 hours')",
    )
    .bind(session_id)
    .bind(organisation_id)
    .bind(user_id)
    .bind(hash_token(&token))
    .execute(db)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to create technician session");
        ApiError::internal()
    })?;

    Ok(Json(AuthResponse {
        access_token: token,
        token_type: "Bearer",
        expires_in_seconds: TECHNICIAN_SESSION_TTL_SECONDS,
        organisation_id,
        user_id,
        role,
    }))
}

async fn begin_mfa_enrolment(
    State(state): State<AppState>,
    Json(request): Json<CredentialsRequest>,
) -> Result<Json<MfaSetupResponse>, ApiError> {
    let Some((user_id, _organisation_id, password_hash, _role, _old_secret, mfa_enabled)) =
        find_user_by_email(&state.db, request.organisation_id, &request.email).await?
    else {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid credentials",
        ));
    };

    if !verify_password(&password_hash, &request.password) {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid credentials",
        ));
    }
    if mfa_enabled {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "MFA is already enabled",
        ));
    }

    let mut secret_bytes = [0_u8; 20];
    OsRng.fill_bytes(&mut secret_bytes);
    let secret = BASE32_NOPAD.encode(&secret_bytes);
    let encrypted = encrypt_mfa_secret(&secret_bytes)?;
    sqlx::query(
        "INSERT INTO user_mfa_enrolments (user_id, secret_encrypted, expires_at)
         VALUES ($1, $2, NOW() + INTERVAL '10 minutes')
         ON CONFLICT (user_id) DO UPDATE
         SET secret_encrypted = EXCLUDED.secret_encrypted,
             expires_at = EXCLUDED.expires_at,
             created_at = NOW()",
    )
    .bind(user_id)
    .bind(encrypted)
    .execute(&state.db)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to save pending MFA enrolment");
        ApiError::internal()
    })?;

    Ok(Json(MfaSetupResponse {
        secret,
        issuer: "TomOS Remote Support",
        account: request.email.trim().to_string(),
        expires_in_seconds: MFA_ENROLMENT_TTL_SECONDS,
    }))
}

async fn confirm_mfa_enrolment(
    State(state): State<AppState>,
    Json(request): Json<MfaConfirmRequest>,
) -> Result<Json<MfaConfirmResponse>, ApiError> {
    let Some((user_id, organisation_id, _password_hash, role, _secret, mfa_enabled)) =
        find_user_by_email(&state.db, request.organisation_id, &request.email).await?
    else {
        return Err(ApiError::new(StatusCode::UNAUTHORIZED, "invalid MFA code"));
    };
    if mfa_enabled {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "MFA is already enabled",
        ));
    }

    let mut transaction = state.db.begin().await.map_err(|error| {
        tracing::error!(%error, "failed to begin MFA confirmation");
        ApiError::internal()
    })?;
    let encrypted = sqlx::query_scalar::<_, Vec<u8>>(
        "SELECT secret_encrypted FROM user_mfa_enrolments
         WHERE user_id = $1 AND expires_at > NOW() FOR UPDATE",
    )
    .bind(user_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to load pending MFA enrolment");
        ApiError::internal()
    })?
    .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "MFA enrolment expired"))?;

    let secret = decrypt_mfa_secret(&encrypted)?;
    let step = matching_totp_step(&secret, &request.code)
        .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "invalid MFA code"))?;

    let enabled = sqlx::query(
        "UPDATE users
         SET mfa_secret_encrypted = $2, mfa_enabled_at = NOW(), last_totp_step = $3
         WHERE id = $1 AND mfa_enabled_at IS NULL",
    )
    .bind(user_id)
    .bind(encrypted)
    .bind(step)
    .execute(&mut *transaction)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to enable technician MFA");
        ApiError::internal()
    })?;
    if enabled.rows_affected() != 1 {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "MFA enrolment has already been completed",
        ));
    }
    sqlx::query("DELETE FROM user_mfa_enrolments WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *transaction)
        .await
        .map_err(|error| {
            tracing::error!(%error, "failed to clear pending MFA enrolment");
            ApiError::internal()
        })?;
    let recovery_codes = (0..10).map(|_| create_random_token()).collect::<Vec<_>>();
    for code in &recovery_codes {
        sqlx::query(
            "INSERT INTO user_mfa_recovery_codes (user_id, code_hash)
             VALUES ($1, $2)",
        )
        .bind(user_id)
        .bind(hash_token(code))
        .execute(&mut *transaction)
        .await
        .map_err(|error| {
            tracing::error!(%error, "failed to store MFA recovery code");
            ApiError::internal()
        })?;
    }
    transaction.commit().await.map_err(|error| {
        tracing::error!(%error, "failed to commit MFA enrolment");
        ApiError::internal()
    })?;

    let session = create_session(&state.db, organisation_id, user_id, role)
        .await?
        .0;
    write_audit_event(
        &state.db,
        organisation_id,
        Some(user_id),
        Some(user_id),
        "mfa.enrolled",
        serde_json::json!({"recovery_codes_issued": recovery_codes.len()}),
    )
    .await?;
    Ok(Json(MfaConfirmResponse {
        session,
        recovery_codes,
    }))
}

async fn login(
    State(state): State<AppState>,
    Json(request): Json<LoginRequest>,
) -> Result<Json<AuthResponse>, ApiError> {
    if login_is_locked(&state.db, request.organisation_id, &request.email).await? {
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "login temporarily locked",
        ));
    }
    let Some((user_id, organisation_id, password_hash, role, encrypted_secret, mfa_enabled)) =
        find_user_by_email(&state.db, request.organisation_id, &request.email).await?
    else {
        record_login_failure(&state.db, request.organisation_id, &request.email).await?;
        write_audit_event(
            &state.db,
            request.organisation_id,
            None,
            None,
            "auth.login_failed",
            serde_json::json!({"reason": "invalid_credentials"}),
        )
        .await?;
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid credentials",
        ));
    };

    if !verify_password(&password_hash, &request.password) {
        record_login_failure(&state.db, organisation_id, &request.email).await?;
        write_audit_event(
            &state.db,
            organisation_id,
            None,
            Some(user_id),
            "auth.login_failed",
            serde_json::json!({"reason": "invalid_credentials"}),
        )
        .await?;
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid credentials",
        ));
    }
    if !mfa_enabled {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "MFA setup is required before technician login",
        ));
    }
    let encrypted = encrypted_secret.ok_or_else(ApiError::internal)?;
    let secret = decrypt_mfa_secret(&encrypted)?;
    let Some(step) = matching_totp_step(&secret, &request.code) else {
        record_login_failure(&state.db, organisation_id, &request.email).await?;
        write_audit_event(
            &state.db,
            organisation_id,
            None,
            Some(user_id),
            "auth.login_failed",
            serde_json::json!({"reason": "invalid_mfa"}),
        )
        .await?;
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid credentials",
        ));
    };
    if !consume_totp_step(&state.db, user_id, step).await? {
        record_login_failure(&state.db, organisation_id, &request.email).await?;
        write_audit_event(
            &state.db,
            organisation_id,
            None,
            Some(user_id),
            "auth.login_failed",
            serde_json::json!({"reason": "totp_replay"}),
        )
        .await?;
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid credentials",
        ));
    }
    clear_login_failures(&state.db, organisation_id, &request.email).await?;
    let session = create_session(&state.db, organisation_id, user_id, role).await?;
    write_audit_event(
        &state.db,
        organisation_id,
        Some(user_id),
        Some(user_id),
        "auth.login_succeeded",
        serde_json::json!({}),
    )
    .await?;
    Ok(session)
}

async fn recover_mfa_login(
    State(state): State<AppState>,
    Json(request): Json<MfaRecoveryRequest>,
) -> Result<Json<AuthResponse>, ApiError> {
    if login_is_locked(&state.db, request.organisation_id, &request.email).await? {
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "login temporarily locked",
        ));
    }
    let Some((user_id, organisation_id, password_hash, role, _secret, mfa_enabled)) =
        find_user_by_email(&state.db, request.organisation_id, &request.email).await?
    else {
        record_login_failure(&state.db, request.organisation_id, &request.email).await?;
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid recovery credentials",
        ));
    };
    if !verify_password(&password_hash, &request.password) || !mfa_enabled {
        record_login_failure(&state.db, organisation_id, &request.email).await?;
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid recovery credentials",
        ));
    }
    let consumed = sqlx::query(
        "UPDATE user_mfa_recovery_codes SET consumed_at = NOW()
         WHERE user_id = $1 AND code_hash = $2 AND consumed_at IS NULL",
    )
    .bind(user_id)
    .bind(hash_token(&request.recovery_code))
    .execute(&state.db)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to consume MFA recovery code");
        ApiError::internal()
    })?;
    if consumed.rows_affected() != 1 {
        record_login_failure(&state.db, organisation_id, &request.email).await?;
        write_audit_event(
            &state.db,
            organisation_id,
            None,
            Some(user_id),
            "auth.mfa_recovery_failed",
            serde_json::json!({}),
        )
        .await?;
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid recovery credentials",
        ));
    }
    clear_login_failures(&state.db, organisation_id, &request.email).await?;
    let session = create_session(&state.db, organisation_id, user_id, role).await?;
    write_audit_event(
        &state.db,
        organisation_id,
        Some(user_id),
        Some(user_id),
        "auth.mfa_recovered",
        serde_json::json!({"recovery_code_consumed": true}),
    )
    .await?;
    Ok(session)
}

async fn authenticate(
    db: &PgPool,
    headers: &HeaderMap,
) -> Result<AuthenticatedTechnician, ApiError> {
    let token = bearer_token(headers)?;
    let record = sqlx::query_as::<_, (Uuid, Uuid, String)>(
        "SELECT s.organisation_id, s.user_id, u.role
         FROM technician_sessions s
         JOIN users u ON u.id = s.user_id
                    AND u.organisation_id = s.organisation_id
         WHERE s.token_hash = $1
           AND s.revoked_at IS NULL
           AND s.expires_at > NOW()
           AND u.status = 'active'
           AND u.mfa_enabled_at IS NOT NULL",
    )
    .bind(hash_token(token))
    .fetch_optional(db)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to authenticate technician session");
        ApiError::internal()
    })?
    .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "invalid or expired session"))?;

    Ok(AuthenticatedTechnician {
        organisation_id: record.0,
        user_id: record.1,
        role: record.2,
    })
}

async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<RevocationResponse>, ApiError> {
    let token = bearer_token(&headers)?;
    let identity = sqlx::query_as::<_, (Uuid, Uuid)>(
        "SELECT organisation_id, user_id FROM technician_sessions WHERE token_hash = $1",
    )
    .bind(hash_token(token))
    .fetch_optional(&state.db)
    .await
    .map_err(|_| ApiError::internal())?;
    let result = sqlx::query(
        "UPDATE technician_sessions SET revoked_at = NOW()
         WHERE token_hash = $1 AND revoked_at IS NULL",
    )
    .bind(hash_token(token))
    .execute(&state.db)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to revoke technician session");
        ApiError::internal()
    })?;
    if result.rows_affected() == 1 {
        if let Some((organisation_id, user_id)) = identity {
            write_audit_event(
                &state.db,
                organisation_id,
                Some(user_id),
                Some(user_id),
                "auth.logout",
                serde_json::json!({}),
            )
            .await?;
        }
    }
    Ok(Json(RevocationResponse {
        revoked: result.rows_affected() == 1,
    }))
}

async fn create_technician(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<CreateTechnicianRequest>,
) -> Result<StatusCode, ApiError> {
    let administrator = authenticate(&state.db, &headers).await?;
    if administrator.role != "organisation_admin" {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "administrator role required",
        ));
    }
    let email = request.email.trim().to_ascii_lowercase();
    if email.is_empty() || email.len() > 254 || !email.contains('@') {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid email address",
        ));
    }
    if request.password.len() < 12 || request.password.len() > 128 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "password must be between 12 and 128 characters",
        ));
    }
    let role = request.role.unwrap_or_else(|| "technician".to_string());
    if role != "technician" && role != "organisation_admin" {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid technician role",
        ));
    }
    let salt = SaltString::generate(&mut OsRng);
    let password_hash = Argon2::default()
        .hash_password(request.password.as_bytes(), &salt)
        .map_err(|_| ApiError::internal())?
        .to_string();
    sqlx::query(
        "INSERT INTO users (id, organisation_id, email, password_hash, status, role)
         VALUES ($1, $2, $3, $4, 'active', $5)",
    )
    .bind(Uuid::new_v4())
    .bind(administrator.organisation_id)
    .bind(email.clone())
    .bind(password_hash)
    .bind(role.clone())
    .execute(&state.db)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to create technician account");
        ApiError::new(
            StatusCode::CONFLICT,
            "technician account could not be created",
        )
    })?;
    let created_user_id = sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM users WHERE organisation_id = $1 AND lower(email) = lower($2)",
    )
    .bind(administrator.organisation_id)
    .bind(&email)
    .fetch_one(&state.db)
    .await
    .map_err(|_| ApiError::internal())?;
    write_audit_event(
        &state.db,
        administrator.organisation_id,
        Some(administrator.user_id),
        Some(created_user_id),
        "admin.technician_created",
        serde_json::json!({"role": role}),
    )
    .await?;
    Ok(StatusCode::CREATED)
}

async fn disable_technician(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(user_id): Path<Uuid>,
) -> Result<Json<AccountStatusResponse>, ApiError> {
    let administrator = authenticate(&state.db, &headers).await?;
    if administrator.role != "organisation_admin" {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "administrator role required",
        ));
    }
    let mut tx = state.db.begin().await.map_err(|_| ApiError::internal())?;
    let updated = sqlx::query(
        "UPDATE users SET status = 'disabled'
         WHERE id = $1 AND organisation_id = $2 AND status <> 'disabled'",
    )
    .bind(user_id)
    .bind(administrator.organisation_id)
    .execute(&mut *tx)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to disable technician");
        ApiError::internal()
    })?;
    if updated.rows_affected() == 1 {
        sqlx::query(
            "UPDATE technician_sessions SET revoked_at = NOW()
             WHERE user_id = $1 AND organisation_id = $2 AND revoked_at IS NULL",
        )
        .bind(user_id)
        .bind(administrator.organisation_id)
        .execute(&mut *tx)
        .await
        .map_err(|_| ApiError::internal())?;
        sqlx::query("DELETE FROM user_mfa_recovery_codes WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .map_err(|_| ApiError::internal())?;
        sqlx::query("DELETE FROM user_mfa_enrolments WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .map_err(|_| ApiError::internal())?;
        sqlx::query(
            "INSERT INTO security_audit_events
                (organisation_id, actor_user_id, subject_user_id, event_type, metadata)
             VALUES ($1, $2, $3, 'admin.technician_disabled', '{}'::jsonb)",
        )
        .bind(administrator.organisation_id)
        .bind(administrator.user_id)
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(|_| ApiError::internal())?;
    }
    tx.commit().await.map_err(|_| ApiError::internal())?;
    Ok(Json(AccountStatusResponse {
        updated: updated.rows_affected() == 1,
    }))
}

async fn reset_technician_mfa(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(user_id): Path<Uuid>,
) -> Result<Json<AccountStatusResponse>, ApiError> {
    let administrator = authenticate(&state.db, &headers).await?;
    if administrator.role != "organisation_admin" {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "administrator role required",
        ));
    }
    let mut tx = state.db.begin().await.map_err(|_| ApiError::internal())?;
    let updated = sqlx::query(
        "UPDATE users SET mfa_secret_encrypted = NULL, mfa_enabled_at = NULL,
                          last_totp_step = NULL
         WHERE id = $1 AND organisation_id = $2 AND status = 'active'
           AND mfa_enabled_at IS NOT NULL",
    )
    .bind(user_id)
    .bind(administrator.organisation_id)
    .execute(&mut *tx)
    .await
    .map_err(|_| ApiError::internal())?;
    if updated.rows_affected() == 1 {
        sqlx::query(
            "UPDATE technician_sessions SET revoked_at = NOW()
             WHERE user_id = $1 AND organisation_id = $2 AND revoked_at IS NULL",
        )
        .bind(user_id)
        .bind(administrator.organisation_id)
        .execute(&mut *tx)
        .await
        .map_err(|_| ApiError::internal())?;
        sqlx::query("DELETE FROM user_mfa_recovery_codes WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .map_err(|_| ApiError::internal())?;
        sqlx::query("DELETE FROM user_mfa_enrolments WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .map_err(|_| ApiError::internal())?;
        sqlx::query(
            "INSERT INTO security_audit_events
                (organisation_id, actor_user_id, subject_user_id, event_type, metadata)
             VALUES ($1, $2, $3, 'admin.technician_mfa_reset', '{}'::jsonb)",
        )
        .bind(administrator.organisation_id)
        .bind(administrator.user_id)
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(|_| ApiError::internal())?;
    }
    tx.commit().await.map_err(|_| ApiError::internal())?;
    Ok(Json(AccountStatusResponse {
        updated: updated.rows_affected() == 1,
    }))
}

async fn create_enrollment_grant(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<CreateGrantRequest>,
) -> Result<Json<CreateGrantResponse>, ApiError> {
    let technician = authenticate(&state.db, &headers).await?;
    if technician.role != "organisation_admin" {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "administrator role required",
        ));
    }

    let ttl = request.expires_in_seconds.unwrap_or(1800);
    if !(60..=86_400).contains(&ttl) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "grant expiry must be 60 to 86400 seconds",
        ));
    }

    let already_registered = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(
            SELECT 1 FROM devices
            WHERE organisation_id = $1 AND id = $2
        )",
    )
    .bind(technician.organisation_id)
    .bind(request.device_id)
    .fetch_one(&state.db)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to check device identifier");
        ApiError::internal()
    })?;
    if already_registered {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "device is already registered",
        ));
    }

    let token = create_random_token();
    let grant_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO device_enrollment_grants
            (id, organisation_id, device_id, token_hash, expires_at)
         VALUES ($1, $2, $3, $4, NOW() + ($5 * INTERVAL '1 second'))",
    )
    .bind(grant_id)
    .bind(technician.organisation_id)
    .bind(request.device_id)
    .bind(hash_token(&token))
    .bind(ttl)
    .execute(&state.db)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to create device enrollment grant");
        ApiError::internal()
    })?;
    write_audit_event(
        &state.db,
        technician.organisation_id,
        Some(technician.user_id),
        None,
        "admin.enrollment_grant_created",
        serde_json::json!({"grant_id": grant_id, "device_id": request.device_id}),
    )
    .await?;

    Ok(Json(CreateGrantResponse {
        grant_id,
        device_id: request.device_id,
        token,
        expires_in_seconds: ttl,
    }))
}

async fn revoke_enrollment_grant(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(grant_id): Path<Uuid>,
) -> Result<Json<RevocationResponse>, ApiError> {
    let technician = authenticate(&state.db, &headers).await?;
    if technician.role != "organisation_admin" {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "administrator role required",
        ));
    }

    let result = sqlx::query(
        "UPDATE device_enrollment_grants
         SET revoked_at = NOW()
         WHERE id = $1 AND organisation_id = $2
           AND consumed_at IS NULL AND revoked_at IS NULL",
    )
    .bind(grant_id)
    .bind(technician.organisation_id)
    .execute(&state.db)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to revoke device enrollment grant");
        ApiError::internal()
    })?;

    if result.rows_affected() == 1 {
        write_audit_event(
            &state.db,
            technician.organisation_id,
            Some(technician.user_id),
            None,
            "admin.enrollment_grant_revoked",
            serde_json::json!({"grant_id": grant_id}),
        )
        .await?;
    }
    Ok(Json(RevocationResponse {
        revoked: result.rows_affected() == 1,
    }))
}

async fn create_challenge(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<ChallengeResponse>, ApiError> {
    let token = bearer_token(&headers)?;
    let token_hash = hash_token(token);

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
         WHERE grant_id = $1 AND consumed_at IS NULL LIMIT 1",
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

    let mut transaction = state.db.begin().await.map_err(|error| {
        tracing::error!(%error, "failed to start registration transaction");
        ApiError::internal()
    })?;
    let pending = sqlx::query_as::<_, (Uuid, Uuid, Uuid, Vec<u8>)>(
        "SELECT grant_id, organisation_id, device_id, challenge
         FROM device_registration_challenges
         WHERE id = $1 AND consumed_at IS NULL AND expires_at > NOW()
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
        "SELECT id FROM device_enrollment_grants
         WHERE id = $1 AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at > NOW()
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
        "UPDATE device_registration_challenges SET consumed_at = NOW()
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
        "UPDATE device_enrollment_grants SET consumed_at = NOW()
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

    if mfa_encryption_key().is_err() {
        return Err(
            "TOMOS_MFA_ENCRYPTION_KEY must be set to 64 valid hexadecimal characters".into(),
        );
    }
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
        .route("/v1/auth/mfa/enrol", post(begin_mfa_enrolment))
        .route("/v1/auth/mfa/confirm", post(confirm_mfa_enrolment))
        .route("/v1/auth/login", post(login))
        .route("/v1/auth/mfa/recover", post(recover_mfa_login))
        .route("/v1/admin/technicians", post(create_technician))
        .route(
            "/v1/admin/technicians/:user_id/disable",
            post(disable_technician),
        )
        .route(
            "/v1/admin/technicians/:user_id/mfa-reset",
            post(reset_technician_mfa),
        )
        .route("/v1/auth/logout", post(logout))
        .route("/v1/admin/enrollment-grants", post(create_enrollment_grant))
        .route(
            "/v1/admin/enrollment-grants/:grant_id",
            axum::routing::delete(revoke_enrollment_grant),
        )
        .route(
            "/v1/device-registrations/challenges",
            post(create_challenge),
        )
        .route(
            "/v1/device-registrations/complete",
            post(complete_registration),
        )
        .layer(DefaultBodyLimit::max(16 * 1024))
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
    async fn health_endpoint_identifies_authentication_stage() {
        let response = health().await.0;
        assert_eq!(response.service, "tomos-remote-support-api");
        assert_eq!(response.status, "ok");
        assert_eq!(response.stage, "technician-authentication");
    }

    #[test]
    fn token_hash_is_stable_and_distinguishes_tokens() {
        let token = "ab".repeat(32);
        assert_eq!(hash_token(&token), hash_token(&token));
        assert_ne!(hash_token(&token), hash_token(&"cd".repeat(32)));
    }

    #[test]
    fn totp_matches_rfc_6238_sha1_test_vector() {
        let secret = b"12345678901234567890";
        assert_eq!(totp_code(secret, 59).unwrap(), "287082");
    }

    #[test]
    fn totp_rejects_malformed_codes() {
        assert_eq!(matching_totp_step(b"secret", "12345"), None);
        assert_eq!(matching_totp_step(b"secret", "abcdef"), None);
    }

    #[test]
    fn hex_decoder_rejects_wrong_lengths() {
        assert!(decode_hex::<32>("abcd").is_err());
        assert!(decode_hex::<32>(&"zz".repeat(32)).is_err());
    }

    #[test]
    fn encrypted_mfa_secret_requires_nonce_and_tag() {
        assert!(decrypt_mfa_secret(&[0; 20]).is_err());
    }
}
