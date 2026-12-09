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

fn verify_totp(secret: &[u8], supplied: &str) -> bool {
    if supplied.len() != 6 || !supplied.bytes().all(|byte| byte.is_ascii_digit()) {
        return false;
    }
    let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return false;
    };
    [-1_i64, 0, 1].iter().any(|offset| {
        let adjusted = if *offset < 0 {
            now.as_secs().saturating_sub(TOTP_PERIOD_SECONDS)
        } else {
            now.as_secs()
                .saturating_add((*offset as u64) * TOTP_PERIOD_SECONDS)
        };
        totp_code(secret, adjusted)
            .map(|expected| expected.as_bytes().ct_eq(supplied.as_bytes()).unwrap_u8() == 1)
            .unwrap_or(false)
    })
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
) -> Result<Json<AuthResponse>, ApiError> {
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
    if !verify_totp(&secret, &request.code) {
        return Err(ApiError::new(StatusCode::UNAUTHORIZED, "invalid MFA code"));
    }

    sqlx::query(
        "UPDATE users
         SET mfa_secret_encrypted = $2, mfa_enabled_at = NOW()
         WHERE id = $1 AND mfa_enabled_at IS NULL",
    )
    .bind(user_id)
    .bind(encrypted)
    .execute(&mut *transaction)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to enable technician MFA");
        ApiError::internal()
    })?;
    sqlx::query("DELETE FROM user_mfa_enrolments WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *transaction)
        .await
        .map_err(|error| {
            tracing::error!(%error, "failed to clear pending MFA enrolment");
            ApiError::internal()
        })?;
    transaction.commit().await.map_err(|error| {
        tracing::error!(%error, "failed to commit MFA enrolment");
        ApiError::internal()
    })?;

    create_session(&state.db, organisation_id, user_id, role).await
}

async fn login(
    State(state): State<AppState>,
    Json(request): Json<LoginRequest>,
) -> Result<Json<AuthResponse>, ApiError> {
    let Some((user_id, organisation_id, password_hash, role, encrypted_secret, mfa_enabled)) =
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
    if !mfa_enabled {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "MFA setup is required before technician login",
        ));
    }
    let encrypted = encrypted_secret.ok_or_else(ApiError::internal)?;
    let secret = decrypt_mfa_secret(&encrypted)?;
    if !verify_totp(&secret, &request.code) {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "invalid credentials",
        ));
    }

    create_session(&state.db, organisation_id, user_id, role).await
}

async fn authenticate(
    db: &PgPool,
    headers: &HeaderMap,
) -> Result<AuthenticatedTechnician, ApiError> {
    let token = bearer_token(headers)?;
    let record = sqlx::query_as::<_, (Uuid, String)>(
        "SELECT s.organisation_id, u.role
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
        role: record.1,
    })
}

async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<RevocationResponse>, ApiError> {
    let token = bearer_token(&headers)?;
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
    .bind(email)
    .bind(password_hash)
    .bind(role)
    .execute(&state.db)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to create technician account");
        ApiError::new(
            StatusCode::CONFLICT,
            "technician account could not be created",
        )
    })?;
    Ok(StatusCode::CREATED)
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
        .route("/v1/admin/technicians", post(create_technician))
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
        assert!(!verify_totp(b"secret", "12345"));
        assert!(!verify_totp(b"secret", "abcdef"));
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
