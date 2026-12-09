use sqlx::{postgres::PgPoolOptions, PgPool};
use std::env;
use uuid::Uuid;

async fn test_pool() -> Option<PgPool> {
    let Ok(url) = env::var("TEST_DATABASE_URL") else {
        return None;
    };
    let pool = PgPoolOptions::new()
        .max_connections(3)
        .connect(&url)
        .await
        .expect("TEST_DATABASE_URL should connect to PostgreSQL");
    sqlx::migrate!("../../migrations")
        .run(&pool)
        .await
        .expect("all database migrations should apply");
    Some(pool)
}

#[tokio::test]
async fn enrollment_grants_are_tenant_scoped_and_single_use() {
    let Some(pool) = test_pool().await else {
        eprintln!("TEST_DATABASE_URL not configured; skipping PostgreSQL integration test");
        return;
    };

    let organisation_a = Uuid::new_v4();
    let organisation_b = Uuid::new_v4();
    let device_id = Uuid::new_v4();
    let grant_id = Uuid::new_v4();
    let token_hash = vec![7_u8; 32];

    sqlx::query(
        "INSERT INTO organisations (id, name) VALUES ($1, 'Integration A'), ($2, 'Integration B')",
    )
    .bind(organisation_a)
    .bind(organisation_b)
    .execute(&pool)
    .await
    .expect("organisations should be inserted");

    sqlx::query(
        "INSERT INTO device_enrollment_grants
            (id, organisation_id, device_id, token_hash, expires_at)
         VALUES ($1, $2, $3, $4, NOW() + INTERVAL '10 minutes')",
    )
    .bind(grant_id)
    .bind(organisation_a)
    .bind(device_id)
    .bind(token_hash.clone())
    .execute(&pool)
    .await
    .expect("grant should be inserted");

    let cross_tenant_lookup = sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM device_enrollment_grants
         WHERE id = $1 AND organisation_id = $2",
    )
    .bind(grant_id)
    .bind(organisation_b)
    .fetch_optional(&pool)
    .await
    .expect("cross-tenant query should execute");
    assert!(cross_tenant_lookup.is_none());

    let cross_tenant_revoke = sqlx::query(
        "UPDATE device_enrollment_grants SET revoked_at = NOW()
         WHERE id = $1 AND organisation_id = $2 AND consumed_at IS NULL",
    )
    .bind(grant_id)
    .bind(organisation_b)
    .execute(&pool)
    .await
    .expect("cross-tenant revoke should execute");
    assert_eq!(cross_tenant_revoke.rows_affected(), 0);

    let consume = sqlx::query(
        "UPDATE device_enrollment_grants SET consumed_at = NOW()
         WHERE id = $1 AND organisation_id = $2 AND consumed_at IS NULL",
    )
    .bind(grant_id)
    .bind(organisation_a)
    .execute(&pool)
    .await
    .expect("first grant consumption should execute");
    assert_eq!(consume.rows_affected(), 1);

    let replay = sqlx::query(
        "UPDATE device_enrollment_grants SET consumed_at = NOW()
         WHERE id = $1 AND organisation_id = $2 AND consumed_at IS NULL",
    )
    .bind(grant_id)
    .bind(organisation_a)
    .execute(&pool)
    .await
    .expect("replay attempt should execute");
    assert_eq!(replay.rows_affected(), 0);

    sqlx::query("DELETE FROM device_enrollment_grants WHERE id = $1")
        .bind(grant_id)
        .execute(&pool)
        .await
        .expect("test grant should be removed");

    sqlx::query("DELETE FROM organisations WHERE id IN ($1, $2)")
        .bind(organisation_a)
        .bind(organisation_b)
        .execute(&pool)
        .await
        .expect("test organisations should be removed");
}

#[tokio::test]
async fn authentication_controls_enforce_lockout_replay_recovery_and_audit_integrity() {
    let Some(pool) = test_pool().await else {
        eprintln!("TEST_DATABASE_URL not configured; skipping PostgreSQL integration test");
        return;
    };

    let organisation_id = Uuid::new_v4();
    let user_id = Uuid::new_v4();
    let email = format!("security-{}@example.test", Uuid::new_v4());
    sqlx::query("INSERT INTO organisations (id, name) VALUES ($1, 'Security integration')")
        .bind(organisation_id)
        .execute(&pool)
        .await
        .expect("organisation inserted");
    sqlx::query(
        "INSERT INTO users (id, organisation_id, email, password_hash, status, role)
         VALUES ($1, $2, $3, 'test-hash', 'active', 'organisation_admin')",
    )
    .bind(user_id)
    .bind(organisation_id)
    .bind(&email)
    .execute(&pool)
    .await
    .expect("user inserted");

    // Five failures within the same rolling window must produce a temporary lock.
    for _ in 0..5 {
        sqlx::query(
            "INSERT INTO technician_login_limits
                (organisation_id, email_key, failure_count, window_started_at)
             VALUES ($1, lower($2), 1, NOW())
             ON CONFLICT (organisation_id, email_key) DO UPDATE
             SET failure_count = technician_login_limits.failure_count + 1,
                 locked_until = CASE
                    WHEN technician_login_limits.failure_count + 1 >= 5
                    THEN NOW() + INTERVAL '15 minutes'
                    ELSE technician_login_limits.locked_until END",
        )
        .bind(organisation_id)
        .bind(&email)
        .execute(&pool)
        .await
        .expect("failed login should be counted");
    }
    let locked: bool = sqlx::query_scalar(
        "SELECT locked_until > NOW() FROM technician_login_limits
         WHERE organisation_id = $1 AND email_key = lower($2)",
    )
    .bind(organisation_id)
    .bind(&email)
    .fetch_one(&pool)
    .await
    .expect("lock state read");
    assert!(locked, "fifth failed attempt should lock the account");

    // A TOTP time step can be consumed only once, even when requests race.
    let first = sqlx::query(
        "UPDATE users SET last_totp_step = 123456
         WHERE id = $1 AND (last_totp_step IS NULL OR last_totp_step < 123456)",
    )
    .bind(user_id)
    .execute(&pool)
    .await
    .expect("first TOTP step consumed");
    let replay = sqlx::query(
        "UPDATE users SET last_totp_step = 123456
         WHERE id = $1 AND (last_totp_step IS NULL OR last_totp_step < 123456)",
    )
    .bind(user_id)
    .execute(&pool)
    .await
    .expect("replayed TOTP step checked");
    assert_eq!(first.rows_affected(), 1);
    assert_eq!(replay.rows_affected(), 0);

    // Recovery codes are one-time, hash-only records.
    let recovery_hash = vec![0x5a_u8; 32];
    sqlx::query("INSERT INTO user_mfa_recovery_codes (user_id, code_hash) VALUES ($1, $2)")
        .bind(user_id)
        .bind(&recovery_hash)
        .execute(&pool)
        .await
        .expect("recovery code inserted");
    let consumed = sqlx::query(
        "UPDATE user_mfa_recovery_codes SET consumed_at = NOW()
         WHERE user_id = $1 AND code_hash = $2 AND consumed_at IS NULL",
    )
    .bind(user_id)
    .bind(&recovery_hash)
    .execute(&pool)
    .await
    .expect("recovery code consumed");
    let replayed = sqlx::query(
        "UPDATE user_mfa_recovery_codes SET consumed_at = NOW()
         WHERE user_id = $1 AND code_hash = $2 AND consumed_at IS NULL",
    )
    .bind(user_id)
    .bind(&recovery_hash)
    .execute(&pool)
    .await
    .expect("recovery replay rejected");
    assert_eq!(consumed.rows_affected(), 1);
    assert_eq!(replayed.rows_affected(), 0);

    // Audit records require a valid chain link and reject mutation/truncation.
    sqlx::query(
        "INSERT INTO security_audit_chain_heads (organisation_id)
         VALUES ($1) ON CONFLICT (organisation_id) DO NOTHING",
    )
    .bind(organisation_id)
    .execute(&pool)
    .await
    .expect("audit chain head inserted");
    let audit_id: i64 = sqlx::query_scalar(
        "INSERT INTO security_audit_events
            (organisation_id, actor_user_id, subject_user_id, event_type, metadata,
             chain_version, previous_hash, event_hash)
         VALUES ($1, $2, $2, 'test.security_event', '{}'::jsonb,
                 1, decode(repeat('00', 32), 'hex'), decode(repeat('77', 32), 'hex'))
         RETURNING id",
    )
    .bind(organisation_id)
    .bind(user_id)
    .fetch_one(&pool)
    .await
    .expect("audit event inserted");
    assert!(
        sqlx::query("UPDATE security_audit_events SET event_type = 'tampered' WHERE id = $1")
            .bind(audit_id)
            .execute(&pool)
            .await
            .is_err()
    );
    assert!(
        sqlx::query("DELETE FROM security_audit_events WHERE id = $1")
            .bind(audit_id)
            .execute(&pool)
            .await
            .is_err()
    );

    assert!(
        sqlx::query("TRUNCATE security_audit_events")
            .execute(&pool)
            .await
            .is_err(),
        "audit events must reject TRUNCATE"
    );

    let anchor_id = Uuid::new_v4();
    let hash = vec![0x44_u8; 32];
    let signature = vec![0x55_u8; 64];
    let public_key = vec![0x66_u8; 32];
    sqlx::query(
        "INSERT INTO security_audit_anchors
            (anchor_id, organisation_id, first_event_id, last_event_id, event_count,
             last_event_hash, checkpoint_hash, signature, signing_public_key,
             signing_key_id, checkpoint_payload)
         VALUES ($1, $2, $3, $3, 1, $4, $4, $5, $6, 'integration-test', '{}'::jsonb)",
    )
    .bind(anchor_id)
    .bind(organisation_id)
    .bind(audit_id)
    .bind(&hash)
    .bind(&signature)
    .bind(&public_key)
    .execute(&pool)
    .await
    .expect("signed checkpoint fixture inserted");
    assert!(
        sqlx::query("UPDATE security_audit_anchors SET signing_key_id = 'tampered' WHERE anchor_id = $1")
            .bind(anchor_id)
            .execute(&pool)
            .await
            .is_err()
    );
    assert!(
        sqlx::query("DELETE FROM security_audit_anchors WHERE anchor_id = $1")
            .bind(anchor_id)
            .execute(&pool)
            .await
            .is_err()
    );

    let export_id: i64 = sqlx::query_scalar(
        "INSERT INTO security_audit_anchor_exports
            (anchor_id, external_uri, external_version_id, object_sha256)
         VALUES ($1, 's3://audit-test/anchor.json', 'version-1', $2)
         RETURNING id",
    )
    .bind(anchor_id)
    .bind(&hash)
    .fetch_one(&pool)
    .await
    .expect("external export receipt inserted");
    assert!(
        sqlx::query("UPDATE security_audit_anchor_exports SET external_uri = 'tampered' WHERE id = $1")
            .bind(export_id)
            .execute(&pool)
            .await
            .is_err()
    );
    assert!(
        sqlx::query("DELETE FROM security_audit_anchor_exports WHERE id = $1")
            .bind(export_id)
            .execute(&pool)
            .await
            .is_err()
    );
    assert!(
        sqlx::query("TRUNCATE security_audit_anchor_exports")
            .execute(&pool)
            .await
            .is_err(),
        "external export receipts must reject TRUNCATE"
    );

    // Disabling an account and revoking its sessions makes its bearer session unusable.
    let token_hash = vec![0x33_u8; 32];
    sqlx::query(
        "INSERT INTO technician_sessions (id, organisation_id, user_id, token_hash, expires_at)
         VALUES ($1, $2, $3, $4, NOW() + INTERVAL '1 hour')",
    )
    .bind(Uuid::new_v4())
    .bind(organisation_id)
    .bind(user_id)
    .bind(&token_hash)
    .execute(&pool)
    .await
    .expect("session inserted");
    sqlx::query("UPDATE users SET status = 'disabled' WHERE id = $1")
        .bind(user_id)
        .execute(&pool)
        .await
        .expect("account disabled");
    sqlx::query(
        "UPDATE technician_sessions SET revoked_at = NOW()
         WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(user_id)
    .execute(&pool)
    .await
    .expect("sessions revoked");
    let active: bool = sqlx::query_scalar(
        "SELECT EXISTS(
            SELECT 1 FROM technician_sessions s JOIN users u
              ON u.id = s.user_id AND u.organisation_id = s.organisation_id
            WHERE s.user_id = $1 AND s.revoked_at IS NULL
              AND s.expires_at > NOW() AND u.status = 'active'
        )",
    )
    .bind(user_id)
    .fetch_one(&pool)
    .await
    .expect("session status queried");
    assert!(!active);

    // The audit trigger intentionally prevents fixture deletion; CI uses an ephemeral database.
}
