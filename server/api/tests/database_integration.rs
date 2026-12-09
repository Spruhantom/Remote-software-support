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

    sqlx::query("INSERT INTO organisations (id, name) VALUES ($1, 'Integration A'), ($2, 'Integration B')")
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
