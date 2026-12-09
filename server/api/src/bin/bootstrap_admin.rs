use argon2::{
    password_hash::{PasswordHasher, SaltString},
    Argon2,
};
use rand::rngs::OsRng;
use sqlx::postgres::PgPoolOptions;
use std::{env, error::Error};
use uuid::Uuid;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let _ = dotenvy::dotenv();
    let mut args = env::args().skip(1);
    let organisation_name = args
        .next()
        .ok_or("usage: bootstrap-admin <organisation-name> <admin-email>")?;
    let email = args
        .next()
        .ok_or("usage: bootstrap-admin <organisation-name> <admin-email>")?;
    if args.next().is_some() || organisation_name.trim().is_empty() || email.trim().is_empty() {
        return Err("usage: bootstrap-admin <organisation-name> <admin-email>".into());
    }

    let password = rpassword::prompt_password("New administrator password (12-128 characters): ")?;
    if !(12..=128).contains(&password.len()) {
        return Err("password must be between 12 and 128 bytes".into());
    }
    let confirmation = rpassword::prompt_password("Confirm administrator password: ")?;
    if password != confirmation {
        return Err("passwords do not match".into());
    }

    let salt = SaltString::generate(&mut OsRng);
    let password_hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|error| std::io::Error::other(error.to_string()))?
        .to_string();
    drop(password);
    drop(confirmation);

    let database_url = env::var("DATABASE_URL")?;
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&database_url)
        .await?;
    sqlx::migrate!("../../migrations").run(&pool).await?;

    let organisation_id = Uuid::new_v4();
    let user_id = Uuid::new_v4();
    let mut transaction = pool.begin().await?;
    sqlx::query("INSERT INTO organisations (id, name) VALUES ($1, $2)")
        .bind(organisation_id)
        .bind(organisation_name.trim())
        .execute(&mut *transaction)
        .await?;
    sqlx::query(
        "INSERT INTO users (id, organisation_id, email, password_hash, status, role)
         VALUES ($1, $2, lower($3), $4, 'active', 'organisation_admin')",
    )
    .bind(user_id)
    .bind(organisation_id)
    .bind(email.trim())
    .bind(password_hash)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;

    println!("Organisation created: {organisation_id}");
    println!("Administrator created: {user_id}");
    println!("Next: start the API, then enrol this account in TOTP MFA before logging in.");
    Ok(())
}
