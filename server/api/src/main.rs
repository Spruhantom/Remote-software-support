use axum::{routing::get, Json, Router};
use serde_json::{json, Value};
use std::{env, net::SocketAddr};
use tracing_subscriber::EnvFilter;

async fn health() -> Json<Value> {
    Json(json!({
        "service": "tomos-remote-support-api",
        "status": "ok",
        "stage": "foundation"
    }))
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let app = Router::new().route("/health", get(health));
    let address: SocketAddr = env::var("TOMOS_API_BIND")
        .unwrap_or_else(|_| "127.0.0.1:8080".to_string())
        .parse()
        .expect("TOMOS_API_BIND must be a valid socket address");

    let listener = tokio::net::TcpListener::bind(address)
        .await
        .expect("failed to bind API listener");
    tracing::info!(%address, "TomOS Remote Support API listening");

    axum::serve(listener, app).await.expect("API server failed");
}
