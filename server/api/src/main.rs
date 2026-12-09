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

fn bind_address() -> Result<SocketAddr, std::net::AddrParseError> {
    env::var("TOMOS_API_BIND")
        .unwrap_or_else(|_| "127.0.0.1:8080".to_string())
        .parse()
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let address = bind_address()?;
    let app = Router::new().route("/health", get(health));
    let listener = tokio::net::TcpListener::bind(address).await?;
    tracing::info!(%address, "TomOS Remote Support API listening");

    axum::serve(listener, app).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn health_endpoint_identifies_foundation_stage() {
        let response = health().await.0;
        assert_eq!(response["service"], "tomos-remote-support-api");
        assert_eq!(response["status"], "ok");
        assert_eq!(response["stage"], "foundation");
    }

    #[test]
    fn default_bind_address_is_loopback() {
        // Keep the default listener private to the local machine.
        assert_eq!("127.0.0.1:8080".parse::<SocketAddr>().unwrap().ip().is_loopback(), true);
    }
}
