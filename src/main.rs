use axum::{
    body::Body,
    extract::State,
    http::{HeaderMap, Method, StatusCode, Uri},
    response::{Html, IntoResponse, Json},
    routing::{any, get, post},
    Router,
};
use serde::{Deserialize, Serialize};
use std::{env, net::SocketAddr, sync::Arc};
use tokio::net::TcpListener;

#[derive(Clone)]
struct AppState {
    upstream_url: String,
    mock_upstream: bool,
    client: reqwest::Client,
}

#[derive(Debug, Clone, Deserialize)]
struct PolicyConfig {
    #[serde(default = "default_true")]
    block_public_acl: bool,
    #[serde(default = "default_true")]
    require_auth_on_delete: bool,
    #[serde(default = "default_true")]
    block_ransomware_ext: bool,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            block_public_acl: true,
            require_auth_on_delete: true,
            block_ransomware_ext: true,
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
struct SandboxRequest {
    scenario: String, // "public_acl" | "no_auth_delete" | "auth_delete" | "ransomware_put"
    #[serde(default)]
    policy: PolicyConfig,
}

#[derive(Serialize)]
struct AuditEvent {
    event: &'static str,
    scenario: String,
    method: String,
    path: String,
    decision: &'static str,
    status: u16,
    rule: &'static str,
    detail: String,
}

async fn ui_handler() -> Html<&'static str> {
    Html(include_str!("../ui/index.html"))
}

async fn healthz() -> &'static str {
    "ok"
}

fn evaluate_policy(
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    policy: &PolicyConfig,
) -> Result<(), (&'static str, String)> {
    if policy.block_public_acl {
        if let Some(acl) = headers.get("x-amz-acl").and_then(|v| v.to_str().ok()) {
            if acl.to_ascii_lowercase().contains("public") {
                return Err((
                    "block_public_acl",
                    format!("x-amz-acl '{}' is not allowed by policy", acl),
                ));
            }
        }
    }

    if policy.require_auth_on_delete && *method == Method::DELETE {
        let has_auth = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);
        if !has_auth {
            return Err((
                "require_auth_on_delete",
                "DELETE requests require a non-empty Authorization header".to_string(),
            ));
        }
    }

    if policy.block_ransomware_ext && *method == Method::PUT {
        let lower = path.to_ascii_lowercase();
        for ext in [".lockbit", ".encrypted", ".akira", ".blackcat"] {
            if lower.ends_with(ext) {
                return Err((
                    "block_ransomware_ext",
                    format!("PUT blocked for suspicious extension '{}'", ext),
                ));
            }
        }
    }

    Ok(())
}

async fn sandbox_run(
    State(state): State<Arc<AppState>>,
    Json(payload): Json<SandboxRequest>,
) -> impl IntoResponse {
    let mut headers = HeaderMap::new();
    let (method, path) = match payload.scenario.as_str() {
        "public_acl" => {
            headers.insert("x-amz-acl", "public-read".parse().unwrap());
            (Method::PUT, "/prod-assets/report.pdf")
        }
        "no_auth_delete" => (Method::DELETE, "/prod-assets/backups/db.dump"),
        "auth_delete" => {
            headers.insert("authorization", "Bearer demo-token".parse().unwrap());
            (Method::DELETE, "/prod-assets/tmp/old.log")
        }
        "ransomware_put" => (Method::PUT, "/prod-assets/finance.xlsx.lockbit"),
        _ => (Method::GET, "/prod-assets/health.txt"),
    };

    if let Err((rule, detail)) = evaluate_policy(&method, path, &headers, &payload.policy) {
        let audit = AuditEvent {
            event: "policy_denied",
            scenario: payload.scenario,
            method: method.to_string(),
            path: path.to_string(),
            decision: "deny",
            status: StatusCode::FORBIDDEN.as_u16(),
            rule,
            detail,
        };
        tracing::warn!(audit = ?serde_json::to_string(&audit).unwrap_or_default());
        return (StatusCode::FORBIDDEN, Json(audit));
    }

    if state.mock_upstream {
        let audit = AuditEvent {
            event: "s3_request_forwarded",
            scenario: payload.scenario,
            method: method.to_string(),
            path: path.to_string(),
            decision: "allow_mock",
            status: StatusCode::OK.as_u16(),
            rule: "allow",
            detail: "Allowed by active policy (mock upstream mode)".to_string(),
        };
        tracing::info!(audit = ?serde_json::to_string(&audit).unwrap_or_default());
        return (StatusCode::OK, Json(audit));
    }

    let target = format!(
        "{}{}",
        state.upstream_url.trim_end_matches('/'),
        path
    );
    match state
        .client
        .request(method.clone(), target)
        .headers(headers)
        .send()
        .await
    {
        Ok(resp) => {
            let status = resp.status().as_u16();
            let audit = AuditEvent {
                event: "s3_request_forwarded",
                scenario: payload.scenario,
                method: method.to_string(),
                path: path.to_string(),
                decision: "allow",
                status,
                rule: "allow",
                detail: "Forwarded to upstream S3 endpoint".to_string(),
            };
            (
                StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY),
                Json(audit),
            )
        }
        Err(_) => {
            let audit = AuditEvent {
                event: "upstream_error",
                scenario: payload.scenario,
                method: method.to_string(),
                path: path.to_string(),
                decision: "error",
                status: StatusCode::BAD_GATEWAY.as_u16(),
                rule: "upstream_unreachable",
                detail: format!("Could not reach {}", state.upstream_url),
            };
            (StatusCode::BAD_GATEWAY, Json(audit))
        }
    }
}

async fn proxy_handler(
    State(state): State<Arc<AppState>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> impl IntoResponse {
    let path = uri.path();
    let default_policy = PolicyConfig {
        block_public_acl: true,
        require_auth_on_delete: true,
        block_ransomware_ext: true,
    };

    if let Err((rule, detail)) = evaluate_policy(&method, path, &headers, &default_policy) {
        let audit = AuditEvent {
            event: "policy_denied",
            scenario: "proxy".to_string(),
            method: method.to_string(),
            path: path.to_string(),
            decision: "deny",
            status: StatusCode::FORBIDDEN.as_u16(),
            rule,
            detail,
        };
        tracing::warn!(audit = ?serde_json::to_string(&audit).unwrap_or_default());
        return (StatusCode::FORBIDDEN, Json(audit)).into_response();
    }

    if state.mock_upstream {
        let audit = AuditEvent {
            event: "s3_request_forwarded",
            scenario: "proxy".to_string(),
            method: method.to_string(),
            path: path.to_string(),
            decision: "allow_mock",
            status: StatusCode::OK.as_u16(),
            rule: "allow",
            detail: "Allowed by BlobBastion policy (mock upstream mode)".to_string(),
        };
        return (StatusCode::OK, Json(audit)).into_response();
    }

    let query = uri.query().map(|q| format!("?{}", q)).unwrap_or_default();
    let target = format!("{}{}{}", state.upstream_url.trim_end_matches('/'), path, query);

    let req_bytes = match axum::body::to_bytes(body, 10 * 1024 * 1024).await {
        Ok(b) => b,
        Err(_) => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(serde_json::json!({"error": "request body too large"})),
            )
                .into_response();
        }
    };

    match state
        .client
        .request(method, target)
        .headers(headers)
        .body(req_bytes)
        .send()
        .await
    {
        Ok(resp) => {
            let status = StatusCode::from_u16(resp.status().as_u16())
                .unwrap_or(StatusCode::BAD_GATEWAY);
            let stream = resp.bytes_stream();
            (status, Body::from_stream(stream)).into_response()
        }
        Err(_) => (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({
                "error": "upstream S3 request failed",
                "upstream": state.upstream_url
            })),
        )
            .into_response(),
    }
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter("info")
        .init();

    let port: u16 = env::var("PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(8088);
    let upstream_url =
        env::var("UPSTREAM_URL").unwrap_or_else(|_| "http://127.0.0.1:9000".to_string());
    let mock_upstream = env::var("MOCK_UPSTREAM")
        .map(|v| v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let state = Arc::new(AppState {
        upstream_url: upstream_url.clone(),
        mock_upstream,
        client: reqwest::Client::new(),
    });

    let app = Router::new()
        .route("/", get(ui_handler))
        .route("/ui", get(ui_handler))
        .route("/healthz", get(healthz))
        .route("/sandbox/run", post(sandbox_run))
        .route("/{*path}", any(proxy_handler))
        .with_state(state);

    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    tracing::info!(
        event = "blobbastion_started",
        listen_addr = %addr,
        upstream = %upstream_url,
        mock_upstream = mock_upstream,
        version = "0.2.0",
        "BlobBastion S3 reverse proxy & Type 3 sandbox listening"
    );

    let listener = TcpListener::bind(addr).await.expect("failed to bind port");
    axum::serve(listener, app).await.expect("server error");
}
