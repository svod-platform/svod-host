//! Health checks, Swagger access, and CORS.
//!
//! The axum and tower-http layer stays in the host. The application supplies the plugin set,
//! storage, and role model.
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::http::{HeaderName, HeaderValue, Method, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use diesel_async::RunQueryDsl;
use tower_http::cors::CorsLayer;

use svod_kernel::authz::caps::ADMIN;
use svod_kernel::platform::ReadinessProbe;
use svod_kernel::session::SessionUser;
use svod_kernel::storage::PgPool;

pub async fn healthz() -> &'static str {
    "ok"
}

/// Middleware: allows only an administrator with a session to access Swagger. No session → 401; any
/// other role → 403. The cookie is same-origin (behind a reverse proxy, the frontend and API share
/// a domain; in dev, requests go through the Vite proxy).
pub async fn require_admin(req: Request, next: Next) -> Response {
    let allowed = req
        .extensions()
        .get::<SessionUser>()
        .map(|user| user.0.can(ADMIN));
    match allowed {
        Some(true) => next.run(req).await,
        Some(false) => (
            StatusCode::FORBIDDEN,
            "Swagger is available to administrators only",
        )
            .into_response(),
        None => (
            StatusCode::UNAUTHORIZED,
            "Administrator authentication required",
        )
            .into_response(),
    }
}

pub(crate) struct PostgresReadiness(pub PgPool);

#[async_trait::async_trait]
impl ReadinessProbe for PostgresReadiness {
    async fn is_ready(&self) -> bool {
        let start = Instant::now();
        let connection = self.0.get().await;
        svod_kernel::telemetry::observe(
            "postgres_pool",
            "checkout",
            start.elapsed(),
            connection.is_ok(),
        );
        let Ok(mut conn) = connection else {
            return false;
        };
        diesel::sql_query("SELECT 1")
            .execute(&mut conn)
            .await
            .is_ok()
    }
}

async fn dependencies_ready(state: &svod_kernel::AppState) -> bool {
    let mut probes = tokio::task::JoinSet::new();
    for probe in state.readiness_probes() {
        let probe = probe.clone();
        probes.spawn(async move { probe.is_ready().await });
    }
    while let Some(result) = probes.join_next().await {
        if !matches!(result, Ok(true)) {
            return false;
        }
    }
    true
}

pub async fn readyz(
    State(state): State<svod_kernel::AppState>,
) -> (StatusCode, Json<serde_json::Value>) {
    let start = Instant::now();
    let ready = if svod_kernel::runtime::draining() {
        false
    } else {
        tokio::select! {
            biased;
            _ = svod_kernel::runtime::shutdown() => false,
            ready = tokio::time::timeout(Duration::from_millis(750), dependencies_ready(&state)) => ready.unwrap_or(false),
        }
    };
    svod_kernel::telemetry::observe("health", "readiness", start.elapsed(), ready);
    if ready {
        (
            StatusCode::OK,
            Json(serde_json::json!({ "status": "ready" })),
        )
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "status": "not_ready" })),
        )
    }
}

/// CORS layer. If origins (CSV) are configured, restrict access to them and allow credentials
/// (explicit methods/headers, since a wildcard is incompatible with credentials). If none are
/// configured, allow permissive CORS for dev.
pub fn build_cors(allowed_origins: Option<&str>) -> CorsLayer {
    build_cors_with_headers(allowed_origins, Vec::new())
}

pub(crate) fn build_cors_with_headers(
    allowed_origins: Option<&str>,
    mut extra_headers: Vec<HeaderName>,
) -> CorsLayer {
    match allowed_origins {
        Some(csv) => {
            let origins: Vec<HeaderValue> = csv
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .filter_map(|s| s.parse().ok())
                .collect();
            for name in [
                header::CONTENT_TYPE,
                header::AUTHORIZATION,
                HeaderName::from_static("last-event-id"),
                HeaderName::from_static("x-svod-revision"),
                HeaderName::from_static(crate::admission::REQUEST_ID),
                HeaderName::from_static(crate::admission::TRACEPARENT),
            ] {
                if !extra_headers.contains(&name) {
                    extra_headers.push(name);
                }
            }
            CorsLayer::new()
                .allow_origin(origins)
                .allow_methods([
                    Method::GET,
                    Method::HEAD,
                    Method::POST,
                    Method::PUT,
                    Method::PATCH,
                    Method::DELETE,
                    Method::OPTIONS,
                ])
                .allow_headers(extra_headers)
                .expose_headers([
                    HeaderName::from_static(crate::admission::REQUEST_ID),
                    HeaderName::from_static(crate::admission::TRACEPARENT),
                ])
                .allow_credentials(true)
        }
        None => CorsLayer::permissive(),
    }
}

#[cfg(test)]
mod tests {
    use axum::{Router, body::Body, http::Request, routing::get};
    use tower::ServiceExt;

    use super::*;

    #[tokio::test]
    async fn restricted_cors_adds_session_header() -> anyhow::Result<()> {
        const ORIGIN: &str = "https://app.example";
        let session_header = HeaderName::from_static("x-csrf-token");
        for (cors, allow_session_header) in [
            (build_cors(Some(ORIGIN)), false),
            (
                build_cors_with_headers(Some(ORIGIN), vec![session_header.clone()]),
                true,
            ),
        ] {
            let app = Router::new().route("/", get(|| async {})).layer(cors);
            let request = Request::builder()
                .method(Method::OPTIONS)
                .uri("/")
                .header(header::ORIGIN, ORIGIN)
                .header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
                .header(
                    header::ACCESS_CONTROL_REQUEST_HEADERS,
                    "content-type,authorization,x-csrf-token,last-event-id,x-svod-revision,traceparent",
                )
                .body(Body::empty())?;
            let response = app.oneshot(request).await?;
            let headers = response.headers();
            let get = |name| headers.get(name).and_then(|v| v.to_str().ok());
            assert_eq!(get(header::ACCESS_CONTROL_ALLOW_ORIGIN), Some(ORIGIN));
            assert_eq!(get(header::ACCESS_CONTROL_ALLOW_CREDENTIALS), Some("true"));
            let allows = |name: &HeaderName| {
                get(header::ACCESS_CONTROL_ALLOW_HEADERS).is_some_and(|values| {
                    values.split(',').any(|value| value.trim() == name.as_str())
                })
            };
            assert!(allows(&header::CONTENT_TYPE));
            assert!(allows(&header::AUTHORIZATION));
            assert!(allows(&HeaderName::from_static("last-event-id")));
            assert!(allows(&HeaderName::from_static("x-svod-revision")));
            assert!(allows(&HeaderName::from_static(
                crate::admission::TRACEPARENT
            )));
            assert_eq!(allows(&session_header), allow_session_header);
        }
        Ok(())
    }
}
