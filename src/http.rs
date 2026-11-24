//! Обвязка HTTP-запуска: проверки живости, гейт Swagger, слой CORS.
//!
//! Живёт в ОБОЛОЧКЕ продукта, а не в ядре: это выбор веб-стека (axum,
//! tower-http), а ядро описывает контракты, а не транспорт. Продукт с другим
//! способом публикации напишет свою обвязку, не трогая платформу.
//!
//! Проверки живости, гейт Swagger, слой CORS. Раньше это лежало в оболочке
//! продукта — и второй продукт copy-paste'ил бы его себе. Состав плагинов,
//! выбор хранилища и модель ролей остаются за продуктом: это и есть его
//! содержание, а не обвязка.
use std::time::Duration;

use axum::Json;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::http::{HeaderValue, Method, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum_extra::extract::cookie::CookieJar;
use diesel_async::RunQueryDsl;
use tower_http::cors::CorsLayer;

use svod_kernel::authz::caps::ADMIN;
use svod_kernel::platform::ReadinessProbe;
use svod_kernel::session::{COOKIE, Session};
use svod_kernel::storage::PgPool;

pub async fn healthz() -> &'static str {
    "ok"
}

/// Middleware: пускает к Swagger только администратора (по cookie/JWT).
/// Нет сессии → 401, иная роль → 403. Cookie приходит same-origin (за reverse-proxy
/// фронт и API на одном домене; в dev — через vite-прокси).
pub async fn require_admin(
    axum::extract::State(state): axum::extract::State<svod_kernel::AppState>,
    req: Request,
    next: Next,
) -> Response {
    let jar = CookieJar::from_headers(req.headers());
    let user = state.get::<dyn Session>().and_then(|session| {
        jar.get(COOKIE)
            .and_then(|c| session.decode(c.value(), state.get::<svod_kernel::authz::RoleModel>()))
    });
    match user {
        Some(u) if u.can(ADMIN) => next.run(req).await,
        Some(_) => (
            StatusCode::FORBIDDEN,
            "Swagger доступен только администратору",
        )
            .into_response(),
        None => (StatusCode::UNAUTHORIZED, "Требуется вход администратора").into_response(),
    }
}

pub(crate) struct PostgresReadiness(pub PgPool);

#[async_trait::async_trait]
impl ReadinessProbe for PostgresReadiness {
    async fn is_ready(&self) -> bool {
        let Ok(mut conn) = self.0.get().await else {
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
    let ready = tokio::time::timeout(Duration::from_millis(750), dependencies_ready(&state))
        .await
        .unwrap_or(false);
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

/// CORS-слой. Заданы origin'ы (CSV) → ограничиваем ими и разрешаем cookie-креды
/// (явные методы/заголовки, т.к. wildcard несовместим с credentials). Не заданы →
/// проницаемый CORS для dev.
pub fn build_cors(allowed_origins: Option<&str>) -> CorsLayer {
    match allowed_origins {
        Some(csv) => {
            let origins: Vec<HeaderValue> = csv
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .filter_map(|s| s.parse().ok())
                .collect();
            CorsLayer::new()
                .allow_origin(origins)
                .allow_methods([
                    Method::GET,
                    Method::POST,
                    Method::PUT,
                    Method::PATCH,
                    Method::DELETE,
                    Method::OPTIONS,
                ])
                .allow_headers([header::CONTENT_TYPE, header::AUTHORIZATION])
                .allow_credentials(true)
        }
        None => CorsLayer::permissive(),
    }
}
