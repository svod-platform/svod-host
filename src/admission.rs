use std::{
    collections::HashMap,
    pin::Pin,
    sync::{Arc, Mutex, PoisonError},
    task::{Context, Poll},
    time::Instant,
};

use axum::{
    body::{Body, Bytes},
    extract::{FromRequestParts, MatchedPath, Request, State},
    http::{HeaderValue, Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::Limited;
use svod_kernel::{
    AppState, runtime,
    session::{CurrentUser, SessionUser, bearer_token},
    telemetry::{self, RequestDepartment, trace},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const MIB: usize = 1024 * 1024;
const PER_USER: usize = 12;
const PER_DEPARTMENT: usize = 48;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Class {
    System,
    Diagnostics,
    Graph,
    Import,
    Integration,
    Archive,
    Stream,
    Ordinary,
}

impl Class {
    fn of(request: &Request) -> Self {
        let method = request.method();
        let path = request.uri().path();
        let route = request
            .extensions()
            .get::<MatchedPath>()
            .map(MatchedPath::as_str);
        if matches!(*method, Method::GET | Method::HEAD) {
            match path {
                "/healthz" | "/livez" | "/readyz" => return Self::System,
                "/api/v1/observability/diagnostics" | "/api/v1/observability/metrics" => {
                    return Self::Diagnostics;
                }
                "/api/v1/events" => return Self::Stream,
                _ => {}
            }
        }
        if is_archive(method, path) {
            return Self::Archive;
        }
        if *method == Method::POST {
            if matches!(path, "/api/v1/graphql" | "/api/v1/graphql/report/jobs")
                || matches!(
                    route,
                    Some(
                        "/api/v1/graphql/saved/{name}/execute"
                            | "/api/v1/ui/connections/{id}/graphql"
                    )
                )
            {
                return Self::Graph;
            }
            if matches!(
                route,
                Some(
                    "/api/v1/extensions/{id}/{name}/{variant}"
                        | "/api/v1/plugin-host/connections/{id}/commands/{name}"
                        | "/api/v1/ui/connections/{id}/commands/{name}"
                        | "/api/v1/ui/connections/{id}/query"
                        | "/api/v1/ui/connections/{id}/invoke"
                )
            ) {
                return Self::Integration;
            }
            if matches!(path, "/api/v1/import" | "/api/v1/imports")
                || path.starts_with("/api/v1/import/")
                || path.starts_with("/api/v1/imports/")
                || path.starts_with("/api/v1/mdm/")
            {
                return Self::Import;
            }
        }
        Self::Ordinary
    }

    const fn label(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Diagnostics => "diagnostics",
            Self::Graph => "graphql",
            Self::Import => "import",
            Self::Integration => "integration",
            Self::Archive => "archive",
            Self::Stream => "sse_handshake",
            Self::Ordinary => "ordinary",
        }
    }

    fn response_limit(self, response: &Response) -> usize {
        let media = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok());
        let binary = media.is_some_and(|media| {
            !media.starts_with("application/json") && !media.starts_with("text/")
        });
        match self {
            Self::System => MIB,
            Self::Diagnostics => 8 * MIB,
            Self::Graph | Self::Import => 16 * MIB,
            _ if binary => 128 * MIB,
            _ => 16 * MIB,
        }
    }
}

pub(crate) fn is_archive(method: &Method, path: &str) -> bool {
    (*method == Method::POST && path == "/api/v1/plugin-host/archives/inspect")
        || (*method == Method::PUT
            && path
                .strip_prefix("/api/v1/plugin-host/archives/")
                .is_some_and(|digest| !digest.is_empty() && !digest.contains('/')))
}

#[derive(Default)]
struct Identities {
    users: HashMap<Arc<str>, usize>,
    departments: HashMap<Arc<str>, usize>,
}

pub(crate) struct Admission {
    ordinary: Arc<Semaphore>,
    system: Arc<Semaphore>,
    diagnostics: Arc<Semaphore>,
    graph: Arc<Semaphore>,
    imports: Arc<Semaphore>,
    integrations: Arc<Semaphore>,
    identities: Mutex<Identities>,
}

impl Admission {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            ordinary: Arc::new(Semaphore::new(128)),
            system: Arc::new(Semaphore::new(8)),
            diagnostics: Arc::new(Semaphore::new(4)),
            graph: Arc::new(Semaphore::new(16)),
            imports: Arc::new(Semaphore::new(4)),
            integrations: Arc::new(Semaphore::new(24)),
            identities: Mutex::default(),
        })
    }

    fn acquire(&self, class: Class) -> Option<Slots> {
        let pool = match class {
            Class::System => &self.system,
            Class::Diagnostics => &self.diagnostics,
            _ => &self.ordinary,
        };
        let pool = pool.clone().try_acquire_owned().ok()?;
        let class_pool = match class {
            Class::Graph => Some(&self.graph),
            Class::Import => Some(&self.imports),
            Class::Integration => Some(&self.integrations),
            _ => None,
        };
        let class_pool = match class_pool {
            Some(cap) => Some(cap.clone().try_acquire_owned().ok()?),
            None => None,
        };
        telemetry::add_gauge("http_in_flight", class.label(), 1);
        Some(Slots {
            class,
            _pool: pool,
            _class_pool: class_pool,
        })
    }

    fn acquire_identity(
        self: &Arc<Self>,
        uid: &str,
        department: Option<Arc<str>>,
    ) -> Option<IdentitySlot> {
        let mut ids = self
            .identities
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if at_limit(&ids.users, uid, PER_USER)
            || department
                .as_deref()
                .is_some_and(|key| at_limit(&ids.departments, key, PER_DEPARTMENT))
        {
            return None;
        }
        let user: Arc<str> = match ids.users.get_key_value(uid) {
            Some((key, _)) => key.clone(),
            None => Arc::from(uid),
        };
        *ids.users.entry(user.clone()).or_default() += 1;
        if let Some(key) = &department {
            *ids.departments.entry(key.clone()).or_default() += 1;
        }
        Some(IdentitySlot {
            admission: self.clone(),
            user,
            department,
        })
    }
}

fn at_limit(map: &HashMap<Arc<str>, usize>, key: &str, limit: usize) -> bool {
    map.get(key).is_some_and(|&n| n >= limit)
}

fn release(map: &mut HashMap<Arc<str>, usize>, key: &str) {
    if let Some(n) = map.get_mut(key) {
        *n -= 1;
        if *n == 0 {
            map.remove(key);
        }
    }
}

struct Slots {
    class: Class,
    _pool: OwnedSemaphorePermit,
    _class_pool: Option<OwnedSemaphorePermit>,
}

impl Drop for Slots {
    fn drop(&mut self) {
        telemetry::add_gauge("http_in_flight", self.class.label(), -1);
    }
}

struct IdentitySlot {
    admission: Arc<Admission>,
    user: Arc<str>,
    department: Option<Arc<str>>,
}

impl Drop for IdentitySlot {
    fn drop(&mut self) {
        let mut ids = self
            .admission
            .identities
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        release(&mut ids.users, &self.user);
        if let Some(key) = &self.department {
            release(&mut ids.departments, key);
        }
    }
}

fn busy(status: StatusCode) -> Response {
    (status, [(header::RETRY_AFTER, "2")]).into_response()
}

pub(crate) async fn identity(
    State((admission, state)): State<(Arc<Admission>, AppState)>,
    request: Request,
    next: Next,
) -> Response {
    let class = Class::of(&request);
    let (result, request) = if let Some(user) = request.extensions().get::<SessionUser>() {
        (identity_slot(&admission, &request, user.0.uid()), request)
    } else if bearer_token(request.headers()).is_some() {
        let (mut parts, body) = request.into_parts();
        let Ok(CurrentUser(user)) = CurrentUser::from_request_parts(&mut parts, &state).await;
        let request = Request::from_parts(parts, body);
        (identity_slot(&admission, &request, user.uid()), request)
    } else {
        (Ok(None), request)
    };
    finish_identity(class, result, request, next).await
}

fn identity_slot(
    admission: &Arc<Admission>,
    request: &Request,
    uid: &str,
) -> Result<Option<IdentitySlot>, ()> {
    if uid.is_empty() {
        return Ok(None);
    }
    let department = request
        .extensions()
        .get::<RequestDepartment>()
        .map(|d| d.0.clone());
    admission
        .acquire_identity(uid, department)
        .map(Some)
        .ok_or(())
}

async fn finish_identity(
    class: Class,
    slot: Result<Option<IdentitySlot>, ()>,
    request: Request,
    next: Next,
) -> Response {
    let Ok(slot) = slot else {
        telemetry::count("http_rejected_identity", class.label(), 1);
        return busy(StatusCode::TOO_MANY_REQUESTS);
    };
    let mut response = next.run(request).await;
    if let Some(slot) = slot {
        response.extensions_mut().insert(Arc::new(slot));
    }
    response
}

pub(crate) async fn admit(
    State(admission): State<Arc<Admission>>,
    request: Request,
    next: Next,
) -> Response {
    let class = Class::of(&request);
    let timer = Instant::now();
    let response = if runtime::draining() && !matches!(class, Class::System | Class::Diagnostics) {
        telemetry::count("http_rejected_draining", class.label(), 1);
        busy(StatusCode::SERVICE_UNAVAILABLE)
    } else if let Some(slots) = admission.acquire(class) {
        let response = next.run(request).await;
        hold_response(class, slots, response)
    } else {
        telemetry::count("http_rejected_capacity", class.label(), 1);
        busy(StatusCode::SERVICE_UNAVAILABLE)
    };
    telemetry::observe(
        "http",
        class.label(),
        timer.elapsed(),
        response.status().as_u16() < 400,
    );
    response
}

fn hold_response(class: Class, slots: Slots, mut response: Response) -> Response {
    let identity = response.extensions_mut().remove::<Arc<IdentitySlot>>();
    if class == Class::Stream
        && response
            .extensions()
            .get::<telemetry::ManagedSse>()
            .is_some()
    {
        // The SSE hub owns stream lifetime and releases its own connection permit.
        return response;
    }
    let maximum = class.response_limit(&response);
    if response.body().is_end_stream() {
        return response;
    }
    let declared_size = response
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    if response.body().size_hint().lower() > maximum as u64
        || declared_size.is_some_and(|size| size > maximum as u64)
    {
        telemetry::count("http_rejected_response", class.label(), 1);
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Response exceeds size limit",
        )
            .into_response();
    }
    let (parts, body) = response.into_parts();
    Response::from_parts(
        parts,
        Body::new(ResponseBody {
            body: Limited::new(body, maximum),
            class,
            _slots: slots,
            _identity: identity,
        }),
    )
}

struct ResponseBody {
    body: Limited<Body>,
    class: Class,
    _slots: Slots,
    _identity: Option<Arc<IdentitySlot>>,
}

impl HttpBody for ResponseBody {
    type Data = Bytes;
    type Error = Box<dyn std::error::Error + Send + Sync>;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = self.get_mut();
        let frame = Pin::new(&mut this.body).poll_frame(cx);
        if let Poll::Ready(Some(Err(error))) = &frame
            && error.is::<http_body_util::LengthLimitError>()
        {
            telemetry::count("http_rejected_response", this.class.label(), 1);
        }
        frame
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

pub(crate) use trace::{REQUEST_ID, TRACEPARENT};

pub(crate) async fn correlate(mut request: Request, next: Next) -> Response {
    let id = trace::parse_request_id(
        request
            .headers()
            .get_all(REQUEST_ID)
            .iter()
            .map(HeaderValue::as_bytes),
    )
    .unwrap_or_else(uuid::Uuid::new_v4);
    let parent = trace::TraceContext::from_headers(
        request
            .headers()
            .get_all(TRACEPARENT)
            .iter()
            .map(HeaderValue::as_bytes),
    );
    let context = trace::TraceContext::start(parent);
    let mut buffer = uuid::Uuid::encode_buffer();
    let value = HeaderValue::from_str(id.simple().encode_lower(&mut buffer)).ok();
    if let Some(value) = &value {
        request.headers_mut().insert(REQUEST_ID, value.clone());
    }
    let traceparent = HeaderValue::from_str(&context.to_string()).ok();
    if let Some(value) = &traceparent {
        request.headers_mut().insert(TRACEPARENT, value.clone());
    }
    let mut response = telemetry::with_trace_id(
        id,
        context.run("http.request", next.run(request), |response| {
            if response.status().is_server_error() {
                "error"
            } else if response.status().is_client_error() {
                "rejected"
            } else {
                "ok"
            }
        }),
    )
    .await;
    if let Some(value) = value {
        response.headers_mut().insert(REQUEST_ID, value);
    }
    if let Some(value) = traceparent {
        response.headers_mut().insert(TRACEPARENT, value);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saturation_leaves_system_and_diagnostics_available() {
        let admission = Admission::new();
        let ordinary: Vec<_> = (0..128)
            .filter_map(|_| admission.acquire(Class::Ordinary))
            .collect();
        assert_eq!(ordinary.len(), 128);
        assert!(admission.acquire(Class::Ordinary).is_none());
        assert!(admission.acquire(Class::System).is_some());
        assert!(admission.acquire(Class::Diagnostics).is_some());
    }

    #[test]
    fn identity_slot_releases_on_drop_and_does_not_limit_other_users() {
        let admission = Admission::new();
        let mut slots: Vec<_> = (0..PER_USER)
            .filter_map(|_| admission.acquire_identity("first", None))
            .collect();
        assert!(admission.acquire_identity("first", None).is_none());
        assert!(admission.acquire_identity("second", None).is_some());
        drop(slots.pop());
        assert!(admission.acquire_identity("first", None).is_some());
        drop(slots);
        assert!(
            admission
                .identities
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .users
                .is_empty()
        );
    }

    #[test]
    fn only_a_managed_sse_response_releases_request_admission() -> anyhow::Result<()> {
        let admission = Admission::new();
        let response = || {
            let mut response = (
                [(header::CONTENT_TYPE, "text/event-stream")],
                "data: {}\n\n",
            )
                .into_response();
            response.extensions_mut().insert(telemetry::ManagedSse);
            response
        };
        let slot = admission
            .acquire(Class::Stream)
            .ok_or_else(|| anyhow::anyhow!("stream slot"))?;
        let sse = hold_response(Class::Stream, slot, response());
        assert_eq!(admission.ordinary.available_permits(), 128);
        let slot = admission
            .acquire(Class::Stream)
            .ok_or_else(|| anyhow::anyhow!("unmanaged slot"))?;
        let ordinary = hold_response(
            Class::Stream,
            slot,
            (
                [(header::CONTENT_TYPE, "text/event-stream")],
                "data: {}\n\n",
            )
                .into_response(),
        );
        assert_eq!(admission.ordinary.available_permits(), 127);
        drop((sse, ordinary));
        assert_eq!(admission.ordinary.available_permits(), 128);
        Ok(())
    }

    #[tokio::test]
    async fn accepted_request_id_is_forwarded_to_handlers_and_response() -> anyhow::Result<()> {
        use axum::{Router, middleware, routing::get};
        use tower::ServiceExt;

        let id = uuid::Uuid::new_v4();
        let app = Router::new()
            .route(
                "/",
                get(move || async move {
                    if telemetry::trace_id() == Some(id) {
                        StatusCode::NO_CONTENT
                    } else {
                        StatusCode::INTERNAL_SERVER_ERROR
                    }
                }),
            )
            .layer(middleware::from_fn(correlate));
        let response = app
            .oneshot(
                axum::http::Request::builder()
                    .header(REQUEST_ID, id.hyphenated().to_string())
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            response
                .headers()
                .get(REQUEST_ID)
                .and_then(|v| v.to_str().ok()),
            Some(id.simple().to_string().as_str())
        );
        Ok(())
    }

    #[tokio::test]
    async fn traceparent_continues_one_valid_trace_or_starts_a_fresh_one() -> anyhow::Result<()> {
        use axum::{Router, middleware, routing::get};
        use tower::ServiceExt;

        const TRACE_ID: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
        const PARENT: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let app = Router::new()
            .route(
                "/",
                get(|request: Request| async move {
                    let scoped = trace::current().map(|context| context.to_string());
                    let header = request
                        .headers()
                        .get(TRACEPARENT)
                        .and_then(|value| value.to_str().ok());
                    if scoped.is_some() && scoped.as_deref() == header {
                        StatusCode::NO_CONTENT
                    } else {
                        StatusCode::INTERNAL_SERVER_ERROR
                    }
                }),
            )
            .layer(middleware::from_fn(correlate));
        for (incoming, continued) in [
            (vec![PARENT], true),
            (vec![PARENT, PARENT], false),
            (vec!["malformed"], false),
            (vec![], false),
        ] {
            let mut request = axum::http::Request::builder();
            for header in incoming {
                request = request.header(TRACEPARENT, header);
            }
            let response = app.clone().oneshot(request.body(Body::empty())?).await?;
            assert_eq!(response.status(), StatusCode::NO_CONTENT);
            let wire = response
                .headers()
                .get(TRACEPARENT)
                .ok_or_else(|| anyhow::anyhow!("no traceparent"))?
                .to_str()?;
            assert!(trace::TraceContext::from_headers([wire.as_bytes()].into_iter()).is_some());
            assert_eq!(wire.split('-').nth(1) == Some(TRACE_ID), continued);
            assert_ne!(wire.split('-').nth(2), PARENT.split('-').nth(2));
        }
        Ok(())
    }

    #[test]
    fn oversized_declared_response_is_rejected_before_streaming() -> anyhow::Result<()> {
        let admission = Admission::new();
        let slots = admission
            .acquire(Class::System)
            .ok_or_else(|| anyhow::anyhow!("system slot"))?;
        let response = axum::http::Response::builder()
            .header(header::CONTENT_LENGTH, (MIB + 1).to_string())
            .body(Body::from("nonempty"))?;
        let response = hold_response(Class::System, slots, response);
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(admission.system.available_permits(), 8);
        Ok(())
    }
}
