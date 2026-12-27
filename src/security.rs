//! Request-level security: detect known injections and log requests end to end (who/from where).
//! Diesel already parameterizes queries (SQLi through the ORM is blocked); this adds defense in
//! depth and attack auditing.
//!
//! - `inject_guard` — scans the path and query string for attack signatures; on
//!   detection, logs the source (target `security`) and returns 400.
//!
//!   Request bodies may contain paths, code snippets, and commands as part of a report. These
//!   matches are logged under `security` and do not block the request.
//!
//! - `access_log` — for every request: method/path/status/latency + user/IP/UA/req_id.
use std::net::SocketAddr;
use std::time::Instant;

use axum::{
    body::{Body, to_bytes},
    extract::ConnectInfo,
    http::{HeaderMap, Method, Request, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use svod_kernel::domain::access::AuthUser;
use svod_kernel::session::{ApiTokenResolver, SessionUser, bearer_token};

/// Body size limit for scanning. Larger bodies return 413 (our payloads are small).
const BODY_LIMIT: usize = 1024 * 1024;

/// Signatures of known injections. Conservative: use high-confidence patterns to avoid flagging
/// legitimate input. Returns a category.
fn detect(s: &str) -> Option<&'static str> {
    let l = s.to_ascii_lowercase();
    let has = |p: &str| l.contains(p);
    if has("<script")
        || has("javascript:")
        || has("onerror=")
        || has("onload=")
        || has("<iframe")
        || has("document.cookie")
        || has("<svg/onload")
    {
        return Some("xss");
    }
    if has("union select")
        || has(" or 1=1")
        || has("' or '")
        || has("\" or \"")
        || has("'; drop")
        || has("; drop table")
        || has("xp_cmdshell")
        || has("information_schema")
        || has("sleep(")
        || has("pg_sleep(")
        || has("benchmark(")
    {
        return Some("sqli");
    }
    if has("../") || has("..\\") || has("%2e%2e%2f") || has("..%2f") || has("/etc/passwd") {
        return Some("path_traversal");
    }
    if has("${jndi:")
        || has("$(")
        || has("`;")
        || has("; rm ")
        || has("&& curl")
        || has("|| curl")
        || has("|sh")
        || has(";sh ")
    {
        return Some("cmd_injection");
    }
    None
}

/// A match in the address blocks the request; a match in the body is for auditing only. Signature
/// checks do not replace SQL parameterization or output escaping.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Reject the request (address match), with the category name.
    Reject(&'static str),
    /// Allow the request, but log it as suspicious (body match).
    Observe(&'static str),
    /// No matches found.
    Pass,
}

pub(crate) fn verdict(uri_hit: Option<&'static str>, body_hit: Option<&'static str>) -> Verdict {
    match (uri_hit, body_hit) {
        (Some(c), _) => Verdict::Reject(c),
        (None, Some(c)) => Verdict::Observe(c),
        (None, None) => Verdict::Pass,
    }
}

/// Client IP: behind a reverse proxy, use `X-Forwarded-For`/`X-Real-IP`; otherwise, use the socket
/// address.
fn client_ip(headers: &HeaderMap, conn: Option<SocketAddr>) -> String {
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())
        && let Some(first) = xff.split(',').next()
        && !first.trim().is_empty()
    {
        return first.trim().to_string();
    }
    if let Some(xr) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
        return xr.trim().to_string();
    }
    conn.map(|s| s.ip().to_string())
        .unwrap_or_else(|| "-".into())
}

fn user_agent(headers: &HeaderMap) -> String {
    headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("-")
        .chars()
        .take(200)
        .collect()
}

fn user_label(user: &AuthUser) -> String {
    format!("{}:{:?}", user.sub, user.role)
}

/// Who made the request—for the access log and security logs.
///
/// Session first, then a long-lived API token (`svod_*`).
async fn current_user(
    state: &svod_kernel::AppState,
    headers: &HeaderMap,
    managed: Option<&SessionUser>,
) -> String {
    if let Some(user) = managed {
        return user_label(&user.0);
    }
    if let Some(tok) = bearer_token(headers)
        && svod_kernel::session::is_api_token(tok)
        && let Some(resolver) = state.get::<dyn ApiTokenResolver>()
        && let Some(user) = resolver
            .resolve(tok, state.get::<svod_kernel::authz::RoleModel>())
            .await
    {
        return user_label(&user);
    }
    "guest".into()
}

/// Middleware: detect injections. On a match, write a security log and return 400.
pub async fn inject_guard(
    axum::extract::State(state): axum::extract::State<svod_kernel::AppState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let method = req.method().clone();
    let uri = req.uri().clone();
    let conn = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0);

    // Path + query string (percent-decode to catch obfuscated ../ as %2e%2e).
    let raw = uri.to_string();
    let decoded = urlencoding::decode(&raw)
        .map(|c| c.into_owned())
        .unwrap_or(raw);
    let hit = detect(&decoded);

    // multipart/form-data contains binary file uploads (avatars, attachments). Scanning them for
    // text injections is pointless, and the 1 MB scan buffer returned 413 for any file larger than
    // a megabyte. Skip them: files go to private storage, not SQL/HTML.
    let is_multipart = req
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.to_ascii_lowercase().starts_with("multipart/form-data"))
        .unwrap_or(false);

    // Scan the body only for methods that have one, and not for the trusted MDM receiver.
    let scan_body = hit.is_none()
        && matches!(method, Method::POST | Method::PUT | Method::PATCH)
        && !uri.path().starts_with("/api/v1/mdm/")
        // The archive handlers enforce authentication, media type, byte limit and concurrency.
        && !crate::admission::is_archive(&method, uri.path())
        && !is_multipart;

    let req = if scan_body {
        let (parts, body) = req.into_parts();
        match to_bytes(body, BODY_LIMIT).await {
            Ok(bytes) => {
                // A body match is a reason to take a closer look, NOT to reject the request: the
                // text of a task may legitimately contain the path “..&#47;src” or a command
                // example. Rejecting it broke ordinary conversations and added no protection.
                let body_hit = std::str::from_utf8(&bytes).ok().and_then(detect);
                if let Verdict::Observe(category) = verdict(None, body_hit) {
                    tracing::info!(
                        target: "security",
                        category,
                        method = %method,
                        path = %uri.path(),
                        "request body signature — skipped; body is not rejected"
                    );
                }
                Request::from_parts(parts, Body::from(bytes))
            }
            Err(_) => {
                tracing::warn!(target: "security", ip = %client_ip(&parts.headers, conn), "request body exceeds scan limit");
                return StatusCode::PAYLOAD_TOO_LARGE.into_response();
            }
        }
    } else {
        req
    };

    if let Verdict::Reject(category) = verdict(hit, None) {
        let headers = req.headers();
        let who = current_user(&state, headers, req.extensions().get::<SessionUser>()).await;
        tracing::warn!(
            target: "security",
            category,
            user = %who,
            ip = %client_ip(headers, conn),
            ua = %user_agent(headers),
            method = %method,
            path = %uri.path(),
            "injection attempt detected — request rejected"
        );
        // Say WHAT was rejected: “Invalid input” doesn’t help someone fix their request, and only
        // the address is rejected here.
        return (
            StatusCode::BAD_REQUEST,
            format!("Request address rejected: resembles {category}"),
        )
            .into_response();
    }

    next.run(req).await
}

/// Middleware: access log for every request (full platform logging).
pub async fn access_log(
    axum::extract::State(state): axum::extract::State<svod_kernel::AppState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let start = Instant::now();
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let conn = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0);
    let req_id = svod_kernel::telemetry::trace_id().unwrap_or_else(uuid::Uuid::new_v4);
    let ip = client_ip(req.headers(), conn);
    let ua = user_agent(req.headers());

    let (resp, who) = if let Some(user) = req.extensions().get::<SessionUser>() {
        let who = user_label(&user.0);
        (next.run(req).await, who)
    } else {
        let headers = req.headers().clone();
        let resp = next.run(req).await;
        (resp, current_user(&state, &headers, None).await)
    };
    tracing::info!(
        target: "access",
        trace_id = %req_id.simple(),
        method = %method,
        path = %path,
        status = resp.status().as_u16(),
        ms = start.elapsed().as_millis() as u64,
        ip = %ip,
        user = %who,
        ua = %ua,
        "request"
    );
    resp
}

#[cfg(test)]
mod tests {
    use super::{Verdict, detect, verdict};

    /// Signatures in the ADDRESS are still rejected: they have no legitimate reason to be there.
    #[test]
    fn url_match_rejects_request() {
        let hit = detect("/api/v1/files/../../etc/passwd");
        assert!(hit.is_some(), "path traversal detected in address");
        assert_eq!(verdict(hit, None), Verdict::Reject("path_traversal"));
    }

    /// A match in the BODY is only observed. That’s the point of this change: before it, you
    /// couldn’t send a message containing “file ../src/main.rs”.
    #[test]
    fn body_match_is_reported_without_rejecting_request() {
        for text in [
            "see file ../src/main.rs",
            "run TOK=$(cat secret)",
            "test includes sleep(5), so it's slow",
            "check information_schema.tables",
            "open the console; there's javascript: followed by code",
        ] {
            let hit = detect(text);
            assert!(
                hit.is_some(),
                "filter still detects a signature in “{text}”"
            );
            assert!(
                matches!(verdict(None, hit), Verdict::Observe(_)),
                "but the request is not rejected: “{text}”"
            );
        }
    }

    /// Leave harmless text untouched.
    #[test]
    fn plain_text_is_not_flagged() {
        assert_eq!(detect("GPU measurement checked; everything matches"), None);
        assert_eq!(verdict(None, None), Verdict::Pass);
    }

    /// The address takes precedence over the body: if both match, reject based on the address.
    #[test]
    fn url_match_takes_precedence_over_body_match() {
        assert_eq!(
            verdict(Some("xss"), Some("sqli")),
            Verdict::Reject("xss"),
            "resolves the address"
        );
    }
}
