//! Change notifications for live UI updates.
//!
//! Screens need to know when SOMEONE ELSE has changed data. Domain events (`Event::broadcast` in
//! handlers) are not suitable: only a few places publish them—comments, mentions, forum messages—so
//! only isolated parts of the UI would be live while the rest stayed unchanged until reload.
//!
//! So the source of truth here is the fact of a successful mutating operation: the layer checks the
//! method and response code and puts a short message on the bus saying “this path changed.” No
//! handler knows about this or needs to; new routes get live updates for free.
//!
//! The event is intentionally coarse-grained (path + method, no body): subscribers decide what to
//! reload. Data travels through ordinary requests—nothing the caller could not already see flows
//! over SSE.
use axum::{
    extract::Request,
    http::{Method, StatusCode},
    middleware::Next,
    response::Response,
};

/// Bus event type for these notifications. The frontend listens for this specific type.
pub const KIND: &str = "live";

/// Notify the bus about a successful mutation. Ignore read requests and unsuccessful responses:
/// there is nothing to reload.
pub async fn announce_changes(
    axum::extract::State(state): axum::extract::State<svod_kernel::AppState>,
    req: Request,
    next: Next,
) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let mutating = matches!(
        method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    ) && !crate::admission::is_archive(&method, &path);

    let res = next.run(req).await;

    if !mutating || !res.status().is_success() {
        return res;
    }
    // 204 counts as success (deletion), so no separate check is needed.
    debug_assert!(res.status() != StatusCode::NO_CONTENT || mutating);

    // The actor is unnecessary in the event: the subscriber rereads the data using its own
    // permissions. There’s no cheap way to get the actor here anyway—the request handler parses the
    // session.
    let ev = svod_kernel::events::Event::broadcast(
        KIND,
        uuid::Uuid::nil(),
        format!("{method} {path}"),
        String::new(),
        String::new(),
        // The timestamp is unnecessary in the hint: the subscriber rereads the data immediately
        // rather than processing history.
        String::new(),
    );
    svod_kernel::events::publish(&state, ev);
    res
}
