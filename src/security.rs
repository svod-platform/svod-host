//! Безопасность на уровне запросов: детект известных инъекций + сквозное
//! логирование (кто/откуда). Diesel уже параметризует запросы (SQLi через ORM
//! не проходит), это defense-in-depth + аудит атак.
//!
//! - `inject_guard` — сканирует путь и строку запроса на сигнатуры атак; при
//!   детекте логирует источник (target `security`) и отвечает 400.
//!
//!   ТЕЛО ЗАПРОСА ПРОВЕРЯЕТСЯ, НО НЕ ОТКЛОНЯЕТСЯ. Причина: в адресе такие
//!   подстроки не встречаются в мирной жизни, а в тексте — сплошь и рядом. Это
//!   трекер для разработчиков: здесь пишут пути к файлам, примеры команд,
//!   имена системных таблиц и код. 17.08 выяснилось, что нельзя отправить
//!   сообщение со словами «файл ..&#47;src/main.rs», «sleep(5)» или названием
//!   языка с двоеточием — ответ 400 «Недопустимый ввод», без объяснения. На
//!   этом же споткнулась задача, описывающая сам дефект: её текст блокировался
//!   тем, что она описывает.
//!
//!   Защита от инъекций стоит там, где она работает: Diesel параметризует
//!   запросы, разметка экранируется при выводе. Скан текста ничего к этому не
//!   добавляет, а мешать успевает. Поэтому для тела остаётся аудит: совпадение
//!   пишется в журнал `security` как подозрительное и пропускается дальше.
//! - `access_log` — на каждый запрос: метод/путь/статус/латентность + user/IP/UA/req_id.
use std::net::SocketAddr;
use std::time::Instant;

use axum::{
    body::{Body, to_bytes},
    extract::ConnectInfo,
    http::{HeaderMap, Method, Request, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use axum_extra::extract::cookie::CookieJar;

/// Лимит тела для сканирования. Больше — 413 (наши payload'ы малы).
const BODY_LIMIT: usize = 1024 * 1024;

/// Сигнатуры известных инъекций. Консервативно — высокосигнальные паттерны,
/// чтобы не ловить легитимный ввод. Возвращает категорию.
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

/// Что делать с найденной сигнатурой — зависит от того, ГДЕ она найдена.
///
/// В адресе такие подстроки не встречаются в мирной жизни, поэтому запрос
/// отклоняем. В теле — встречаются постоянно: это трекер для разработчиков, тут
/// пишут пути к файлам, примеры команд и имена системных таблиц. Отказ по телу
/// ломал обычную переписку, ничего не защищая: от инъекций спасают
/// параметризованные запросы и экранирование при выводе, а не поиск подстрок.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Отклонить запрос (совпадение в адресе), с названием категории.
    Reject(&'static str),
    /// Пропустить, но записать в журнал как подозрительное (совпадение в теле).
    Observe(&'static str),
    /// Ничего не найдено.
    Pass,
}

pub(crate) fn verdict(uri_hit: Option<&'static str>, body_hit: Option<&'static str>) -> Verdict {
    match (uri_hit, body_hit) {
        (Some(c), _) => Verdict::Reject(c),
        (None, Some(c)) => Verdict::Observe(c),
        (None, None) => Verdict::Pass,
    }
}

/// IP клиента: за reverse-proxy — `X-Forwarded-For`/`X-Real-IP`, иначе сокет.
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

/// Личность из cookie-сессии (логин:роль) или гость — для security-лога.
///
/// Модель ролей здесь не нужна: в журнал идут логин и ключ роли.
/// Bearer-токен из заголовка (без префикса). None — заголовка нет или он не Bearer.
fn bearer_token(headers: &HeaderMap) -> Option<String> {
    let raw = headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    raw.strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
}

/// Кто сделал запрос — для журнала доступа и security-логов.
///
/// Порядок тот же, что у штатного экстрактора: cookie-сессия, затем
/// долгоживущий API-токен. Без второй ветки действия агентов и интеграций
/// (`mytask_*`) писались в журнал как `guest`, хотя выполнялись с правами
/// владельца токена — по логам нельзя было понять, кто менял данные.
async fn current_user(state: &svod_kernel::AppState, headers: &HeaderMap) -> String {
    let model = state.get::<svod_kernel::authz::RoleModel>();
    let jar = CookieJar::from_headers(headers);
    let mut user = state
        .get::<dyn svod_kernel::session::Session>()
        .and_then(|session| {
            jar.get(svod_kernel::session::COOKIE)
                .and_then(|c| session.decode(c.value(), model.clone()))
        });
    if user.is_none()
        && let Some(tok) = bearer_token(headers)
        && tok.starts_with("mytask_")
        && let Some(resolver) = state.get::<dyn svod_kernel::session::ApiTokenResolver>()
    {
        user = resolver.resolve(&tok, model.clone()).await;
    }
    user.map(|u| format!("{}:{:?}", u.sub, u.role))
        .unwrap_or_else(|| "guest".into())
}

/// Middleware: детект инъекций. При срабатывании — security-лог + 400.
pub async fn inject_guard(
    axum::extract::State(state): axum::extract::State<svod_kernel::AppState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let method = req.method().clone();
    let uri = req.uri().clone();
    let headers = req.headers().clone();
    let conn = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0);

    // Путь + строка запроса (с percent-декодом для маскировки ../ → %2e%2e).
    let raw = uri.to_string();
    let decoded = urlencoding::decode(&raw)
        .map(|c| c.into_owned())
        .unwrap_or(raw);
    let hit = detect(&decoded);

    // multipart/form-data — это бинарные загрузки файлов (аватары, вложения).
    // Их бессмысленно сканировать на текстовые инъекции, а буфер скана (1 МБ)
    // резал 413 любой файл крупнее мегабайта. Пропускаем — файлы едут в приватное
    // хранилище, а не в SQL/HTML.
    let is_multipart = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.to_ascii_lowercase().starts_with("multipart/form-data"))
        .unwrap_or(false);

    // Тело — только для методов с телом и не для доверенного MDM-приёмника.
    let scan_body = hit.is_none()
        && matches!(method, Method::POST | Method::PUT | Method::PATCH)
        && !uri.path().starts_with("/api/v1/mdm/")
        && !is_multipart;

    let req = if scan_body {
        let (parts, body) = req.into_parts();
        match to_bytes(body, BODY_LIMIT).await {
            Ok(bytes) => {
                // Совпадение в теле — повод присмотреться, а НЕ отказать: в
                // тексте задачи путь «..&#47;src» и пример команды законны.
                // Отказ здесь ломал обычную переписку и не добавлял защиты.
                let body_hit = std::str::from_utf8(&bytes).ok().and_then(detect);
                if let Verdict::Observe(category) = verdict(None, body_hit) {
                    tracing::info!(
                        target: "security",
                        category,
                        method = %method,
                        path = %uri.path(),
                        "сигнатура в теле запроса — пропущено, тело не отклоняем"
                    );
                }
                Request::from_parts(parts, Body::from(bytes))
            }
            Err(_) => {
                tracing::warn!(target: "security", ip = %client_ip(&headers, conn), "request body exceeds scan limit");
                return StatusCode::PAYLOAD_TOO_LARGE.into_response();
            }
        }
    } else {
        req
    };

    if let Verdict::Reject(category) = verdict(hit, None) {
        let who = current_user(&state, &headers).await;
        tracing::warn!(
            target: "security",
            category,
            user = %who,
            ip = %client_ip(&headers, conn),
            ua = %user_agent(&headers),
            method = %method,
            path = %uri.path(),
            "injection attempt detected — request rejected"
        );
        // Называем, ЧТО отвергнуто: по «Недопустимый ввод» нельзя починить
        // собственный запрос, а отвергается здесь только адрес.
        return (
            StatusCode::BAD_REQUEST,
            format!("Адрес запроса отклонён: похоже на {category}"),
        )
            .into_response();
    }

    next.run(req).await
}

/// Middleware: access-log на каждый запрос (полноценное логирование платформы).
pub async fn access_log(
    axum::extract::State(state): axum::extract::State<svod_kernel::AppState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let start = Instant::now();
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let headers = req.headers().clone();
    let conn = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0);
    let req_id = uuid::Uuid::new_v4().simple().to_string();

    let resp = next.run(req).await;

    let who = current_user(&state, &headers).await;
    tracing::info!(
        target: "access",
        req_id = %req_id,
        method = %method,
        path = %path,
        status = resp.status().as_u16(),
        ms = start.elapsed().as_millis() as u64,
        ip = %client_ip(&headers, conn),
        user = %who,
        ua = %user_agent(&headers),
        "request"
    );
    resp
}

#[cfg(test)]
mod tests {
    use super::{Verdict, detect, verdict};

    /// Сигнатуры в АДРЕСЕ по-прежнему отклоняются: там им взяться неоткуда.
    #[test]
    fn совпадение_в_адресе_отклоняет_запрос() {
        let hit = detect("/api/v1/files/../../etc/passwd");
        assert!(hit.is_some(), "обход каталога в адресе распознан");
        assert_eq!(verdict(hit, None), Verdict::Reject("path_traversal"));
    }

    /// Совпадение в ТЕЛЕ только наблюдаем. Это и есть суть правки: до неё
    /// сообщение со словами «файл ../src/main.rs» отправить было нельзя.
    #[test]
    fn совпадение_в_теле_только_наблюдаем() {
        for text in [
            "смотри файл ../src/main.rs",
            "выполни TOK=$(cat secret)",
            "в тесте стоит sleep(5), поэтому медленно",
            "глянь information_schema.tables",
            "открой консоль, там javascript: и дальше код",
        ] {
            let hit = detect(text);
            assert!(hit.is_some(), "фильтр всё ещё видит сигнатуру в «{text}»");
            assert!(
                matches!(verdict(None, hit), Verdict::Observe(_)),
                "но запрос не отклоняется: «{text}»"
            );
        }
    }

    /// Мирный текст не трогаем вовсе.
    #[test]
    fn обычный_текст_проходит_без_отметок() {
        assert_eq!(detect("Проверил замер на GPU, всё сходится"), None);
        assert_eq!(verdict(None, None), Verdict::Pass);
    }

    /// Адрес важнее тела: если совпало и там и там, отказ по адресу.
    #[test]
    fn адрес_важнее_тела() {
        assert_eq!(
            verdict(Some("xss"), Some("sqli")),
            Verdict::Reject("xss"),
            "решает адрес"
        );
    }
}
