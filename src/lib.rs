//! Application startup wrapper: what goes into a running application.
//!
//! Everything here is common to any axum application: validate manifests, prepare storage, register
//! and connect services, apply settings, build the router, add security and access-log layers, gate
//! Swagger, and provide health checks.
//!
//! Product-specific inputs: the product itself (plugin set, field schema, role model), its
//! accumulated migrations, if any, and the spec title.
//!
//! This is a separate crate, not part of the core: the core is a dictionary and loader and should
//! not impose a web stack. A product with a different publishing method can write its own wrapper
//! without changing the platform; products using axum need not copy eight hundred lines into every
//! new project.
mod admission;
pub mod http;
pub mod live;
pub mod security;
pub mod storage;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use axum::extract::Request;
use axum::middleware::{self, Next};
use axum::{Router, routing::get};
use utoipa_swagger_ui::SwaggerUi;

use svod_kernel::AppState;
use svod_kernel::config::Config;
use svod_kernel::product::Product;
use svod_kernel::session::{CurrentUser, SessionLayer, SessionLayerHost};

/// The same set of static modules at startup and export, without storage.
pub fn product_registry(
    product: &dyn Product,
    disabled: Vec<String>,
) -> anyhow::Result<svod_kernel::plugin::PluginRegistry> {
    let mut registry = svod_kernel::plugin::PluginRegistry::new(disabled);
    for plugin in product.plugins() {
        registry.register(plugin);
    }
    let problems = registry.check_manifests();
    if !problems.is_empty() {
        anyhow::bail!("plugin composition errors:\n  {}", problems.join("\n  "));
    }
    Ok(registry)
}

/// Builds the router and address from the configuration and product composition.
pub async fn build_app(
    cfg: Config,
    product: &dyn Product,
    // The product HOST version (`env!("CARGO_PKG_VERSION")` from its crate): this is what `/config`
    // reports and what a deployment tagged with the version records.
    product_version: &'static str,
    product_migrations: Option<diesel_migrations::EmbeddedMigrations>,
    api_doc: utoipa::openapi::OpenApi,
) -> anyhow::Result<(Router, SocketAddr)> {
    let (app, addr, _) =
        build_app_with_state(cfg, product, product_version, product_migrations, api_doc).await?;
    Ok((app, addr))
}

/// Build the HTTP app and return its services for process shutdown.
pub async fn build_app_with_state(
    cfg: Config,
    product: &dyn Product,
    product_version: &'static str,
    product_migrations: Option<diesel_migrations::EmbeddedMigrations>,
    api_doc: utoipa::openapi::OpenApi,
) -> anyhow::Result<(Router, SocketAddr, AppState)> {
    // rustls 0.23 requires a process-wide crypto provider (for SMTP TLS modes). Installation is
    // idempotent: a repeated install returns `Err`, which we ignore.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    if cfg.seed_demo_data {
        tracing::warn!("SEED_DEMO_DATA on — seeding demo data (NOT for prod)");
    } else {
        tracing::info!("demo data disabled — clean install, no demo accounts");
    }
    // Installation facts: any plugin that needs them (demo mode, production invariants, initial
    // setup screen) can query them, instead of receiving a dozen arguments from the wrapper.

    // The application passes the host the object schema and role model.
    tracing::info!("product: {} ({})", product.id(), product.name());

    let registry = Arc::new(product_registry(product, cfg.plugins_disabled.clone())?);

    let storage =
        storage::prepare(&cfg, product.storage_mode(), product_migrations, &registry).await?;

    let mut platform = svod_kernel::platform::Platform::new();
    let mut database = false;
    if let Some(storage) = storage {
        if let Some(pool) = storage.pool() {
            platform.add_readiness_probe(Arc::new(http::PostgresReadiness(pool.clone())));
            database = true;
        }
        platform.provide(Arc::new(storage));
    }
    platform.provide::<svod_kernel::product::ProductInfo>(Arc::new(
        svod_kernel::product::ProductInfo {
            id: product.id(),
            name: product.name(),
            version: product_version,
        },
    ));
    // Installation facts: any plugin that needs them (demo mode, production invariants, initial
    // setup screen) queries them from the registry, not from process-wide statics.
    platform.provide::<svod_kernel::platform::Install>(Arc::new(svod_kernel::platform::Install {
        prod_mode: cfg.prod_mode,
        demo_data: cfg.seed_demo_data,
        database,
        cors_locked: cfg.cors_allowed_origins.is_some(),
    }));
    platform.provide::<svod_kernel::platform::EnabledPlugins>(Arc::new(
        svod_kernel::platform::EnabledPlugins(registry.enabled_ids()),
    ));
    // The role model is stored in the instance registry so permissions do not overlap.
    platform.provide::<svod_kernel::authz::RoleModel>(Arc::new(product.role_model()));
    // The plugin registry is a service too: the settings section uses it to dispatch changed
    // settings to plugins at runtime (`Plugin::configure`). This used to be handled by a separate
    // core seam that was no longer maintained, so saved settings only took effect after a restart.
    platform.provide::<svod_kernel::plugin::PluginRegistry>(registry.clone());
    // The product field schema is a service, not a global: both storage (for normalizing product
    // fields) and catalog handlers get it from the registry.
    platform.provide::<svod_kernel::domain::schema::ObjectSchema>(Arc::new(product.schema()));
    platform.provide::<SessionLayerHost>(Arc::new(SessionLayerHost));
    registry.provide_ports_all(&mut platform).await?;

    // Validate manifests against reality BEFORE connecting seams or dispatching settings.
    // Otherwise, a missing dependency surfaces as a panic inside another plugin instead of a clear
    // startup error.
    let problems = registry.check_ports(&platform);
    if !problems.is_empty() {
        anyhow::bail!(
            "plugin dependencies not satisfied:\n  {}",
            problems.join("\n  ")
        );
    }

    let state: AppState = Arc::new(platform);

    // Plugins receive a settings snapshot with environment variables applied. If the settings
    // module is disabled, the host still starts without it.
    let eff = svod_kernel::settings_snapshot::current(&state);

    // Platform seams are provided by the plugins THEMSELVES: the host does not know which plugin
    // provides the people directory, value suggestions, authorship transfer, or notification
    // delivery.
    registry.wire_all(&state);
    // Dispatch settings to plugins: each plugin retrieves its own settings (`Plugin::configure`).
    // The host no longer needs to know what authentication, MDM, or the bus requires.
    registry.configure_all(&state, &eff);

    // Publishing topology (behind a reverse proxy):
    //   frontend → /            (SPA)
    //   API      → /api/v1/*
    //   Swagger  → /api/swagger
    // Keycloak is on a separate domain. Swagger UI + openapi.json. In production (`PROD_MODE`),
    // access is gated by admin authentication; in dev/demo it is open without login (useful for
    // inspecting the API contract locally).
    const SPEC: &str = "/api/swagger/openapi.json";
    let mut api_doc = api_doc;
    api_doc.merge(registry.enabled_openapi());
    let swagger = if let Some(publish) = state.get::<dyn svod_kernel::plugin::LiveOpenApi>() {
        let base = Arc::new(api_doc);
        let services = state.clone();
        Router::new()
            .merge(SwaggerUi::new("/api/swagger").config(utoipa_swagger_ui::Config::new([SPEC])))
            .route(
                SPEC,
                get(move |CurrentUser(user): CurrentUser| {
                    let base = base.clone();
                    let services = services.clone();
                    let publish = publish.clone();
                    async move {
                        let mut spec = (*base).clone();
                        publish.extend(&services, &user, &mut spec).await?;
                        Ok::<_, svod_kernel::error::AppError>((
                            [(axum::http::header::CACHE_CONTROL, "private, no-store")],
                            axum::Json(spec),
                        ))
                    }
                }),
            )
            .with_state(state.clone())
    } else {
        Router::new().merge(SwaggerUi::new("/api/swagger").url(SPEC, api_doc))
    };
    let swagger = if cfg.prod_mode {
        swagger.layer(middleware::from_fn(crate::http::require_admin))
    } else {
        swagger
    };

    // Plugin registry: plugins disabled in the config (`PLUGINS_DISABLED`) are not mounted. The
    // list of enabled plugins is sent to the frontend (`/config`).
    tracing::info!("plugins enabled: {}", registry.enabled_ids().join(", "));

    // `/api/v1` is built ENTIRELY from the routers of enabled plugins: the wrapper has no routes of
    // its own. Shared state is applied once.
    let mut api_v1 = Router::new();
    for plugin in registry.enabled() {
        let component = plugin.manifest().id;
        api_v1 = api_v1.merge(plugin.routes().layer(middleware::from_fn(
            move |request: Request, next: Next| async move {
                let started = Instant::now();
                let response = next.run(request).await;
                svod_kernel::telemetry::observe(
                    "plugin_static",
                    component,
                    started.elapsed(),
                    response.status().as_u16() < 400,
                );
                response
            },
        )));
    }
    let api_v1 = api_v1.with_state(state.clone());
    // Product layers wrap all plugin routes but sit inside the shared security and access-log
    // layers, so requests rejected by the product are logged too.
    let api_v1 = product.layer(api_v1, &state);

    let admission = admission::Admission::new();
    let app = Router::new()
        .nest("/api/v1", api_v1)
        .merge(swagger)
        // `access_log` wraps `inject_guard`, so its rejections are logged too. Live change
        // notifications sit inside the guard: only requests that pass validation reach the bus, and
        // only successful ones.
        .layer(middleware::from_fn_with_state(
            state.clone(),
            crate::live::announce_changes,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            crate::security::inject_guard,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            crate::security::access_log,
        ))
        .layer(middleware::from_fn_with_state(
            (admission.clone(), state.clone()),
            crate::admission::identity,
        ));

    // The managed session is needed by the logs and Swagger admin gate. CORS and trace stay
    // outside: preflight requests do not need a session, and trace sees layer rejections too.
    let (app, cors_headers) = match state.get::<dyn SessionLayer>() {
        Some(layer) => (layer.wrap(app, &state), layer.request_headers()),
        None => (app, Vec::new()),
    };
    let app = app
        // Probes must remain available when session storage is degraded.
        .route("/healthz", get(crate::http::healthz))
        .route("/livez", get(crate::http::healthz))
        .route(
            "/readyz",
            get(crate::http::readyz).with_state(state.clone()),
        )
        .layer(middleware::from_fn_with_state(
            admission,
            crate::admission::admit,
        ))
        .layer(crate::http::build_cors_with_headers(
            cfg.cors_allowed_origins.as_deref(),
            cors_headers,
        ))
        .layer(middleware::from_fn(crate::admission::correlate));

    Ok((app, cfg.bind_addr, state))
}
