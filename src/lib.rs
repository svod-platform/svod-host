//! Обвязка запуска: из чего собирается работающее приложение.
//!
//! Здесь всё, что одинаково у любого продукта на axum: проверка манифестов,
//! подготовка хранилища, регистрация и подключение служб, применение настроек,
//! сборка роутера, слои безопасности и журнала, гейт
//! Swagger, проверки живости.
//!
//! Продуктовое приходит параметрами: сам продукт (состав плагинов, схема полей,
//! модель ролей), его накопленные миграции, если они есть, и заголовок спеки.
//!
//! Крейт отдельный, а не часть ядра: ядро — словарь и загрузчик, оно не должно
//! навязывать веб-стек. Продукт с другим способом публикации напишет свою
//! обвязку, не трогая платформу; а тем, кого axum устраивает, не придётся
//! копировать восемьсот строк в каждый новый проект.
pub mod http;
pub mod live;
pub mod security;
pub mod storage;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::middleware::{self};
use axum::{Router, routing::get};
use tower_http::trace::TraceLayer;
use utoipa_swagger_ui::SwaggerUi;

use svod_kernel::AppState;
use svod_kernel::config::Config;
use svod_kernel::product::Product;
use svod_kernel::session::{CurrentUser, SessionLayer, SessionLayerHost};

/// Собирает роутер и адрес из конфигурации и состава продукта.
pub async fn build_app(
    cfg: Config,
    product: &dyn Product,
    // Версия ХОСТА продукта (env!("CARGO_PKG_VERSION") его крейта): именно её
    // показывает /config и штампует выкат из тега.
    product_version: &'static str,
    product_migrations: Option<diesel_migrations::EmbeddedMigrations>,
    api_doc: utoipa::openapi::OpenApi,
) -> anyhow::Result<(Router, SocketAddr)> {
    // rustls 0.23 требует процессного crypto-провайдера (для TLS-режимов SMTP).
    // Идемпотентно: повторная установка возвращает Err — игнорируем.
    let _ = rustls::crypto::ring::default_provider().install_default();

    if cfg.seed_demo_data {
        tracing::warn!("SEED_DEMO_DATA on — seeding demo data (NOT for prod)");
    } else {
        tracing::info!("demo data disabled — clean install, no demo accounts");
    }
    // Факты установки: их спрашивает любой плагин, которому они нужны (демо-режим,
    // прод-инварианты, экран первичной настройки), — вместо десятка аргументов от
    // оболочки.

    // Продуктовая часть: схема полей объекта и модель ролей. Это и есть то, чем
    // один продукт платформы отличается от другого.
    tracing::info!("product: {} ({})", product.id(), product.name());

    let mut registry = svod_kernel::plugin::PluginRegistry::new(cfg.plugins_disabled.clone());
    for plugin in product.plugins() {
        registry.register(plugin);
    }
    // Несовместимая сборка не должна накатывать миграции.
    let problems = registry.check_manifests();
    if !problems.is_empty() {
        anyhow::bail!("ошибки состава плагинов:\n  {}", problems.join("\n  "));
    }
    let registry = Arc::new(registry);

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
    // Факты установки: их спрашивает любой плагин, которому они нужны (демо-режим,
    // прод-инварианты, экран первичной настройки) — из реестра, а не из статики
    // процесса.
    platform.provide::<svod_kernel::platform::Install>(Arc::new(svod_kernel::platform::Install {
        prod_mode: cfg.prod_mode,
        demo_data: cfg.seed_demo_data,
        database,
        cors_locked: cfg.cors_allowed_origins.is_some(),
    }));
    platform.provide::<svod_kernel::platform::EnabledPlugins>(Arc::new(
        svod_kernel::platform::EnabledPlugins(registry.enabled_ids()),
    ));
    // Модель ролей продукта: какие роли есть и что каждая может. Служба, а не
    // глобал: у Репозитория роли другие, и в одном процессе они не должны
    // мешать друг другу.
    platform.provide::<svod_kernel::authz::RoleModel>(Arc::new(product.role_model()));
    // Реестр плагинов — тоже служба: по нему раздел настроек раздаёт
    // изменившиеся настройки плагинам на лету (`Plugin::configure`). Раньше это
    // делал отдельный шов ядра, который перестали закрывать, — и сохранённые
    // настройки применялись только после перезапуска.
    platform.provide::<svod_kernel::plugin::PluginRegistry>(registry.clone());
    // Схема полей продукта — служба, а не глобал: её берут из реестра и
    // хранилище (нормализация продуктовых полей), и обработчики каталога.
    platform.provide::<svod_kernel::domain::schema::ObjectSchema>(Arc::new(product.schema()));
    platform.provide::<SessionLayerHost>(Arc::new(SessionLayerHost));
    registry.provide_ports_all(&mut platform).await?;

    // Манифесты сверяются с реальностью ДО подключения швов и раздачи настроек:
    // иначе несобранная зависимость всплывает паникой внутри чужого плагина, а
    // не внятным сообщением при старте.
    let problems = registry.check_ports(&platform);
    if !problems.is_empty() {
        anyhow::bail!(
            "зависимости плагинов не удовлетворены:\n  {}",
            problems.join("\n  ")
        );
    }

    let state: AppState = Arc::new(platform);

    // ЕЛК/MDM/ESB конфигурируются в админке (БД) + env-override. Берём эффективные
    // настройки (БД ∪ env) и инициализируем интеграционные модули из них; дальше
    // сохранение настроек в админке переинициализирует их на лету.
    // Эффективные настройки — из снимка в реестре: обвязка не знает, какой
    // плагин их собирает, и продукт без раздела настроек тоже поднимется.
    let eff = svod_kernel::settings_snapshot::current(&state);

    // Швы платформы закрывают САМИ плагины: хост не знает, кто даёт справочник
    // людей, подсказки значений, перенос авторства или рассылку уведомлений.
    registry.wire_all(&state);
    // Настройки раздаём плагинам: каждый достаёт своё сам (`Plugin::configure`).
    // Хост больше не знает, что нужно входу, MDM или шине.
    registry.configure_all(&state, &eff);

    // Схема публикации (за reverse-proxy):
    //   frontend → /            (SPA)
    //   API      → /api/v1/*
    //   Swagger  → /api/swagger
    // Keycloak вынесен на отдельный домен.
    // Swagger UI + openapi.json. В проде (PROD_MODE) — за admin-гейтом; в dev/демо
    // открыт без входа (удобно смотреть контракт API локально).
    const SPEC: &str = "/api/swagger/openapi.json";
    let swagger = if let Some(publish) = state.get::<dyn svod_kernel::plugin::LiveOpenApi>() {
        let mut doc = api_doc;
        doc.merge(registry.enabled_openapi());
        let base = Arc::new(doc);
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

    // Реестр плагинов: выключенные из конфига (PLUGINS_DISABLED) не монтируются.
    // Список включённых уходит на фронт (/config).
    tracing::info!("plugins enabled: {}", registry.enabled_ids().join(", "));

    // `/api/v1` собирается ЦЕЛИКОМ из роутеров включённых плагинов: своих
    // маршрутов у оболочки не осталось. Общее состояние применяется один раз.
    let api_v1 = registry.router().with_state(state.clone());
    // Слои продукта — поверх маршрутов всех плагинов, но внутри общей защиты и
    // журнала доступа: отклонённое продуктом тоже попадает в журнал.
    let api_v1 = product.layer(api_v1, &state);

    let app = Router::new()
        .route("/healthz", get(crate::http::healthz))
        .route(
            "/readyz",
            get(crate::http::readyz).with_state(state.clone()),
        )
        .nest("/api/v1", api_v1)
        .merge(swagger)
        // access_log снаружи inject_guard: в журнал попадают и его отказы.
        // Оповещение об изменениях (live): внутри защиты — до шины доходят только
        // запросы, прошедшие проверку, и только успешные.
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
        ));

    // Управляемая сессия нужна журналам и admin-гейту Swagger. CORS и trace
    // остаются снаружи: preflight не требует сессии, а trace видит и отказы слоя.
    let (app, cors_headers) = match state.get::<dyn SessionLayer>() {
        Some(layer) => (layer.wrap(app, &state), layer.request_headers()),
        None => (app, Vec::new()),
    };
    let app = app
        .layer(crate::http::build_cors_with_headers(
            cfg.cors_allowed_origins.as_deref(),
            cors_headers,
        ))
        .layer(TraceLayer::new_for_http());

    Ok((app, cfg.bind_addr))
}
