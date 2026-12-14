use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use anyhow::Context;
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
    response::Response,
};
use svod_host::build_app;
use svod_kernel::{
    AppState,
    authz::RoleModel,
    config::Config,
    domain::schema::ObjectSchema,
    migrations::Migration,
    platform::{Platform, Port, ReadinessProbe},
    plugin::{Plugin, PluginManifest},
    product::Product,
    storage::{Storage, StorageMode},
};
use tower::ServiceExt;

const PRODUCT_MIGRATIONS: diesel_migrations::EmbeddedMigrations =
    diesel_migrations::embed_migrations!("tests/fixtures/migrations");

#[derive(Clone)]
struct TestProduct {
    kernel: &'static str,
    migrations: &'static [Migration],
    storage_mode: StorageMode,
    requires_host_storage: bool,
    readiness: Vec<Arc<dyn ReadinessProbe>>,
}

impl Default for TestProduct {
    fn default() -> Self {
        Self {
            kernel: "*",
            migrations: &[],
            storage_mode: StorageMode::HostManaged,
            requires_host_storage: true,
            readiness: Vec::new(),
        }
    }
}

impl Product for TestProduct {
    fn id(&self) -> &'static str {
        "startup-test"
    }

    fn name(&self) -> &'static str {
        self.id()
    }

    fn schema(&self) -> ObjectSchema {
        ObjectSchema {
            product: self.id(),
            object_types: vec![],
            groups: vec![],
            fields: vec![],
        }
    }

    fn role_model(&self) -> RoleModel {
        RoleModel {
            roles: vec![],
            anonymous: "guest",
            default: "guest",
        }
    }

    fn plugins(&self) -> Vec<Box<dyn Plugin>> {
        vec![Box::new(TestPlugin(self.clone()))]
    }

    fn storage_mode(&self) -> StorageMode {
        self.storage_mode
    }
}

struct TestPlugin(TestProduct);

#[async_trait::async_trait]
impl Plugin for TestPlugin {
    fn manifest(&self) -> PluginManifest {
        PluginManifest {
            id: "probe",
            name: "Проверка запуска",
            version: "0.1.0",
            kernel: self.0.kernel,
            deps: &[],
            default_enabled: true,
            requires: if self.0.requires_host_storage {
                &[Storage::NAME]
            } else {
                &[]
            },
            provides: &[],
            features: &[],
        }
    }

    fn routes(&self) -> Router<AppState> {
        Router::new().route("/probe", axum::routing::get(|| async { "ok" }))
    }

    fn migrations(&self) -> &'static [Migration] {
        self.0.migrations
    }

    async fn provide_ports(&self, platform: &mut Platform) -> anyhow::Result<()> {
        if self.0.requires_host_storage {
            anyhow::ensure!(
                platform.get::<Storage>().is_some(),
                "отсутствует хранилище хоста"
            );
        } else {
            anyhow::ensure!(
                platform.get::<Storage>().is_none(),
                "сборка получила хранилище хоста"
            );
        }
        for readiness in &self.0.readiness {
            platform.add_readiness_probe(readiness.clone());
        }
        Ok(())
    }
}

fn config(prod_mode: bool) -> Config {
    Config {
        product: "startup-test".into(),
        bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        database_url: None,
        db_pool_max_size: None,
        redis_url: None,
        prod_mode,
        cors_allowed_origins: None,
        seed_demo_data: false,
        plugins_disabled: vec![],
    }
}

async fn probe(app: &Router, path: &str) -> anyhow::Result<Response> {
    let request = Request::get(path).body(Body::empty())?;
    Ok(app.clone().oneshot(request).await?)
}

struct FlagProbe(AtomicBool);

#[async_trait::async_trait]
impl ReadinessProbe for FlagProbe {
    async fn is_ready(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

#[tokio::test]
async fn сборка_без_postgres_использует_пробы_плагинов() -> anyhow::Result<()> {
    let check = Arc::new(FlagProbe(AtomicBool::new(true)));
    let product = TestProduct {
        storage_mode: StorageMode::PluginManaged,
        requires_host_storage: false,
        readiness: vec![Arc::new(FlagProbe(AtomicBool::new(true))), check.clone()],
        ..TestProduct::default()
    };
    let (app, _) = build_app(
        config(true),
        &product,
        "0.1.0",
        None,
        utoipa::openapi::OpenApiBuilder::new().build(),
    )
    .await?;

    assert_eq!(probe(&app, "/readyz").await?.status(), StatusCode::OK);
    check.0.store(false, Ordering::SeqCst);
    assert_eq!(
        probe(&app, "/readyz").await?.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(probe(&app, "/healthz").await?.status(), StatusCode::OK);
    check.0.store(true, Ordering::SeqCst);
    assert_eq!(probe(&app, "/readyz").await?.status(), StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn сборка_без_postgres_отклоняет_зависимости_и_миграции_хоста() -> anyhow::Result<()> {
    let mut product = TestProduct {
        storage_mode: StorageMode::PluginManaged,
        ..TestProduct::default()
    };
    for (migrations, expected) in [
        (None, "плагин «probe» требует порт «HostStorage»"),
        (
            Some(PRODUCT_MIGRATIONS),
            "передала хосту SQL-миграции продукта",
        ),
    ] {
        let err = build_app(
            config(true),
            &product,
            "0.1.0",
            migrations,
            utoipa::openapi::OpenApiBuilder::new().build(),
        )
        .await
        .err()
        .with_context(|| format!("ожидалась ошибка: {expected}"))?;
        assert!(err.to_string().contains(expected), "{err}");
    }
    product.requires_host_storage = false;
    const PLUGIN_MIGRATIONS: &[Migration] = &[Migration::new("01", "SELECT 1")];
    product.migrations = PLUGIN_MIGRATIONS;
    let err = build_app(
        config(true),
        &product,
        "0.1.0",
        None,
        utoipa::openapi::OpenApiBuilder::new().build(),
    )
    .await
    .err()
    .context("сборка приняла SQL-миграции плагина")?;
    assert!(
        err.to_string()
            .contains("плагин «probe» передал хосту SQL-миграции"),
        "{err}"
    );
    Ok(())
}

#[tokio::test]
async fn несовместимый_плагин_обнаруживается_до_проверки_хранилища() -> anyhow::Result<()> {
    let err = build_app(
        config(true),
        &TestProduct {
            kernel: ">=99",
            ..TestProduct::default()
        },
        "0.1.0",
        None,
        utoipa::openapi::OpenApiBuilder::new().build(),
    )
    .await
    .err()
    .context("сборка приняла несовместимый плагин")?;

    assert!(
        err.to_string().contains("«probe» 0.1.0 требует ядро"),
        "{err}"
    );
    Ok(())
}

#[tokio::test]
async fn совместимый_плагин_запускается_в_режиме_в_памяти() -> anyhow::Result<()> {
    let cfg = config(false);
    let bind_addr = cfg.bind_addr;
    let (app, addr) = build_app(
        cfg,
        &TestProduct::default(),
        "0.1.0",
        None,
        utoipa::openapi::OpenApiBuilder::new().build(),
    )
    .await?;

    assert_eq!(addr, bind_addr);
    let response = probe(&app, "/readyz").await?;
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 1024).await?;
    assert_eq!(body.as_ref(), br#"{"status":"ready"}"#);
    Ok(())
}

#[tokio::test]
async fn зависшее_подключение_к_базе_даёт_503() -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let mut cfg = config(true);
    cfg.database_url = Some(format!(
        "postgres://postgres@{}/test",
        listener.local_addr()?
    ));
    let (app, _) = build_app(
        cfg,
        &TestProduct::default(),
        "0.1.0",
        None,
        utoipa::openapi::OpenApiBuilder::new().build(),
    )
    .await?;

    let response = tokio::time::timeout(std::time::Duration::from_secs(3), probe(&app, "/readyz"))
        .await
        .context("проба готовности завершилась по своему тайм-ауту")??;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    Ok(())
}

#[tokio::test]
#[ignore = "требуется SVOD_TEST_DATABASE_URL с правом создать тестовую БД"]
async fn готовность_следит_за_postgres_а_живость_работает_без_него() -> anyhow::Result<()> {
    use diesel_async::{AsyncConnection, AsyncPgConnection, SimpleAsyncConnection};

    let url = std::env::var("SVOD_TEST_DATABASE_URL").context("адрес тестовой PostgreSQL")?;
    let mut control = AsyncPgConnection::establish(&url).await?;
    let name = format!("svod_ready_{}", uuid::Uuid::new_v4().simple());
    control
        .batch_execute(&format!("CREATE DATABASE {name}"))
        .await?;
    let (base, query) = url.split_once('?').unwrap_or((&url, ""));
    let (server, _) = base.rsplit_once('/').context("URL с именем базы")?;
    let mut cfg = config(true);
    cfg.database_url = Some(format!(
        "{server}/{name}{}",
        if query.is_empty() {
            String::new()
        } else {
            format!("?{query}")
        }
    ));
    let (app, _) = build_app(
        cfg,
        &TestProduct::default(),
        "0.1.0",
        None,
        utoipa::openapi::OpenApiBuilder::new().build(),
    )
    .await?;

    let initial = probe(&app, "/readyz").await?.status();
    control
        .batch_execute(&format!(
            "ALTER DATABASE {name} ALLOW_CONNECTIONS false;
             SELECT pg_terminate_backend(pid, 2000) FROM pg_stat_activity WHERE datname = '{name}';"
        ))
        .await?;
    let unavailable = probe(&app, "/readyz").await?.status();
    let alive = probe(&app, "/healthz").await?.status();
    control
        .batch_execute(&format!("ALTER DATABASE {name} ALLOW_CONNECTIONS true"))
        .await?;
    let recovered = probe(&app, "/readyz").await?.status();
    drop(app);
    control
        .batch_execute(&format!("DROP DATABASE {name} WITH (FORCE)"))
        .await?;

    assert_eq!(initial, StatusCode::OK);
    assert_eq!(unavailable, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(alive, StatusCode::OK);
    assert_eq!(recovered, StatusCode::OK);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "требуется SVOD_TEST_DATABASE_URL для тестовой PostgreSQL"]
async fn параллельный_запуск_применяет_каждую_миграцию_один_раз() -> anyhow::Result<()> {
    use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};

    const PLUGIN_MIGRATIONS: &[Migration] = &[Migration::new(
        "01",
        "SELECT pg_sleep(0.3); INSERT INTO migration_probe VALUES ('plugin')",
    )];
    let url = std::env::var("SVOD_TEST_DATABASE_URL").context("адрес тестовой PostgreSQL")?;
    let mut db = AsyncPgConnection::establish(&url).await?;
    let schema = format!("svod_test_{}", uuid::Uuid::new_v4().simple());
    db.batch_execute(&format!("CREATE SCHEMA {schema}")).await?;
    let sep = if url.contains('?') { '&' } else { '?' };
    let url = format!("{url}{sep}options=-csearch_path%3D{schema}");
    let mut cfg = config(true);
    cfg.database_url = Some(url.clone());
    let product = TestProduct {
        migrations: PLUGIN_MIGRATIONS,
        ..TestProduct::default()
    };
    let start = || {
        build_app(
            cfg.clone(),
            &product,
            "0.1.0",
            Some(PRODUCT_MIGRATIONS),
            utoipa::openapi::OpenApiBuilder::new().build(),
        )
    };
    let (first, second) = tokio::time::timeout(std::time::Duration::from_secs(15), async {
        tokio::join!(start(), start())
    })
    .await
    .context("два запуска завершились")?;
    drop(first.context("первый запуск")?);
    drop(second.context("второй запуск")?);

    const BROKEN: &[Migration] = &[Migration::new(
        "02",
        "INSERT INTO migration_probe VALUES ('rolled_back'); SELECT 1 / 0",
    )];
    const RETRY: &[Migration] = &[Migration::new(
        "02",
        "SELECT pg_sleep(0.3); INSERT INTO migration_probe VALUES ('retry')",
    )];
    let failed = svod_host::storage::apply_plugin_migrations(&url, &[("probe", BROKEN)])
        .await
        .err()
        .context("ошибочная миграция завершилась успешно")?;
    assert!(failed.to_string().contains("probe/02"), "{failed}");
    let sets = [("probe", RETRY)];
    let retry = || svod_host::storage::apply_plugin_migrations(&url, &sets);
    let (first, second) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(retry(), retry())
    })
    .await
    .context("повторные запуски не зависли на блокировке")?;
    let mut counts = [first?, second?];
    counts.sort();
    assert_eq!(counts, [0, 1]);

    #[derive(diesel::QueryableByName)]
    struct Step {
        #[diesel(sql_type = diesel::sql_types::Text)]
        step: String,
    }
    let steps = diesel::sql_query(format!(
        "SELECT step FROM {schema}.migration_probe ORDER BY step"
    ))
    .load::<Step>(&mut db)
    .await?
    .into_iter()
    .map(|row| row.step)
    .collect::<Vec<_>>();
    db.batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
        .await?;
    assert_eq!(steps, ["plugin", "product", "retry"]);
    Ok(())
}
