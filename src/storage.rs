//! Open the product storage: migrations, pool, and mode selection.
//!
//! This module only handles where the data lives and how to prepare it. The plugin that owns the
//! data knows which tables exist, what rows they contain, and which queries to run. It receives a
//! ready-to-use `Storage` handle and provides its own port implementations
//! (`Plugin::provide_ports`).
//!
//! **What was here before.** `PgRepo`, implementing thirteen ports for eight plugins, its in-memory
//! counterpart `MemoryRepo`, and the aggregate `FullStore` trait listing them all amounted to 3.6
//! thousand lines that had to be changed whenever a plugin added its own tables.
use diesel_async::pooled_connection::AsyncDieselConnectionManager;
use diesel_async::pooled_connection::deadpool::Pool;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use diesel_migrations::{EmbeddedMigrations, MigrationHarness};

use svod_kernel::config::Config;
use svod_kernel::error::{ApiResult, AppError};
use svod_kernel::migrations::Migration;
use svod_kernel::platform::Port;
use svod_kernel::plugin::PluginRegistry;
use svod_kernel::storage::{Storage, StorageMode, internal};

// Modules supply migrations through `Plugin::migrations`. Application migrations are passed
// separately to preserve the order of changes already applied.

pub(crate) async fn prepare(
    cfg: &Config,
    mode: StorageMode,
    product_migrations: Option<EmbeddedMigrations>,
    registry: &PluginRegistry,
) -> anyhow::Result<Option<Storage>> {
    if mode == StorageMode::PluginManaged {
        anyhow::ensure!(
            product_migrations.is_none(),
            "build with plugin storage passed product SQL migrations to the host"
        );
        for plugin in registry.enabled() {
            let manifest = plugin.manifest();
            anyhow::ensure!(
                !manifest.requires.contains(&Storage::NAME),
                "plugin “{}” requires port “{}”, but storage provides plugins",
                manifest.id,
                Storage::NAME
            );
            anyhow::ensure!(
                plugin.migrations().is_empty(),
                "plugin “{}” passed SQL migrations to the host",
                manifest.id
            );
        }
        return Ok(None);
    }

    let plugin_migrations = if cfg.database_url.is_some() {
        registry.migrations()
    } else {
        Vec::new()
    };
    open_with_plugin_migrations(
        cfg.database_url.as_ref(),
        cfg.db_pool_max_size,
        cfg.prod_mode,
        cfg.seed_demo_data,
        product_migrations,
        &plugin_migrations,
    )
    .await
    .map(Some)
}

/// Open storage according to the configuration.
///
/// `Some(url)` — Postgres: apply product migrations and create a pool. `None` — in-memory: it lives
/// in a single pod process, so it is forbidden in production (otherwise, replicas would diverge in
/// state).
pub async fn open(
    database_url: Option<&String>,
    pool_max_size: Option<usize>,
    prod_mode: bool,
    seed_demo: bool,
    product_migrations: Option<EmbeddedMigrations>,
) -> anyhow::Result<Storage> {
    open_with_plugin_migrations(
        database_url,
        pool_max_size,
        prod_mode,
        seed_demo,
        product_migrations,
        &[],
    )
    .await
}

async fn open_with_plugin_migrations(
    database_url: Option<&String>,
    pool_max_size: Option<usize>,
    prod_mode: bool,
    seed_demo: bool,
    product_migrations: Option<EmbeddedMigrations>,
    plugin_migrations: &[(&'static str, &'static [Migration])],
) -> anyhow::Result<Storage> {
    match database_url {
        Some(url) => {
            tracing::info!("DATABASE_URL set — Postgres storage (diesel-async)");
            if product_migrations.is_some() || !plugin_migrations.is_empty() {
                migrate(url, product_migrations, plugin_migrations)
                    .await
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
            }
            let manager = AsyncDieselConnectionManager::<AsyncPgConnection>::new(url);
            let mut builder = Pool::builder(manager);
            if let Some(n) = pool_max_size {
                builder = builder.max_size(n);
            }
            let pool = builder.build()?;
            tracing::info!("Postgres pool ready (max_size={})", pool.status().max_size);
            Ok(Storage::Postgres(pool))
        }
        None if prod_mode => anyhow::bail!(
            "PROD_MODE=true but DATABASE_URL is not set: the in-memory store \
             is not shared across replicas. Set DATABASE_URL (a shared Postgres)."
        ),
        None => {
            tracing::warn!("DATABASE_URL not set — in-memory store (demo, single-instance ONLY)");
            Ok(Storage::Memory { seed_demo })
        }
    }
}

async fn migrate(
    url: &str,
    product_migrations: Option<EmbeddedMigrations>,
    plugin_migrations: &[(&'static str, &'static [Migration])],
) -> ApiResult<()> {
    // A single session holds the lock until both phases finish.
    let mut conn = migration_connection(url).await?;
    if let Some(migrations) = product_migrations {
        conn = run_migrations(conn, migrations).await?;
    }
    if !plugin_migrations.is_empty() {
        let count = run_plugin_migrations(&mut conn, plugin_migrations).await?;
        if count > 0 {
            tracing::info!("plugin migrations applied: {count}");
        }
    }
    Ok(())
}

async fn migration_connection(url: &str) -> ApiResult<AsyncPgConnection> {
    const LOCK_KEY: i64 = i64::from_be_bytes(*b"SVODmig1");
    // A connection is reserved for migrations. Closing the session releases the lock.
    let mut conn = AsyncPgConnection::establish(url).await.map_err(internal)?;
    diesel::sql_query("SELECT pg_advisory_lock($1)")
        .bind::<diesel::sql_types::BigInt, _>(LOCK_KEY)
        .execute(&mut conn)
        .await
        .map_err(internal)?;
    Ok(conn)
}

/// Apply unapplied shared product migrations in order (at startup).
async fn run_migrations(
    conn: AsyncPgConnection,
    migrations: EmbeddedMigrations,
) -> ApiResult<AsyncPgConnection> {
    use diesel_async::async_connection_wrapper::AsyncConnectionWrapper;

    let mut wrapper = AsyncConnectionWrapper::<AsyncPgConnection>::from(conn);
    tokio::task::spawn_blocking(move || {
        let applied = wrapper
            .run_pending_migrations(migrations)
            .map_err(|e| AppError::Internal(format!("migrations: {e}")))?;
        for m in &applied {
            tracing::info!("migration applied {}", m);
        }
        Ok(wrapper.into_inner())
    })
    .await
    .map_err(internal)?
}

/// Apply plugin migrations.
///
/// Diesel applies shared product migrations (`run_migrations`); this runner applies tables supplied
/// by plugins. It tracks them in `plugin_migrations` and applies only pending migrations, in
/// ascending version order.
pub async fn apply_plugin_migrations(
    url: &str,
    sets: &[(&'static str, &'static [Migration])],
) -> ApiResult<usize> {
    let mut conn = migration_connection(url).await?;
    run_plugin_migrations(&mut conn, sets).await
}

async fn run_plugin_migrations(
    conn: &mut AsyncPgConnection,
    sets: &[(&'static str, &'static [Migration])],
) -> ApiResult<usize> {
    conn.batch_execute(
        "CREATE TABLE IF NOT EXISTS plugin_migrations (
             plugin TEXT NOT NULL,
             version TEXT NOT NULL,
             applied_at TIMESTAMPTZ NOT NULL DEFAULT now(),
             PRIMARY KEY (plugin, version)
         )",
    )
    .await
    .map_err(internal)?;

    let mut applied_total = 0usize;
    for (plugin, migrations) in sets {
        let done: Vec<String> =
            diesel::sql_query("SELECT version FROM plugin_migrations WHERE plugin = $1")
                .bind::<diesel::sql_types::Text, _>(*plugin)
                .load::<AppliedVersion>(conn)
                .await
                .map_err(internal)?
                .into_iter()
                .map(|r| r.version)
                .collect();

        for m in svod_kernel::migrations::pending(migrations, &done) {
            // Marker: the table already exists (created by shared migrations on an existing
            // installation). Record the migration as applied, but do NOT execute it. Moving tables
            // to plugins does not affect the live database.
            let body = match m.baseline {
                Some(table) if table_exists(conn, table).await? => {
                    tracing::info!(
                        "plugin migration {plugin}/{} — table “{table}” already exists; marked as applied",
                        m.version
                    );
                    String::new()
                }
                _ => format!("{};", m.sql),
            };
            // Apply the migration and record it in one transaction; otherwise, a failed migration
            // could be left marked as applied or applied again.
            let sql = format!(
                "BEGIN; {} INSERT INTO plugin_migrations (plugin, version) VALUES ('{}', '{}'); COMMIT;",
                body,
                plugin.replace('\'', "''"),
                m.version.replace('\'', "''")
            );
            conn.batch_execute(&sql).await.map_err(|e| {
                AppError::Internal(format!("migration {plugin}/{}: {e}", m.version))
            })?;
            tracing::info!("plugin migration applied {plugin}/{}", m.version);
            applied_total += 1;
        }
    }
    Ok(applied_total)
}

/// Whether the table already exists in the current schema.
async fn table_exists(conn: &mut AsyncPgConnection, table: &str) -> ApiResult<bool> {
    #[derive(diesel::QueryableByName)]
    struct Exists {
        #[diesel(sql_type = diesel::sql_types::Bool)]
        found: bool,
    }

    let row: Exists = diesel::sql_query(
        "SELECT EXISTS (SELECT 1 FROM information_schema.tables
         WHERE table_schema = ANY (current_schemas(false)) AND table_name = $1) AS found",
    )
    .bind::<diesel::sql_types::Text, _>(table)
    .get_result(conn)
    .await
    .map_err(internal)?;
    Ok(row.found)
}

#[derive(diesel::QueryableByName)]
struct AppliedVersion {
    #[diesel(sql_type = diesel::sql_types::Text)]
    version: String,
}
