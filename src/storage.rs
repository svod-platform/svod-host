//! Открытие хранилища продукта: миграции, пул, выбор режима.
//!
//! Всё, что здесь есть, — это «где лежат данные и как их подготовить». Какие
//! таблицы существуют, какие строки в них и какие запросы к ним, знает не
//! оболочка, а плагин-владелец: он получает готовую ручку `Storage` и приносит
//! свои реализации портов сам (`Plugin::provide_ports`).
//!
//! **Что здесь было раньше.** Тип `PgRepo`, реализующий тринадцать портов
//! восьми плагинов, зеркальный ему `MemoryRepo` и трейт-агрегат `FullStore`,
//! перечисляющий их списком, — 3.6 тысячи строк, которые приходилось править
//! при добавлении любого плагина со своими таблицами.
use diesel_async::pooled_connection::AsyncDieselConnectionManager;
use diesel_async::pooled_connection::deadpool::Pool;
use diesel_async::{AsyncConnection, AsyncPgConnection};
use diesel_migrations::{EmbeddedMigrations, MigrationHarness};

use airegistry_kernel::error::{ApiResult, AppError};
use airegistry_kernel::storage::{Storage, internal};

// Общих миграций у платформы нет: таблицы привозят плагины
// (`Plugin::migrations`). Продукт может передать СВОИ — так у реестра ИИ
// остаётся его накопленная история, которую переписывать нельзя.

/// Открыть хранилище по конфигурации.
///
/// `Some(url)` — Postgres: применяем миграции продукта и строим пул.
/// `None` — in-memory: живёт в процессе одного пода, поэтому в проде запрещено
/// (иначе реплики разошлись бы состоянием).
pub async fn open(
    database_url: Option<&String>,
    pool_max_size: Option<usize>,
    prod_mode: bool,
    seed_demo: bool,
    product_migrations: Option<EmbeddedMigrations>,
) -> anyhow::Result<Storage> {
    match database_url {
        Some(url) => {
            tracing::info!("DATABASE_URL set — Postgres storage (diesel-async)");
            if let Some(m) = product_migrations {
                run_migrations(url, m)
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

/// Накатывает невыполненные общие миграции продукта по порядку (при старте).
async fn run_migrations(url: &str, migrations: EmbeddedMigrations) -> ApiResult<()> {
    use diesel_async::async_connection_wrapper::AsyncConnectionWrapper;

    let conn = AsyncPgConnection::establish(url).await.map_err(internal)?;
    let mut wrapper = AsyncConnectionWrapper::<AsyncPgConnection>::from(conn);
    tokio::task::spawn_blocking(move || {
        let applied = wrapper
            .run_pending_migrations(migrations)
            .map_err(|e| AppError::Internal(format!("migrations: {e}")))?;
        for m in &applied {
            tracing::info!("migration applied {}", m);
        }
        Ok::<_, AppError>(())
    })
    .await
    .map_err(internal)??;
    Ok(())
}

/// Накатить миграции плагинов.
///
/// Общие миграции продукта применяет diesel (`run_migrations`), а таблицы,
/// которые плагин привозит с собой, — этот исполнитель: он ведёт свой учёт в
/// `plugin_migrations` и применяет только неприменённое, по возрастанию версии.
/// Так новый проект добавляет свои таблицы, не дописывая чужой общий каталог
/// миграций (фаза 6, шаг 4).
pub async fn apply_plugin_migrations(
    url: &str,
    sets: &[(
        &'static str,
        &'static [airegistry_kernel::migrations::Migration],
    )],
) -> ApiResult<usize> {
    use diesel_async::{RunQueryDsl, SimpleAsyncConnection};

    let mut conn = AsyncPgConnection::establish(url).await.map_err(internal)?;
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
                .load::<AppliedVersion>(&mut conn)
                .await
                .map_err(internal)?
                .into_iter()
                .map(|r| r.version)
                .collect();

        for m in airegistry_kernel::migrations::pending(migrations, &done) {
            // Отметка-признак: таблица уже существует (её создали общие миграции
            // существующей установки) — записываем миграцию как пройденную, но
            // НЕ выполняем. Боевую базу перенос таблиц к плагинам не трогает.
            let body = match m.baseline {
                Some(table) if table_exists(&mut conn, table).await? => {
                    tracing::info!(
                        "plugin migration {plugin}/{} — таблица «{table}» уже есть, отмечена как применённая",
                        m.version
                    );
                    String::new()
                }
                _ => format!("{};", m.sql),
            };
            // Миграция и отметка о ней — одной транзакцией: иначе упавший накат
            // может остаться «применённым» или примениться повторно.
            let sql = format!(
                "BEGIN; {} INSERT INTO plugin_migrations (plugin, version) VALUES ('{}', '{}'); COMMIT;",
                body,
                plugin.replace('\'', "''"),
                m.version.replace('\'', "''")
            );
            conn.batch_execute(&sql)
                .await
                .map_err(|e| AppError::Internal(format!("миграция {plugin}/{}: {e}", m.version)))?;
            tracing::info!("plugin migration applied {plugin}/{}", m.version);
            applied_total += 1;
        }
    }
    Ok(applied_total)
}

/// Есть ли уже такая таблица в текущей схеме.
async fn table_exists(conn: &mut AsyncPgConnection, table: &str) -> ApiResult<bool> {
    use diesel_async::RunQueryDsl;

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
