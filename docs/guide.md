# Host integration guide

## Build a minimal server

This example is intentionally an unauthenticated public greeting endpoint with in-memory storage, not a production deployment. First clone the three repositories as shown in the [README](../README.md). From their parent directory create a binary crate:

```sh
cargo new hello-product --edition 2024
cd hello-product
```

Replace the generated `[dependencies]` section of `Cargo.toml`:

```toml
[dependencies]
svod-kernel = { version = "0.4", path = "../svod-kernel" }
svod-host = { version = "0.4", path = "../svod-host" }
axum = "0.8"
tokio = { version = "1", features = ["macros", "rt-multi-thread", "net"] }
anyhow = "1"
async-trait = "0.1"
utoipa = "6"
```

Replace `src/main.rs` with:

```rust
use axum::{Router, routing::get};
use svod_kernel::{
    AppState, authz::RoleModel, config::Config,
    domain::schema::ObjectSchema,
    plugin::{Plugin, PluginManifest},
    product::Product, runtime, storage::StorageMode,
};

struct Hello;
#[async_trait::async_trait]
impl Plugin for Hello {
    fn manifest(&self) -> PluginManifest {
        PluginManifest {
            id: "hello",
            name: "Hello",
            version: env!("CARGO_PKG_VERSION"),
            kernel: ">=0.4, <0.5",
            deps: &[],
            default_enabled: true,
            requires: &[],
            provides: &[],
            features: &[],
        }
    }
    fn routes(&self) -> Router<AppState> {
        Router::new().route("/hello", get(|| async { "Hello from SVOD" }))
    }
}

struct HelloProduct;
impl Product for HelloProduct {
    fn id(&self) -> &'static str { "hello-product" }
    fn name(&self) -> &'static str { "Hello product" }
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
    fn storage_mode(&self) -> StorageMode { StorageMode::HostManaged }
    fn plugins(&self) -> Vec<Box<dyn Plugin>> { vec![Box::new(Hello)] }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    runtime::configure()?;
    let cfg = Config::from_env("hello-product")?;
    let (app, addr) = svod_host::build_app(
        cfg, &HelloProduct, env!("CARGO_PKG_VERSION"), None,
        utoipa::openapi::OpenApiBuilder::new().build(),
    ).await?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}
```

In a development shell with `DATABASE_URL`, `PROD_MODE` and `REQUIRE_DATABASE` unset:

```sh
BIND_ADDR=127.0.0.1:8080 SEED_DEMO_DATA=false cargo run
```

From another shell:

```sh
curl -f http://127.0.0.1:8080/api/v1/hello
curl -f http://127.0.0.1:8080/healthz
curl -f http://127.0.0.1:8080/readyz
```

Expected results are `Hello from SVOD`, `ok` and `{"status":"ready"}`. Swagger is at `/api/swagger/`; it will have no greeting operation until the plugin contributes an OpenAPI description. Restart with `PLUGINS_DISABLED=hello` to omit the greeting plugin. This example follows the contract exercised by [startup.rs](../tests/startup.rs).

## Startup sequence

1. The product selects its compiled-in plugins, schema, role model and storage mode.
2. The host constructs and validates the registry before opening storage.
3. Storage is prepared and pending SQL migrations applied where applicable.
4. The host registers instance facts, product schema/roles/info, plugin registry and its session-layer marker.
5. Enabled plugins register their ports. The host validates declared requirements and provided names.
6. It reads the effective settings snapshot (defaults when missing), wires plugins and invokes their configure hooks.
7. It merges enabled routes and API descriptions, adds product middleware, host HTTP middleware and optional session handling.
8. The caller receives the router and bind address, and can retrieve shared state using `build_app_with_state` to coordinate shutdown.

The host does not run `axum::serve` or select a concrete product on its own. A binary with multiple products can use `svod_kernel::product::Products` to find the product by configured ID.

## Storage and migrations

| Product storage mode | Host behavior |
| --- | --- |
| `StorageMode::HostManaged`, `DATABASE_URL` set | Shared asynchronous PostgreSQL pool, product and enabled plugin SQL migrations when present, PostgreSQL readiness probe |
| `HostManaged`, URL unset | In-memory development storage; forbidden by the host in production |
| `StorageMode::PluginManaged` | No host storage/pool; plugins wire their own storage and readiness probes; host SQL migrations and dependencies on `HostStorage` are rejected |

Product migrations use Diesel embedded migrations. Static plugins supply `Migration` declarations via their lifecycle contract. Product migrations run before plugin migrations. The host holds a PostgreSQL session advisory lock across migration phases. Each plugin migration executes and records its version in `plugin_migrations` in one transaction. See [storage.rs](../src/storage.rs) for baseline behavior and the runner. Do not edit already applied migration versions or treat migration success as a backup.

## HTTP surface

| Route | Behavior |
| --- | --- |
| `/healthz`, `/livez` | Liveness, HTTP 200 and `ok` |
| `/readyz` | Readiness, HTTP 200 `{"status":"ready"}` or 503 `{"status":"not_ready"}`; checks registered dependencies within a 750 ms timeout, fails while draining |
| `/api/v1/*` | Enabled plugin HTTP routes |
| `/api/swagger/` | Swagger UI |
| `/api/swagger/openapi.json` | Aggregated OpenAPI specification; with `LiveOpenApi`, per-user dynamic extension |

Production Swagger requires a validated administrator session; missing session receives 401 and an insufficient role receives 403. Development Swagger has no host-level admin gate; when a live OpenAPI provider is present its implementation determines permitted extensions. Session middleware is optional and supplied via the kernel's `SessionLayer` port. Route authorization is the responsibility of the product and plugins.

The host includes request admission with bounded concurrency and response handling, injection guards, structured access logs, correlation headers and CORS. These complement but do not replace authenticated authorization, input validation or deployment-level resource controls. `announce_changes` emits coarse `live` bus hints for successful mutations (excluding archive operations); it does not transmit bodies or business records, and clients must reread data through their authorized API.

## Configuration and deployment

The [kernel's Config](https://github.com/svod-platform/svod-kernel/blob/main/src/config.rs) defines host settings. Important environment variables:

| Variable | Host use |
| --- | --- |
| `BIND_ADDR` | Defaults to `0.0.0.0:8080`. Use a loopback address in local development. |
| `DATABASE_URL` | PostgreSQL connection for host-managed storage. Use a protected secret source. |
| `DB_POOL_MAX_SIZE` | Positive integer; otherwise deadpool default. Size relative to database capacity and replica count. |
| `PROD_MODE` | Production storage checks and Swagger admin gate; legacy `REQUIRE_DATABASE` also enables it. |
| `CORS_ALLOWED_ORIGINS` | Explicit CSV origin allowlist with credential support; unset means permissive CORS even in production (warning only). |
| `SEED_DEMO_DATA` | Defaults off in production and on otherwise; explicitly disable for production. |
| `PLUGINS_DISABLED` | CSV of static plugin IDs; dependent disabled modules are omitted. |

Use TLS at the deployment boundary, configure authentication and resource-scoped authorization with appropriate plugins, and use an explicit CORS allowlist. Do not hard-code secrets, expose development endpoints or rely on in-memory data across replicas. Plugin-managed storage is valid in production only if its implementations supply the persistence and dependency checks needed for that product. For auth-specific settings, consult [svod-plugin-auth](https://github.com/svod-platform/svod-plugin-auth).

Use readiness as a traffic admission signal, not liveness. Configure the kernel process role via `runtime::configure()` before starting workers or scheduling. The product process owns signal handling and shutdown; call the one-way `runtime::drain()` signal before stopping traffic and coordinate plugin services as needed.

## Build and test

Check out kernel and tracing siblings, install native dependencies from the README and run:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all
```

The ignored PostgreSQL integration tests exercise database disruption and concurrent migrations. They create and drop test databases or schemas, so only run with an isolated development PostgreSQL instance and suitable create/alter/drop privileges (never a production database):

```sh
SVOD_TEST_DATABASE_URL='postgres://user:password@127.0.0.1:5432/postgres' \
  cargo test --test startup -- --ignored
```

The illustrative URL must be replaced with actual isolated test credentials. CI uses PostgreSQL 17 and a disposable service.

- Missing/incompatible plugin or port: inspect manifest validation errors before proceeding to storage.
- Readiness 503 with liveness 200: inspect dependency probes and draining state.
- Startup failure under production mode: check the selected storage mode, SQL migration compatibility and selected plugin requirements.
- Swagger 401/403 in production: authenticate through the configured session provider as an authorized administrator.
