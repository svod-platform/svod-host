# SVOD Host

Build an Axum HTTP application from a [SVOD](https://github.com/svod-platform) product and its selected plugins. The host assembles the shared infrastructure around the application rather than implementing domain routes itself.

## Features

- Validate plugin manifests and service dependencies before serving requests.
- Prepare host-managed PostgreSQL storage or in-memory development storage, or let plugins own their storage.
- Apply product and plugin migrations; register platform services and run plugin lifecycle hooks.
- Assemble plugin routes under `/api/v1`, merge OpenAPI descriptions and mount Swagger.
- Provide health, readiness, CORS, request admission, correlation, access logging and optional session middleware.

This is a Rust library; a product supplies the plugin composition and launches its own binary.

## Quick start

Use a current stable toolchain supporting Rust edition 2024. On Debian/Ubuntu install `libpq-dev` (see [CI](.github/workflows/ci.yml)). The in-memory startup test needs no running PostgreSQL or Redis service.

```sh
mkdir svod && cd svod
git clone https://github.com/svod-platform/svod-tracing.git
git clone https://github.com/svod-platform/svod-kernel.git
git clone https://github.com/svod-platform/svod-host.git
cargo test --manifest-path svod-host/Cargo.toml --test startup compatible_plugin_starts_in_memory
```

This test builds a real product and static plugin, constructs the router and checks that `/readyz` returns HTTP 200 without opening a listening server. Pin compatible repository revisions together for product builds. Every plugin must reference the same kernel checkout.

## Add to a product

See the [host guide](docs/guide.md) for a minimal executable application, environment configuration, endpoints and production requirements. The primary API is `svod_host::build_app` (router and bind address), or `svod_host::build_app_with_state` (also returns the application state).

- [Startup integration tests](tests/startup.rs)
- [Kernel and plugin development guide](https://github.com/svod-platform/svod-kernel)
- [Platform repository index](https://github.com/svod-platform)

See the [SVOD workspace setup and dependency map](https://github.com/svod-platform/.github/blob/main/docs/workspace.md) for the full source checkout.

## License

Licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for attribution.

Applications built on SVOD may optionally include the attribution **Powered by SVOD**.
