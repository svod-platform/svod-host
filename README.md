# svod-host

Startup order, router construction, security and logging layers, Swagger gate,
migrations, and connection pool — everything common to any product using axum.
Separate from the core: the core does not mandate a web stack.

Place this crate next to `svod-kernel` in `svod/`. All modules must use the same copy of the kernel.

## License

Licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for attribution.

Applications built on SVOD may optionally include the attribution **Powered by SVOD**.
