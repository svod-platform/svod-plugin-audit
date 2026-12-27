# svod-plugin-audit

Configurable HTTP request auditing for [SVOD](https://github.com/svod-platform). Record selected request categories, their authenticated actor, matched route, HTTP status and correlation ID in PostgreSQL. Administrators can inspect the log and change the capture policy without restarting the application.

The audit plugin is a library that is embedded in an SVOD host. It is not a general application-event or database-change journal.

## Features

- Eight request categories with independent capture controls.
- Matched route templates instead of raw resource paths or query strings.
- Configurable GraphQL metadata, SHA-256 hash or redacted operation structure.
- Bounded asynchronous writer, shared PostgreSQL configuration and filtered cursor-based event queries.
- Administrator-only configuration and log access, with an audit record for successful policy updates.

## Integration

Version 0.1.0, compatible with kernel 0.4. The plugin requires the host's `Storage` port. PostgreSQL enables persistence; without a PostgreSQL pool, the audit middleware remains inactive and authorized API requests return 503.

Check out the crate and its dependencies as sibling directories (the published source is the dependency; the crate declares `publish = false`):

```sh
git clone https://github.com/svod-platform/svod-kernel.git
git clone https://github.com/svod-platform/svod-tracing.git
git clone https://github.com/svod-platform/svod-plugin-audit.git
```

Add the path dependency to your product:

```toml
svod-plugin-audit = { version = "0.1", path = "../svod-plugin-audit" }
```

In `Product::plugins()`, include the audit plugin alongside the existing storage and identity components:

```rust
use svod_kernel::plugin::Plugin;
use svod_plugin_audit::AuditPlugin;

let audit: Box<dyn Plugin> = Box::new(AuditPlugin);
```

Also attach the recording layer with the product's `Product::layer()` hook. Registering the plugin alone provides storage and admin routes, but does not automatically record HTTP requests.

```rust
fn layer(&self, api: axum::Router, state: &svod_kernel::AppState) -> axum::Router {
    svod_plugin_audit::layer(api, state)
}
```

The [SVOD host](https://github.com/svod-platform/svod-host) calls this hook inside its shared security, session and request-correlation middleware. The host applies the plugin migrations when it starts with PostgreSQL.

After stopping request admission and draining in-flight work, call `svod_plugin_audit::flush(&state).await` before shutting down.

## HTTP API

All endpoints are under `/api/v1` in the SVOD host. Access requires an authenticated user with the product's `admin` capability and a valid actor ID.

| Method and path | Description |
| --- | --- |
| `GET /audit/events` | Read a page of events; supports category, actor, time, status and trace filters |
| `GET /audit/config` | Read the persisted capture policy |
| `PUT /audit/config` | Replace selected categories and GraphQL mode |

See the [integration and operations guide](docs/guide.md) for request examples, field definitions, policy controls and durability limitations.

## Development

Use current stable Rust (edition 2024) with libpq development headers (`libpq-dev` on Debian/Ubuntu). From the crate directory:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all
```

For SQL integration checks, install PostgreSQL command-line tools (`initdb`, `pg_ctl`, `psql`) and make them available on PATH. The test starts an isolated temporary database cluster over a Unix socket:

```sh
bash tests/postgres.sh
```

Run it as a non-root user on a suitable local development machine.

See the [SVOD workspace setup and dependency map](https://github.com/svod-platform/.github/blob/main/docs/workspace.md) for the full source checkout.

## License

Licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for attribution.

Applications built on SVOD may optionally include the attribution **Powered by SVOD**.
