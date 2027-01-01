# Reverse Proxy — a ServerBox plugin

Manage nginx, Caddy and Traefik sites and the ModSecurity/OWASP Core Rule Set
firewall on a Linux server. Works in the ServerBox App (over SSH) and in
ServerBox Monitor.

## Design

- **Cross-client.** Declarative `sbm:app/ui@0.1.0` UI, with the same plugin
  logic ported from the official `serverbox.proxy` Monitor app; no Monitor-only
  interfaces are used.
- **Safe writes.** Site and firewall configuration is generated, checked by the
  server (`nginx -t`, `caddy validate`) and rolled back when the server refuses
  it. Every value is validated before being written, so no field can inject
  configuration directives.
- **Least privilege.** Read-only probes use `process`; all writes and
  installs go through `root` (sudo-confirmed) and stream through `jobs`.
- **Localized.** All 17 ServerBox locales live in `l10n.toml` and are loaded
  at compile time with `define_l10n!`.

## Layout

```
manifest.json      metadata, permissions, cardSlot
Cargo.toml         standalone crate, sbm_plugin_sdk + serde
l10n.toml          17-locale UI strings
wit/plugin.wit     imports host/shell/root/job, exports sbm:app/ui + jobs
src/lib.rs         declarative UI, action handlers, jobs, host tests
src/proxy.rs       nginx/Caddy/Traefik parsers, renderers and install scripts
src/waf.rs         ModSecurity/OWASP CRS firewall logic
src/script.rs      shared shell helpers
```

## Build

```sh
rustup target add wasm32-wasip2
cargo test
cargo clippy --target wasm32-wasip2 -- -D warnings
python3 scripts/plugin-dev.py pack --build . -o proxy.fsba
```

## Hot reload

Enable **Plugins → Reload** in the App, then:

```sh
python3 scripts/plugin-dev.py watch --url http://<host>:<port> --token <hex> --build .
```
