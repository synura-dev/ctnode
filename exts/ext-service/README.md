# ctnode ext-service

Long-running service orchestrator extension (`ext v1`) for `ctnode`.
Reads declarative `*.toml` service manifests, reconciles sandboxes via `CTNODE_ADMIN_FD` (`sandbox:read`, `sandbox:write`), runs periodic healthchecks, and restarts crashed/unhealthy services with exponential backoff.

## Build & Enable

```bash
cargo build --release --manifest-path exts/ext-service/Cargo.toml
```

1. Copy `ext-service.toml.example` to your `ext-dir` as `ext-service.toml`, update `binary`/`sig`/`pubkey`, and sign both binary and manifest with `minisign`.
2. Place service manifests (`*.toml`) in `~/.config/ctnode/services/` (override via `--services-dir <path>` or `CTNODE_SERVICES_DIR`; when `ext_host` clears env, `ext-service` resolves the current UID home from `/etc/passwd`). See `examples/sample-service.toml`.
3. Run `ctnode serve --ext-dir <dir>` and grant `sandbox:read` + `sandbox:write` to extension `service`.

## RPC Routes (`CTNODE_EXT_SOCK`)

- `GET /health`
- `service.list` — list all managed services and their current phase
- `service.status` — body `{"name":"<svc>"}`
- `service.up` — start/reconcile service, body `{"name":"<svc>"}`
- `service.down` — stop service and pause reconcile, body `{"name":"<svc>"}`
- `service.restart` — stop + start service, body `{"name":"<svc>"}`

## Systemd (`--user`)

Copy `contrib/ctnode.service` to `~/.config/systemd/user/ctnode.service`, then:

```bash
systemctl --user daemon-reload
systemctl --user enable --now ctnode.service
```
