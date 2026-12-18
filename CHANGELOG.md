# Changelog

## 0.1.0 — 2026-12-18

- First release: loopback HTTP bridge (`POST /exec`, `GET /receipts`, `GET /policy`, `GET /health`),
  token auth (`X-Host-Exec-Token`, 0600 token file), argv allowlist, path jail,
  forbidden-pattern refusals, confirm-gated destructive verbs, JSONL receipts.
- CLI `serve`, `call`, `status`, `policy`, `receipts`.
- Hermes plugin `host-exec` (`/hostexec`, dashboard status/exec routes), skill
  `engineering/host-exec`, Rust Hermes screen `HostExec`.
- Documented sandbox-with-mounts option using real Hermes terminal keys
  (`docker_volumes`, `docker_run_as_host_user`, `docker_extra_args`).

See [RELEASE_NOTES.md](RELEASE_NOTES.md).
