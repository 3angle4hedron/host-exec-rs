# host-exec 0.1.0

Initial release.

- Token-gated loopback HTTP bridge on `127.0.0.1:8786` with a 0600 token file
  (`~/.config/hermes-hubs/host-exec.token`).
- `POST /exec` runs a fixed argv list directly (no shell), with `cwd`,
  `timeout_ms` and `confirm`; `GET /receipts`, `GET /policy`, `GET /health`.
- Default-deny executable allowlist (`systemctl`, `docker`, `git`, `gh`, `cargo`,
  `hermes`, `journalctl`; file-configurable).
- Path jail for `cwd` under `~/projects` and `~/.hermes`; refuses `~/.ssh`,
  `~/.gnupg`, `*.pem` and `.env*` args.
- Forbidden patterns refused (`rm -rf /`, `mkfs`, `dd of=/dev`, curl/wget piped
  to a shell, `chmod 777`, shutdown/reboot, shells and sudo).
- Destructive verbs require `confirm:true` (systemctl stop/restart/disable,
  docker rm/rmi/prune/stop/kill, git force-push/hard-reset/clean, gh delete,
  cargo publish/yank, journalctl vacuum).
- Every `/exec` call recorded as a JSONL receipt (allowed, refused,
  confirm_required, error).
- CLI: `serve`, `call`, `status`, `policy`, `receipts`.
- Hermes plugin (`host-exec`): `/hostexec` slash command + dashboard routes
  `GET /api/plugins/host-exec/status`, `POST /api/plugins/host-exec/exec`.
- Skill `engineering/host-exec` and a documented sandbox-with-mounts option
  using the real Hermes terminal keys.
- Rust Hermes app screen `HostExec` (status, policy, receipts, exec form).
