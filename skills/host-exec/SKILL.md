---
name: host-exec
description: Use when a sandboxed or remote Hermes profile needs host-only commands through the host-exec bridge, or when configuring secure host terminal access.
version: 1.0.0
author: host-exec contributors
license: MIT
metadata:
  hermes:
    tags: [host, bridge, sandbox, terminal, security, receipts]
    related_skills: [hermes-agent]
---

# Host Exec — token-gated host-command bridge

## The rule

- **Operator profiles stay on the host terminal:** set `terminal.backend: local` in every
  profile that operates the machine. An agent sandboxed away from its own host (`~/projects`,
  `~/.hermes`) cannot do its job and locks itself out.
- **The docker sandbox is for untrusted code only** (running a downloaded repo, a stranger's
  skill, a suspect binary). It is not the default for operator profiles.
- **Host-only commands from inside a sandbox go through the `host-exec` bridge**, never by
  mounting the whole host or running a shell in the container. Use the plain terminal for
  ordinary work on an operator profile; use the bridge when the sandbox cannot reach the host
  or when you want an allowlist, path jail and receipts around a host command.

## When to use which

| Situation | Use |
|---|---|
| Operator profile on `terminal.backend: local` running `git`, `cargo`, `systemctl`, `hermes`, `gh` | Plain terminal (no bridge hop) |
| Sandboxed profile (`terminal.backend: docker`) running untrusted code | Container tools only; no host access |
| Sandboxed profile needs a host-only command (`systemctl --user restart hermes-gateway`, `docker ps`, `git -C ~/projects/x status`, `hermes ...`) | `host-exec call -- ARGV...` (or the `hostexec` slash command / `/api/plugins/host-exec/exec`) |
| A command must be audited or gated (destructive verbs, secrets) | Bridge — it enforces the policy and writes a receipt |

## Bridge at a glance

- Loopback only: `http://127.0.0.1:8786` (no non-loopback bind is accepted).
- Token: `~/.config/hermes-hubs/host-exec.token` (0600, created on first serve) sent as
  `X-Host-Exec-Token` on every route except `GET /health`.
- `POST /exec` `{argv:[...], cwd?, timeout_ms?, confirm?}` → `{exit_code, stdout, stderr, ...}`.
  Executed directly from a `Vec` argv — **no shell, no interpolation**.
- `GET /receipts?limit=50` → JSONL receipts of every `/exec` call (allowed, refused,
  confirm_required, error).
- `GET /policy` → allowlist, allowed/denied roots, forbidden patterns, confirm rules.
- `GET /health` → public service/version/allow-count.

## Policy (default deny)

- **Allowlist** of executables, default `systemctl docker git gh cargo hermes journalctl`.
  File: `~/.config/hermes-hubs/host-exec.allow` (one bare name per line, `#` comments).
  Entries must be bare names — absolute paths are rejected.
- **Path jail** for `cwd`: only `~/projects` and `~/.hermes` (canonicalized; `..` and
  symlinks cannot escape). Relative `cwd` resolves under `~/projects`. Refused:
  `~/.ssh`, `~/.gnupg`, any `.env`/`.env.*` or `*.pem` path component; argv tokens naming
  `.ssh`, `.gnupg`, `.env*`, `*.pem`, `id_rsa`, `id_ed25519`, `id_ecdsa`, `authorized_keys`
  are refused too.
- **Forbidden always** (even if allowlisted): shells (`sh`, `bash`, `zsh`, `dash`, `fish`,
  `env`, `xargs`, ...), `sudo`/`su`/`doas`, `mkfs*`, `dd of=/dev/*`, `rm -rf /`
  (or `/*`), `chmod 777`, `shutdown`/`reboot`/`poweroff`/`halt`, curl/wget piped to a shell.
- **Confirm required** (`confirm: true`, CLI `--confirm`): `systemctl stop|restart|...`,
  `docker rm|rmi|kill|stop|prune` and composite forms, `docker compose down|rm|kill`,
  `git push --force|--force-with-lease`, `git reset --hard`, `git clean -f*`,
  `git branch -D`, `git tag -d`, `git stash drop|clear`, `gh repo/release delete`,
  `cargo publish|yank`, `journalctl --vacuum-*`.
- **Timeouts:** default 30 s, max 300 s; output capped at 512 KiB per stream; a timed-out
  command is killed and returns `timed_out: true`, `exit_code: -1`.

## CLI

```sh
host-exec serve [--port 8786] [--token-file PATH] [--allow-file PATH] [--receipts-file PATH]
host-exec call [--port 8786] [--cwd DIR] [--timeout-ms N] [--confirm] -- ARGV...
host-exec status [--json]
host-exec policy [--json]
host-exec receipts [--limit 50] [--json]
```

`call` prints stdout/stderr and exits with the remote exit code; policy refusals exit 2
(`not_allowed`, `forbidden_pattern`, `sensitive_path`, `jail`, `confirm_required`, ...).

```sh
host-exec call -- git -C ~/projects/my-repo status --short
host-exec call --confirm -- docker rm old-container
host-exec call --cwd ~/.hermes -- journalctl --user -u hermes-gateway -n 50
```

## Hermes plugin and dashboard

Plugin `host-exec` (`~/.hermes/plugins/host-exec/`, source `host-exec-rs/plugin/`):

- Slash: `/hostexec status | policy | receipts [N] | [--confirm] [exec|run] -- ARGV...`
- CLI: `hermes host-exec ...`
- Dashboard: `GET /api/plugins/host-exec/status`, `POST /api/plugins/host-exec/exec`
  with `{argv, cwd?, timeout_ms?, confirm?}`.

The plugin holds no policy and no shell: it forwards to the bridge with the token, and the
bridge decides and records the receipt.

## Sandbox-with-mounts option (secure design, not the default)

Use only when a task genuinely needs both isolation and selected host folders. Verified
Hermes terminal keys (`hermes_cli/config_defaults.py`, `terminal_backends/docker.py`):

```yaml
terminal:
  backend: docker
  docker_image: nousresearch/hermes-sandbox:desktop
  docker_volumes:
    - /home/operator/projects:/projects          # absolute host paths; no ~ expansion
    - /home/operator/.hermes/profiles/<profile>:/hermes-profile
  docker_run_as_host_user: true                  # real key: passes --user uid:gid
  docker_mount_cwd_to_workspace: false
  docker_network: true
  container_persistent: true
```

- There is **no** `docker_user: "1000:1000"` key in Hermes. To force an exact id, put the
  flag in `docker_extra_args: ["--user", "1000:1000"]`; otherwise enable
  `docker_run_as_host_user: true` (resolves the host uid:gid). Caveat: s6-init images
  (including the bundled Hermes image) normally start as root and drop privileges; check
  the image entrypoint before forcing `--user`.
- `docker_volumes` entries are `host_path:container_path[:mode]` passed to `docker -v`
  verbatim — they are **not** shell-expanded, so use absolute host paths and never mount
  `~/.ssh`, `~/.gnupg` or the whole home.
- Keep `docker_mount_cwd_to_workspace: false` (weakens isolation). Mount only the exact
  project/profile folders needed, ideally read-only (`:ro`) unless writes are required.
- A sandbox with mounts still should use `host-exec call` for host-only daemons/services
  (systemd user units, docker socket) rather than mounting the host's docker socket or home.

## Check before claiming

```sh
host-exec status --json
host-exec policy --json
host-exec receipts --limit 5
curl -fsS http://127.0.0.1:8786/health
```
