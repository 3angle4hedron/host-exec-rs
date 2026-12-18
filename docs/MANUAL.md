# Manual

## Commands

### `host-exec serve`

Runs the loopback bridge in the foreground.

```sh
host-exec serve [--port N] [--token-file PATH] [--allow-file PATH] [--receipts-file PATH] [--bind 127.0.0.1]
```

Defaults: bind `127.0.0.1`, port `8786`, token
`~/.config/hermes-hubs/host-exec.token`, allow
`~/.config/hermes-hubs/host-exec.allow`, receipts
`~/.config/hermes-hubs/host-exec-receipts.jsonl`. `--port 0` picks a free port and prints
the actual address. The token file and allow file are created on first start (0600/0700
dirs). Non-loopback `--bind` is refused. Prints `listening on http://<bind>:<port>/` and
one log line per request (`method path -> status`, never argv or token).

### `host-exec call`

```sh
host-exec call [--port N] [--host 127.0.0.1] [--token-file PATH] [--cwd DIR]
               [--timeout-ms N] [--confirm] -- ARGV...
```

Reads the token from `$HOST_EXEC_TOKEN` first, then `--token-file` (default above).
POSTs `/exec` and prints `stdout` / `stderr` unchanged. Exit status:

- remote command exit code when the bridge returns `200 ok:true` (signals become
  `128 + signal`);
- `2` when the bridge refuses the request (400/403/409/413: `not_allowed`,
  `forbidden_command`, `forbidden_pattern`, `sensitive_path`, `jail`, `confirm_required`,
  `invalid_argv`, ...); the reason and receipt id print on stderr;
- `1` on bridge/network errors or 401/500.

The `--` separator is optional for the first non-option token; use it whenever an arg
could start with `-`.

### `host-exec status`

```sh
host-exec status [--port N] [--host 127.0.0.1] [--token-file PATH] [--json]
```

GETs `/health` (no token needed) and reports token-file presence. `--json` prints
`{ok, url, token_file, token_present, bridge}`. Exit 0 when healthy, 1 otherwise.

### `host-exec policy`

```sh
host-exec policy [--allow-file PATH] [--json]
```

Prints the effective policy without contacting the server: allow list, allowed/denied
roots, forbidden patterns, confirm rules. Creates the default allow file if missing.
`--json` matches `GET /policy` plus `allow_file`.

### `host-exec receipts`

```sh
host-exec receipts [--port N] [--host 127.0.0.1] [--token-file PATH] [--limit N] [--json]
```

GETs `/receipts?limit=N` (default 50, 1..500). Human output is one summary line per
receipt; `--json` returns the bridge JSON.

## Routes

| Route | Auth | Body | Response |
|---|---|---|---|
| `GET /health` | none | — | service, version, bind, port, default_deny, allow_count, receipts_file |
| `GET /policy` | token | — | allow, allowed_roots, denied_roots, forbidden_commands, forbidden_patterns, confirm_rules, default_deny, default_timeout_ms, max_timeout_ms |
| `GET /receipts?limit=N` | token | — | count, limit, receipts_file, receipts[] |
| `POST /exec` | token | `{argv, cwd?, timeout_ms?, confirm?}` | `{ok, exit_code, stdout, stderr, timed_out, truncated, duration_ms, cwd, receipt_id}` |

Status codes: `200` executed, `400` bad JSON/timeout/limit, `401` missing/wrong token,
`403` policy refusal, `404` unknown path, `405` wrong method, `409` confirm required,
`413` body too large, `500` spawn/policy error.

## Policy reference

Allowlist defaults: `systemctl`, `docker`, `git`, `gh`, `cargo`, `hermes`, `journalctl`.
Bare names only; comments `#`; empty existing file = deny all.

Forbidden commands: `sh bash zsh dash fish ksh csh tcsh ash busybox env xargs eval exec sudo
su doas pkexec shutdown reboot poweroff halt init telinit` and `mkfs*`.

Forbidden patterns: `rm -rf /` (and `/*`, `~`, variants), `dd of=/dev/*`, curl/wget piped
to `sh`/`bash`, `| sh`/`| bash`, `chmod 777`/`0777`, `mkfs*`.

Confirm rules: see README table or `host-exec policy`.

Path jail: allowed roots `~/projects` and `~/.hermes`;
denied `~/.ssh`, `~/.gnupg`; secret components `.ssh`, `.gnupg`, `.env`, `.env.*`, `*.pem`
refused in `cwd` and argv; argv names `id_rsa`, `id_ed25519`, `id_ecdsa`, `authorized_keys`
refused.

Timeouts: default 30000 ms, allowed 100..300000 ms. Output cap 512 KiB per stream.

Receipt fields: `id`, `ts_unix`, `time_utc`, `argv`, `cwd`, `timeout_ms`, `confirm`,
`decision` (`allowed|refused|confirm_required|error`), `code`, `reason`, `exit_code`,
`duration_ms`, `timed_out`, `truncated`.
