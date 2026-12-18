# Security

`host-exec` grants a sandboxed agent a narrow path to host commands. Its threat model
assumes the caller is untrusted (compromised agent, prompt-injected tool call): every
request is validated on the host before anything runs.

## What it listens on

- `127.0.0.1:8786` by default. `--bind` accepts loopback IPs only; non-loopback is a
  startup error (`refused`). No TLS because traffic never leaves loopback.
- `GET /health` is public (service, version, bind/port, allow count, receipts path).
  Every other route requires `X-Host-Exec-Token` (or `Authorization: Bearer`). Tokens in
  query strings are ignored so they do not land in logs.
- Token comparison is constant-time. The token is never logged, returned or echoed.

## Secrets and files

| Path | Mode | Notes |
|---|---|---|
| `~/.config/hermes-hubs/host-exec.token` | 0600 (dir 0700) | Created with 256 bits from `/dev/urandom`; tightened to 0600 if found too open |
| `~/.config/hermes-hubs/host-exec.allow` | 0600 | Created once with 7 default commands; never overwritten |
| `~/.config/hermes-hubs/host-exec-receipts.jsonl` | 0600 | Append-only; one line per `/exec` call |

Receipts contain the argv, cwd, decision, exit code and timing of every call — they can
contain paths or command arguments. Treat the receipts file as private (0600).

## What it refuses

- Executables outside the allow file (`not_allowed`), absolute/relative paths in `argv[0]`
  (`invalid_argv`).
- Shells/launchers and privilege escalation even if allowlisted (`forbidden_command`).
- Forbidden patterns: `rm -rf /`, `mkfs*`, `dd of=/dev/*`, curl/wget piped to a shell,
  `chmod 777`, shutdown/reboot/poweroff/halt (`forbidden_pattern`).
- Secret paths in `cwd` or argv: `~/.ssh`, `~/.gnupg`, `.env*`, `*.pem`, `id_rsa`,
  `id_ed25519`, `id_ecdsa`, `authorized_keys` (`sensitive_path`, `jail`).
- `cwd` outside `~/projects` and `~/.hermes`, including traversal and symlink escapes
  (`jail`).
- Destructive verbs without `confirm:true` (`confirm_required`, HTTP 409).
- Empty/control/oversized args, >64 args (`invalid_argv`), body >1 MiB (HTTP 413),
  timeout outside 100..300000 ms (`invalid_timeout`).

## What it runs

`std::process::Command::new(argv[0]).args(argv[1..])` with `current_dir(cwd)`,
`stdin=null`, piped stdout/stderr. It inherits the bridge's environment (the host user's
environment) — the bridge runs as the invoking user, with that user's permissions, and
does not add privilege. It never calls a shell and never interpolates arguments.

Output is capped at 512 KiB per stream; processes are killed on timeout (default 30 s,
max 300 s) and on wait error. Output is returned as JSON strings; no HTML rendering.

## Residual risk

- An allowlisted tool is trusted to do what the policy permits. For example `git` can
  operate on any repository under the allowed roots and its arguments are not fully
  parsed; `hermes` or `cargo` can run project code if the caller points them at a repo.
  Keep the allow file minimal for the profile's job.
- The allow file is authoritative: adding a powerful executable (e.g. a script runner)
  widens the trust boundary. Review the allow file like a sudoers file.
- The bridge is single-user; do not expose the port through a proxy or reverse tunnel.
- `confirm:true` is a speed bump against accidental destructive calls, not a second
  authentication factor — anyone with the token can set it.
- The HTTP response is generated after the command finishes; very long-running commands
  block their connection thread (other connections are separate threads).

## Reporting

Open an issue or security advisory on the repository; do not include live tokens or
receipt contents.
