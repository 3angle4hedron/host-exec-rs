# Architecture

Single Rust crate: library `host_exec` plus binary `host-exec`. Only `serde` and
`serde_json` at runtime; the HTTP server, client and executor use `std`.

```text
main.rs (CLI) ──► server.rs (TcpListener, routes, auth) ──► policy.rs (allowlist, jail,
     │                    │                                   forbidden patterns, confirm)
     │                    ├──► exec.rs (direct argv, timeout, capped output)
     │                    └──► receipts.rs (JSONL append + list)
     ├──► client.rs (HTTP/1.1 client for `call`/`status`/`policy`/`receipts`)
     ├──► token.rs (0600 token/allow/receipts files, config paths)
     └──► policy.rs (CLI `policy`)
```

## Modules

| File | Role |
|---|---|
| `src/lib.rs` | Crate root, module list, `VERSION` |
| `src/token.rs` | `$HOME` config paths, `/dev/urandom` token generation (256-bit hex), 0600 file writer, 0700 directory, allow-file creation, client token lookup |
| `src/policy.rs` | `Policy` (allow set, allowed/denied roots), `Decision` (`Allow` / `Confirm` / `Refuse`), `check_argv` (shape, allowlist, shells, forbidden patterns, secret args, confirm rules), `resolve_cwd` (canonical path jail), `parse_allow`, rule constants shared by `/policy` and docs |
| `src/exec.rs` | `run_argv`: `Command::new(argv[0]).args(argv[1..])`, `stdin=null`, piped stdout/stderr drained on reader threads, 512 KiB cap per stream, poll loop with hard timeout + kill |
| `src/receipts.rs` | `Receipt` struct, `append` to JSONL (0600), `list_recent(limit)`, `utc_iso` formatter, one-line `summary_line` |
| `src/server.rs` | `Config`, loopback bind validation, `TcpListener` thread-per-connection, request parser (32 KiB header cap, 1 MiB body cap), token auth (`X-Host-Exec-Token` / Bearer, constant-time compare), routes (`/health`, `/exec`, `/receipts`, `/policy`), receipt recording for every `/exec` outcome |
| `src/client.rs` | Minimal HTTP client: connect, request with headers/body, read to close (16 MiB cap), parse status + body |
| `src/main.rs` | Manual CLI parsing: `serve`, `call`, `status`, `policy`, `receipts`, exit codes |

## Request flow (`POST /exec`)

1. `read_request` parses method/path/query/headers/body; >1 MiB body → 413.
2. Route checks `/health` (public), then `authorized` (constant-time token compare) → 401.
3. `handle_exec` parses `{argv, cwd?, timeout_ms?, confirm?}`:
   - malformed JSON → 400 + refused receipt;
   - timeout outside 100..300000 → 400 + refused receipt;
   - `Policy::load` (allow file read fresh each request) → 500 on bad file;
   - `check_argv` → `Confirm` → 409 + `confirm_required` receipt; `Refuse` → 403 + refused
     receipt; `Allow` continues;
   - `resolve_cwd` → canonicalize, deny roots, sensitive components, allowed roots → 403
     + refused receipt on failure;
   - `exec::run_argv` → allowed receipt with exit code/duration/flags; response 200.
4. `respond` writes headers (`Content-Length`, `Connection: close`, `Cache-Control:
   no-store`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`) + JSON.
5. stdout logs only `method path -> status`; argv lives in the receipt file, never logged.

## Design decisions

- **No shell, ever.** The bridge never builds a command string; `argv` is a `Vec<String>`
  passed straight to `Command`. Shells and launchers are refused even if allowlisted.
- **Default deny.** An allowlist is the only way to execute anything. A missing allow
  file means the 7 defaults; an existing empty file means deny all.
- **Fail closed on paths.** `cwd` is canonicalized before the root check, so `..` and
  symlinks cannot escape; secret components (`.ssh`, `.gnupg`, `.env*`, `*.pem`) are
  refused in `cwd` and in argv tokens.
- **Policy is evaluated before execution and recorded after.** Refused and
  confirm-required calls still leave a receipt. Receipts are append-only JSONL, 0600.
- **Loopback only.** `bind` parses an IP and requires `is_loopback()`; non-loopback is a
  startup error. The client also requires a loopback IP.
- **Fresh policy per request.** Editing the allow file takes effect without restart.
- **Constant-time token compare** avoids length/prefix timing leaks; the token is never
  logged or returned by any route.

## Extending policy

1. Add defaults in `DEFAULT_ALLOW` (`src/policy.rs`) and mirror in `token.rs` docs/README
   and `docs/MANUAL.md`.
2. Add forbidden commands to `FORBIDDEN_COMMANDS` / `forbidden_pattern`, or confirm rules
   to `needs_confirm`. Add a human-readable line to `FORBIDDEN_PATTERNS` / `CONFIRM_RULES`
   so `GET /policy` and `host-exec policy` list it.
3. Add unit tests in `src/policy.rs` (`forbidden_patterns_refused`,
   `destructive_verbs_need_confirm`, `benign_verbs_do_not_need_confirm`, jail tests) and,
   for routes, integration tests in `tests/bridge.rs`.
4. Update README policy tables, the skill and `docs/MANUAL.md`. Run the gates in
   [CONTRIBUTING.md](CONTRIBUTING.md).
