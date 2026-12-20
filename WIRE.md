# Wire formats

All cores are separate processes over stdin/stdout — never FFI. Responses are one line (or the
documented SCOPE multi-line form) ending in LF. A malformed request never yields `OK`/`ALLOW`.

## VC1 ARGV — verified-core validator (reused, not rebuilt here)

The argv allowlist/pattern/confirm decision core is `verified-core-rs/rattle/core/src/main.rt`,
with its wire documented in `verified-core-rs/WIRE.md` (`VC1 ARGV`, `VC1` request lines,
`ALLOW` / `CONFIRM <reason>` / `REFUSE <code>` / `ERR <code>` responses). host-exec only encodes
requests and decodes responses (`src/verified_wire.rs`); `src/rattle_core.rs` runs the
`verified-core-rattle` binary found at `HOST_EXEC_VERIFIED_CORE_BIN` or `VERIFIED_CORE_BIN`, then
`~/.local/share/host-exec/verified-core-rattle`, and falls back to the pure-Rust twin
(`policy::check_argv_twin`). `vectors/argv-v1.jsonl` is the shared vector file copied verbatim
from `verified-core-rs`; `tests/verified_conformance.rs` holds host-exec to it and to a
randomized differential sweep against the Rattle binary.

## HE1 — host-exec pure slices (this repo)

Request: first line `HE1 <OP>`, then fields, every line LF-terminated including the last.
Hex is lowercase `[0-9a-f]` pairs; decoded bytes must be UTF-8. Input above 1 MiB gets
`ERR too_large`. Common parse errors: `ERR bad_header | bad_op | short_body | bad_field |
bad_hex | bad_utf8 | bad_count | bad_ts | trailing_data`.

### `HE1 ALLOW` — allowlist-file parser

    HE1 ALLOW
    TEXT <hex-allow-file-text>

Lines split like Rust `str::lines` (`\n`, optional `\r` before `\n`), trimmed with Unicode
whitespace; blank lines and lines starting `#` are skipped. Each remaining line must consist of
ASCII alphanumerics or `- _ . +`; names are lowercased, deduplicated and sorted (BTreeSet order).

    OK <hex-names-joined-by-LF>        empty set is `OK ` (one trailing space)
    ERR bad_name <line> <hex-line>     1-based line number and trimmed offending line

### `HE1 CWD` — raw cwd string validation

    HE1 CWD
    RAW <hex-cwd>

    OK                  non-empty after trim, no control chars
    REFUSE empty        trim(raw) is empty (checked first)
    REFUSE control      raw contains a Unicode control char (U+0000..1F, U+007F..9F)

### `HE1 JAIL` — path-string jail decision (paths already canonicalized by Rust)

    HE1 JAIL
    PATHS <n>
    PATH <hex>          x n, in candidate order
    ROOTS <r>
    ROOT <hex>          x r, allowed roots
    DENY <d>
    DENYROOT <hex>      x d, denied roots (canonical and/or raw forms supplied by Rust)

Paths and roots are split on `/`; empty and `.` components are ignored, `..` kept. For each
path in order: first sensitive component (`.ssh`/`.gnupg` -> dir; `.env`/`.env.*` -> env;
`*.pem` -> pem, case-folded ASCII), then any denied root is a component prefix, then any allowed
root is a component prefix; first failure wins.

    OK
    REFUSE sensitive <dir|env|pem> <hex-component>
    REFUSE denied <hex-path>
    REFUSE outside <hex-path>

### `HE1 SCOPE` — argv path-candidate extraction (strings only)

    HE1 SCOPE
    ARGC <n>
    ARG <hex>           x n (argv[0] is skipped, as in check_scope)

For each arg after argv[0]: push the arg if it does not start with `-`; push the suffix after a
case-sensitive `-C` when non-empty and the arg does not start `--`; then split on `=`, `:`, `,`,
trim Unicode whitespace, and push non-empty pieces not starting with `-`.

    OK <k> x<hex-candidate> ...   one line; k tokens follow, each prefixed with `x`

### `HE1 UTC` — receipt timestamp formatting

    HE1 UTC
    TS <decimal-u64, 1..20 digits>

    OK <hex-YYYY-MM-DDTHH:MM:SSZ>
    ERR bad_ts

`src/rattle_core.rs` runs this core from `HOST_EXEC_RATTLE_CORE_BIN`, then
`~/.local/share/host-exec/host-exec-rattle`, falling back to `src/rattle_wire.rs::handle_twin`.
