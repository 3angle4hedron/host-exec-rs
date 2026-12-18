"""host-exec Hermes plugin: token-gated loopback host-command bridge client.

Surfaces:

* slash command ``/hostexec [status|policy|receipts|run] ...``
* CLI subcommand ``hermes host-exec ...``
* dashboard routes supplied by ``dashboard/plugin_api.py``:
  ``GET /api/plugins/host-exec/status``, ``POST /api/plugins/host-exec/exec``

Every call goes to the loopback bridge on 127.0.0.1:8786 with the token from
``~/.config/hermes-hubs/host-exec.token`` (0600). The plugin never spawns a shell;
the bridge enforces the allowlist, path jail, forbidden patterns and confirm rules,
and logs a receipt for every /exec call.
"""

from __future__ import annotations

import argparse
import json
import shlex
import sys
from typing import Any

from . import host_exec as logic

USAGE = (
    "Usage: /hostexec [status | policy | receipts [N] | [--confirm] [exec|run] -- ARGV...]\n"
    "Examples: /hostexec status · /hostexec receipts 10 · /hostexec git status · "
    "/hostexec --confirm systemctl restart hermes"
)


def _slash(raw_args: str = "") -> str:
    text = (raw_args or "").strip()
    try:
        tokens = shlex.split(text)
    except ValueError as exc:
        return f"host-exec: {exc}\n{USAGE}"
    if not tokens:
        return USAGE
    head = tokens[0]
    if head in ("help", "-h", "--help"):
        return USAGE
    if head == "status":
        return logic.format_status(logic.status())
    if head == "policy":
        return logic.format_policy(logic.policy())
    if head == "receipts":
        limit = 50
        if len(tokens) > 1:
            try:
                limit = int(tokens[1])
            except ValueError:
                return "host-exec: receipts limit must be a number"
        return logic.format_receipts(logic.receipts(limit))
    # Everything else is an argv execution through the bridge.
    confirm = False
    rest = list(tokens)
    if rest and rest[0] == "--confirm":
        confirm = True
        rest = rest[1:]
    if rest and rest[0] in ("exec", "run"):
        rest = rest[1:]
    if rest and rest[0] == "--":
        rest = rest[1:]
    if not rest:
        return f"host-exec: no command given\n{USAGE}"
    return logic.format_exec(logic.exec_argv(rest, confirm=confirm))


def _cli_setup(parser: Any) -> None:
    parser.add_argument(
        "rest",
        nargs=argparse.REMAINDER,
        help="status | policy | receipts [N] | [--confirm] [exec|run] -- ARGV...",
    )


def _cli_run(args: Any) -> None:
    tokens = [str(t) for t in (getattr(args, "rest", None) or [])]
    if not tokens:
        print(USAGE)
        raise SystemExit(2)
    head = tokens[0]
    if head in ("-h", "--help", "help"):
        print(USAGE)
        return
    if head == "status":
        res = logic.status()
        data = res.get("data", {}) if res.get("ok") else res
        print(json.dumps(data, indent=2))
        raise SystemExit(0 if res.get("ok") else 1)
    if head == "policy":
        res = logic.policy()
        if not res.get("ok"):
            print(res.get("error", "policy failed"), file=sys.stderr)
            raise SystemExit(1)
        print(json.dumps(res["data"], indent=2))
        return
    if head == "receipts":
        limit = 50
        if len(tokens) > 1:
            try:
                limit = int(tokens[1])
            except ValueError:
                print("host-exec: receipts limit must be a number", file=sys.stderr)
                raise SystemExit(2)
        res = logic.receipts(limit)
        if not res.get("ok"):
            print(res.get("error", "receipts failed"), file=sys.stderr)
            raise SystemExit(1)
        print(json.dumps(res["data"], indent=2))
        return
    # Bridge passthrough: `hermes host-exec -- git status` or `hermes host-exec git status`.
    confirm = False
    rest = list(tokens)
    if rest and rest[0] == "--confirm":
        confirm = True
        rest = rest[1:]
    if rest and rest[0] in ("exec", "run"):
        rest = rest[1:]
    if rest and rest[0] == "--":
        rest = rest[1:]
    if not rest:
        print(USAGE, file=sys.stderr)
        raise SystemExit(2)
    res = logic.exec_argv(rest, confirm=confirm)
    print(logic.format_exec(res))
    if not res.get("ok"):
        raise SystemExit(2)
    data = res.get("data", {})
    raise SystemExit(int(data.get("exit_code", 0)) if data.get("exit_code", 0) >= 0 else 1)


def register(ctx: Any) -> None:
    ctx.register_command(
        "hostexec",
        _slash,
        description="Run a host command through the token-gated host-exec bridge (status|policy|receipts|exec)",
        args_hint="[status|policy|receipts N|--confirm -- ARGV...]",
    )
    ctx.register_cli_command(
        "host-exec",
        "Host-command bridge client (status|policy|receipts|[--confirm] [exec] -- ARGV...)",
        _cli_setup,
        _cli_run,
    )
