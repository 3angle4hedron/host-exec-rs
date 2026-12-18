"""Client logic for the host-exec Hermes plugin (stdlib only, no shell).

Reads the bridge token from ``$HOST_EXEC_TOKEN``, ``$HOST_EXEC_TOKEN_FILE`` or
``~/.config/hermes-hubs/host-exec.token`` and talks HTTP to the loopback bridge
(default ``http://127.0.0.1:8786``, override with ``$HOST_EXEC_URL``).
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

DEFAULT_URL = "http://127.0.0.1:8786"
HEADER = "X-Host-Exec-Token"
TIMEOUT_SECONDS = 35


def bridge_url() -> str:
    return (os.environ.get("HOST_EXEC_URL") or DEFAULT_URL).strip().rstrip("/")


def token_file() -> Path:
    override = os.environ.get("HOST_EXEC_TOKEN_FILE")
    if override:
        return Path(override).expanduser()
    home = Path(os.environ.get("HOME") or str(Path.home()))
    return home / ".config" / "hermes-hubs" / "host-exec.token"


def read_token() -> str:
    env = (os.environ.get("HOST_EXEC_TOKEN") or "").strip()
    if env:
        return env
    path = token_file()
    if not path.is_file():
        raise BridgeError(
            0,
            "token_missing",
            f"token file {path} not found — start `host-exec serve` on the host first",
        )
    token = path.read_text(encoding="utf-8").strip()
    if not token:
        raise BridgeError(0, "token_empty", f"token file {path} is empty")
    return token


class BridgeError(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


def _request(method: str, path: str, body: dict[str, Any] | None = None, timeout: int = TIMEOUT_SECONDS) -> dict[str, Any]:
    """Return ``{"status": N, "json": {...}}``. HTTP error bodies are parsed as JSON."""
    url = f"{bridge_url()}{path}"
    headers = {"Accept": "application/json"}
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    # /health is public; sending the token when available keeps one code path.
    try:
        headers[HEADER] = read_token()
    except BridgeError:
        if path != "/health":
            raise
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return {"status": resp.status, "json": _parse(raw)}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        return {"status": exc.code, "json": _parse(raw)}
    except urllib.error.URLError as exc:
        raise BridgeError(
            0,
            "bridge_unreachable",
            f"host-exec bridge unreachable at {bridge_url()}: {exc.reason}",
        ) from exc
    except TimeoutError as exc:
        raise BridgeError(0, "bridge_timeout", f"host-exec bridge timed out after {timeout}s") from exc


def _parse(raw: str) -> dict[str, Any]:
    try:
        v = json.loads(raw)
        if isinstance(v, dict):
            return v
    except ValueError:
        pass
    return {"ok": False, "code": "bad_response", "error": raw[:500]}


def health() -> dict[str, Any]:
    return _request("GET", "/health", timeout=5)["json"]


def status() -> dict[str, Any]:
    """Bridge health plus token-file state. ``ok`` is true when the bridge answers healthy."""
    path = token_file()
    present = path.is_file()
    try:
        res = _request("GET", "/health", timeout=5)
        health_json = res["json"]
        return {
            "ok": bool(health_json.get("ok")) and res["status"] == 200,
            "url": bridge_url(),
            "token_file": str(path),
            "token_present": present,
            "bridge": health_json,
            "error": "" if res["status"] == 200 else str(health_json.get("error") or f"HTTP {res['status']}"),
        }
    except BridgeError as exc:
        return {
            "ok": False,
            "url": bridge_url(),
            "token_file": str(path),
            "token_present": present,
            "bridge": None,
            "error": exc.message,
        }


def policy() -> dict[str, Any]:
    try:
        res = _request("GET", "/policy")
    except BridgeError as exc:
        return {"ok": False, "error": exc.message, "code": exc.code}
    data = res["json"]
    if res["status"] == 200 and data.get("ok"):
        return {"ok": True, "data": data}
    return {
        "ok": False,
        "code": str(data.get("code") or "policy_failed"),
        "error": str(data.get("error") or f"HTTP {res['status']}"),
    }


def receipts(limit: int = 50) -> dict[str, Any]:
    limit = max(1, min(500, int(limit)))
    try:
        res = _request("GET", f"/receipts?limit={limit}")
    except BridgeError as exc:
        return {"ok": False, "error": exc.message, "code": exc.code}
    data = res["json"]
    if res["status"] == 200 and data.get("ok"):
        return {"ok": True, "data": data}
    return {
        "ok": False,
        "code": str(data.get("code") or "receipts_failed"),
        "error": str(data.get("error") or f"HTTP {res['status']}"),
    }


def exec_argv(
    argv: list[str],
    *,
    cwd: str | None = None,
    timeout_ms: int | None = None,
    confirm: bool = False,
) -> dict[str, Any]:
    """POST one fixed argv list to the bridge. Policy is enforced server-side."""
    if not argv or not all(isinstance(a, str) for a in argv):
        return {"ok": False, "code": "invalid_argv", "error": "argv must be a non-empty list of strings"}
    body: dict[str, Any] = {"argv": argv, "confirm": bool(confirm)}
    if cwd is not None:
        body["cwd"] = cwd
    if timeout_ms is not None:
        body["timeout_ms"] = int(timeout_ms)
    try:
        res = _request("POST", "/exec", body)
    except BridgeError as exc:
        return {"ok": False, "code": exc.code, "error": exc.message}
    data = res["json"]
    if res["status"] == 200 and data.get("ok"):
        return {"ok": True, "data": data, "status": res["status"]}
    return {
        "ok": False,
        "status": res["status"],
        "code": str(data.get("code") or "refused"),
        "error": str(data.get("error") or f"HTTP {res['status']}"),
        "receipt_id": data.get("receipt_id", ""),
    }


def format_status(v: dict[str, Any]) -> str:
    if not v.get("ok"):
        return (
            f"host-exec bridge: DOWN · {v.get('url', '')}\n"
            f"  error: {v.get('error', 'unreachable')}\n"
            f"  token file: {v.get('token_file', '')} ({'present' if v.get('token_present') else 'missing'})"
        )
    b = v.get("bridge") or {}
    return (
        f"host-exec bridge: OK · {b.get('service', 'host-exec')} {b.get('version', '?')} on "
        f"http://{b.get('bind', '127.0.0.1')}:{b.get('port', '?')} · default deny · "
        f"{b.get('allow_count', '?')} allowlisted\n"
        f"  token file: {v.get('token_file', '')} ({'present' if v.get('token_present') else 'missing'})\n"
        f"  receipts: {b.get('receipts_file', '')}"
    )


def format_policy(v: dict[str, Any]) -> str:
    if not v.get("ok"):
        return f"host-exec policy: {v.get('error', 'failed')}"
    d = v["data"]
    lines = [
        "host-exec policy — default deny",
        f"allowlist ({len(d.get('allow', []))}): {', '.join(d.get('allow', []))}",
        f"allowed roots: {', '.join(d.get('allowed_roots', []))}",
        f"denied roots: {', '.join(d.get('denied_roots', []))}",
        "forbidden patterns:",
    ]
    lines.extend(f"  - {p}" for p in d.get("forbidden_patterns", []))
    lines.append("confirm required:")
    lines.extend(f"  - {p}" for p in d.get("confirm_rules", []))
    return "\n".join(lines)


def format_receipts(v: dict[str, Any]) -> str:
    if not v.get("ok"):
        return f"host-exec receipts: {v.get('error', 'failed')}"
    items = v["data"].get("receipts", [])
    if not items:
        return "host-exec receipts: none yet"
    lines = []
    for it in items:
        argv = " ".join(str(a) for a in it.get("argv", []))
        code = str(it.get("code") or "")
        exit_code = it.get("exit_code")
        decision = str(it.get("decision") or "")
        tag = f"{decision} ({code})" if code else decision
        exit_txt = f" exit={exit_code}" if exit_code is not None else ""
        lines.append(f"{it.get('time_utc', '')} {tag}{exit_txt} · {argv}")
    return "\n".join(lines)


def format_exec(v: dict[str, Any]) -> str:
    if not v.get("ok"):
        head = f"REFUSED [{v.get('code', 'error')}] {v.get('error', 'request refused')}"
        rid = v.get("receipt_id")
        return head + (f"\nreceipt: {rid}" if rid else "")
    d = v["data"]
    parts = []
    if d.get("stdout"):
        parts.append(str(d["stdout"]).rstrip("\n"))
    if d.get("stderr"):
        parts.append(str(d["stderr"]).rstrip("\n"))
    body = "\n".join(parts)
    footer = f"[exit {d.get('exit_code')} · {d.get('duration_ms')}ms"
    if d.get("timed_out"):
        footer += " · timed out"
    if d.get("truncated"):
        footer += " · output truncated"
    footer += f" · receipt {d.get('receipt_id', '')}]"
    return (body + "\n" + footer) if body else footer
