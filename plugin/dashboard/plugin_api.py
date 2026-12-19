"""Dashboard backend for the host-exec plugin.

GET  /api/plugins/host-exec/status -> bridge health + token-file state
POST /api/plugins/host-exec/exec   -> body {argv:[...], cwd?, timeout_ms?, confirm?}

The plugin calls the loopback bridge (default http://127.0.0.1:8786) with the
token from ~/.config/hermes-hubs/host-exec.token. The bridge enforces the
allowlist, path jail, forbidden patterns, confirm rules and receipts; this
module only validates the request shape and forwards it.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Body
from fastapi.responses import JSONResponse

router = APIRouter()

_PLUGIN_DIR = Path(__file__).resolve().parent.parent
_LOGIC: Any = None


def _logic() -> Any:
    global _LOGIC
    if _LOGIC is not None:
        return _LOGIC
    name = "host_exec_logic"
    cached = sys.modules.get(name)
    if cached is not None and getattr(cached, "_hermes_plugin_logic_loaded", False):
        _LOGIC = cached
        return _LOGIC
    sys.modules.pop(name, None)
    spec = importlib.util.spec_from_file_location(name, _PLUGIN_DIR / "host_exec.py")
    if spec is None or spec.loader is None:
        raise RuntimeError("host-exec: host_exec.py not found beside the dashboard dir")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    try:
        spec.loader.exec_module(mod)
    except Exception:
        sys.modules.pop(name, None)
        raise
    mod._hermes_plugin_logic_loaded = True
    _LOGIC = mod
    return _LOGIC


@router.get("/status")
def host_exec_status() -> Any:
    """Bridge health, URL and token-file presence. Always 200 with ok/reachable flags."""
    res = _logic().status()
    res["reachable"] = bool(res.get("bridge") is not None and res.get("ok"))
    return JSONResponse(status_code=200, content=res)


@router.post("/exec")
def host_exec_exec(body: dict[str, Any] | None = Body(default=None)) -> Any:
    """Run one fixed argv list on the host through the bridge (default-deny, receipts)."""
    payload = body if isinstance(body, dict) else {}
    argv = payload.get("argv")
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
        return JSONResponse(
            status_code=400,
            content={"ok": False, "code": "invalid_argv", "error": "argv must be a non-empty list of strings"},
        )
    if len(argv) > 64:
        return JSONResponse(
            status_code=400,
            content={"ok": False, "code": "invalid_argv", "error": "argv has more than 64 entries"},
        )
    cwd = payload.get("cwd")
    if cwd is not None and not isinstance(cwd, str):
        return JSONResponse(
            status_code=400,
            content={"ok": False, "code": "invalid_cwd", "error": "cwd must be a string"},
        )
    timeout_ms = payload.get("timeout_ms")
    if timeout_ms is not None and (not isinstance(timeout_ms, int) or isinstance(timeout_ms, bool)):
        return JSONResponse(
            status_code=400,
            content={"ok": False, "code": "invalid_timeout", "error": "timeout_ms must be an integer"},
        )
    confirm = payload.get("confirm", False)
    if not isinstance(confirm, bool):
        return JSONResponse(
            status_code=400,
            content={"ok": False, "code": "invalid_confirm", "error": "confirm must be a boolean"},
        )
    logic = _logic()
    try:
        resp = logic._request(
            "POST",
            "/exec",
            {"argv": argv, "cwd": cwd, "timeout_ms": timeout_ms, "confirm": confirm},
            timeout=logic.TIMEOUT_SECONDS,
        )
    except logic.BridgeError as exc:
        status = 503 if exc.code in ("bridge_unreachable", "bridge_timeout") else 502
        return JSONResponse(
            status_code=status,
            content={"ok": False, "code": exc.code, "error": exc.message},
        )
    return JSONResponse(status_code=int(resp["status"]), content=resp["json"])
