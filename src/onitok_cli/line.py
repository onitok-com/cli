"""wellmanifest/data-gateway data-plane.line/v1 parser and fail-closed dispatcher."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

LINE_RE = re.compile(r"^([a-z0-9._-]+):\s*(\S+)\s*(\{.*\})?\s*$")
SUPPORTED_OPS = {"tenant.inspect", "config.read", "resource.read"}


def parse_line(raw: str) -> tuple[str, str, dict[str, Any]]:
    """Parse a single `op: target {json}` command line."""
    match = LINE_RE.match(raw.strip())
    if not match:
        raise ValueError("line_syntax_invalid")
    op, target, payload_raw = match.group(1), match.group(2), match.group(3)
    payload = json.loads(payload_raw) if payload_raw else {}
    if not isinstance(payload, dict):
        raise ValueError("line_payload_must_be_object")
    return op, target, payload


def _read_env_summary(env_path: Path) -> dict[str, str]:
    """Read non-secret configuration keys from a Local Box .env file."""
    if not env_path.is_file():
        return {}
    safe_keys = {
        "ONITOK_DOMAIN",
        "ONITOK_TENANT",
        "INGRESS_HTTPS_PORT",
        "ONITOK_SMTP_HOST",
        "ONITOK_SMTP_PORT",
        "ONITOK_SMTP_ENCRYPTION",
        "ONITOK_MAIL_FROM",
    }
    summary: dict[str, str] = {}
    for line in env_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        k, v = stripped.split("=", 1)
        if k in safe_keys:
            summary[k] = v
    return summary


def execute_line(raw: str, env_path: Path | None = None) -> dict[str, Any]:
    """Execute a supported data-plane.line/v1 command or fail closed."""
    try:
        op, target, payload = parse_line(raw)
    except ValueError as exc:
        return {"type": "error", "code": "GW-LINE-INVALID-001", "error": str(exc)}

    if op not in SUPPORTED_OPS:
        return {
            "type": "error",
            "code": "GW-UNSUPPORTED-001",
            "op": op,
            "target": target,
            "message": f"Unsupported data-plane.line/v1 operation: {op}",
        }

    resolved_env = env_path or Path(".env")
    if op == "config.read":
        return {"type": "result", "op": op, "target": target, "data": _read_env_summary(resolved_env)}
    if op == "tenant.inspect":
        return {
            "type": "result",
            "op": op,
            "target": target,
            "data": {"tenant": target, "scope": f"scope://onitok/{target}/default", "payload": payload},
        }
    return {"type": "result", "op": op, "target": target, "data": {"uri": target, "payload": payload}}
