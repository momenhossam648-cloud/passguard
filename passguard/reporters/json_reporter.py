"""JSON reporter for PassGuard."""

from __future__ import annotations

import json
from typing import Any

from passguard.core.scorer import AuditResult


def render_json_report(result: AuditResult, *, indent: int = 2) -> str:
    """Render audit result as JSON."""
    payload: dict[str, Any] = result.to_dict()
    payload["meta"] = {
        "tool": "PassGuard",
        "mode": "offline-local",
        "note": "No password or hash was transmitted.",
    }
    return json.dumps(payload, indent=indent, ensure_ascii=False)
