from __future__ import annotations

import hashlib
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, TypeVar


T = TypeVar("T")


def audit_call(tool: str, arguments: dict[str, Any], call: Callable[[], T]) -> T:
    started = time.monotonic()
    arguments_hash = hashlib.sha256(
        json.dumps(arguments, sort_keys=True, ensure_ascii=True).encode("utf-8")
    ).hexdigest()[:16]
    success = False
    result_bytes = 0
    error_type: str | None = None
    try:
        result = call()
        result_bytes = len(json.dumps(result, ensure_ascii=False).encode("utf-8"))
        success = True
        return result
    except Exception as exc:
        error_type = type(exc).__name__
        raise
    finally:
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "caller": os.environ.get("CATALOG_MCP_CALLER", "catalog-agent"),
            "tool": tool,
            "arguments_sha256_16": arguments_hash,
            "success": success,
            "error_type": error_type,
            "result_bytes": result_bytes,
            "duration_ms": round((time.monotonic() - started) * 1000, 2),
        }
        path = Path(os.environ.get("CATALOG_MCP_AUDIT_LOG", "/var/log/a3-catalog/audit.jsonl"))
        path.parent.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(descriptor, (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8"))
        finally:
            os.close(descriptor)
