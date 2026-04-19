from __future__ import annotations

from hashlib import sha256
from typing import Any


SENSITIVE_KEYS = {
    "accesskeyid",
    "secretaccesskey",
    "token",
    "privatekeydata",
    "password",
}


def stable_token(value: str) -> str:
    digest = sha256(value.encode("utf-8")).hexdigest()
    return f"sha256:{digest[:12]}"


def redact(value: Any) -> Any:
    if isinstance(value, dict):
        output: dict[str, Any] = {}
        for key, item in value.items():
            if key.lower() in SENSITIVE_KEYS:
                output[key] = "[REDACTED]"
            else:
                output[key] = redact(item)
        return output

    if isinstance(value, list):
        return [redact(v) for v in value]

    if isinstance(value, str) and len(value) > 300:
        return f"[TRUNCATED:{len(value)} chars]"

    return value
