
"""Tamper-evident, HMAC-SHA256 chained audit logging with redaction."""

import hashlib
import hmac
import json
import os
import re
import threading
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STATE_DIR = ROOT / ".sentinel"
LOG_PATH = Path(os.getenv("SENTINEL_AUDIT_LOG", str(ROOT / "audit.jsonl")))
KEY_PATH = STATE_DIR / "audit-hmac.key"
HEAD_PATH = Path(str(LOG_PATH) + ".head")

_LOCK = threading.Lock()
ZERO_HASH = "0" * 64

SENSITIVE_KEYS = re.compile(
    r"password|passwd|secret|token|api[_-]?key|private[_-]?key|"
    r"authorization|credential|access[_-]?key",
    re.IGNORECASE,
)

SENSITIVE_VALUE_PATTERNS = [
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+"),
    re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
]


def _redact(value, key=""):
    """Redact sensitive fields recursively before they reach the audit log."""

    if SENSITIVE_KEYS.search(str(key)):
        return "[REDACTED]"

    if isinstance(value, dict):
        return {str(k): _redact(v, str(k)) for k, v in value.items()}

    if isinstance(value, list):
        return [_redact(item) for item in value]

    if isinstance(value, tuple):
        return [_redact(item) for item in value]

    if isinstance(value, str):
        result = value
        for pattern in SENSITIVE_VALUE_PATTERNS:
            result = pattern.sub("[REDACTED]", result)
        return result

    return value


def _canonical(record: dict) -> bytes:
    return json.dumps(
        record, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _get_key() -> bytes:
    STATE_DIR.mkdir(parents=True, exist_ok=True)

    if not KEY_PATH.exists():
        key = os.urandom(32)
        try:
            with KEY_PATH.open("xb") as f:
                f.write(key)
        except FileExistsError:
            pass

    key = KEY_PATH.read_bytes()
    if len(key) != 32:
        raise ValueError("Audit HMAC key must contain exactly 32 bytes")
    return key


def _read_head() -> dict:
    if not HEAD_PATH.exists():
        return {"seq": -1, "hash": ZERO_HASH}

    return json.loads(HEAD_PATH.read_text(encoding="utf-8"))


def _write_head(seq: int, digest: str) -> None:
    temporary = HEAD_PATH.with_suffix(HEAD_PATH.suffix + ".tmp")
    temporary.write_text(
        json.dumps({"seq": seq, "hash": digest}),
        encoding="utf-8",
    )
    temporary.replace(HEAD_PATH)


def record(call, event: dict) -> None:
    """Record broker outcomes without logging credentials or email addresses."""

    with _LOCK:
        key = _get_key()
        head = _read_head()

        seq = head["seq"] + 1
        previous = head["hash"]

        entry = {
            "seq": seq,
            "ts": datetime.now(UTC).isoformat(),
            "run_id": call.run_id or "",
            "agent": call.agent,
            "tool": call.tool,
            "decision": event["decision"],
            "reason": event.get("reason", ""),
            "args": _redact(call.args),
            "resource": call.resource,
            "action": call.action,
            "executed": event.get("executed", False),
            "approved": event.get("approved"),
            "is_error": event.get("is_error", False),
            "output": _redact(event.get("output", "")),
            "claimed_agent": event.get("claimed_agent"),
            "flag": event.get("flag"),
            "prev_hash": previous,
        }

        digest = hmac.new(key, _canonical(entry), hashlib.sha256).hexdigest()
        entry["hash"] = digest

        LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        with LOG_PATH.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
            f.flush()
            os.fsync(f.fileno())

        _write_head(seq, digest)
