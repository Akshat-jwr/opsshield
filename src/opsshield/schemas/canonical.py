"""Canonical serialization and cryptographic hashing utilities."""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import UTC, datetime
from typing import Any


def utc_now() -> datetime:
    """Return current UTC datetime."""
    return datetime.now(UTC)


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return utc_now().isoformat()


def canonical_json(obj: Any) -> str:
    """Serialize an object into deterministic canonical JSON.

    Uses sorted dictionary keys, minimal separators, and ASCII escaping so
    identical structures always produce byte-for-byte identical JSON strings.
    """
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_text(text: str) -> str:
    """Return hex SHA-256 digest of a UTF-8 string."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_canonical(obj: Any) -> str:
    """Return hex SHA-256 digest of an object's canonical JSON representation."""
    return sha256_text(canonical_json(obj))


def compute_tool_manifest_hashes(
    description: str,
    input_schema: dict[str, Any],
) -> tuple[str, str]:
    """Compute separate (description_sha256, schema_sha256) digests for a tool."""
    return sha256_text(description), sha256_canonical(input_schema)


def hmac_sha256_hex(secret: str | bytes, message: str) -> str:
    """Compute HMAC-SHA256 hex digest using constant-time key encoding."""
    key_bytes = secret.encode("utf-8") if isinstance(secret, str) else secret
    return hmac.new(key_bytes, message.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_hmac_sha256_hex(secret: str | bytes, message: str, signature_hex: str) -> bool:
    """Verify HMAC-SHA256 hex digest using constant-time comparison."""
    expected = hmac_sha256_hex(secret, message)
    return hmac.compare_digest(expected, signature_hex)
