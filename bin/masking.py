"""Mask secret values and compute stable finding IDs."""
from __future__ import annotations

import hashlib
import math
import re

HIGH_ENTROPY_RE = re.compile(r"[A-Za-z0-9_\-+/=.]{16,}")
SECRET_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}"),
    re.compile(r"sk_live_[A-Za-z0-9]{16,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
]


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def mask_value(value: str) -> str:
    value = (value or "").strip()
    if not value:
        return "***"
    if value.upper() == "REDACTED":
        return "REDACTED"
    fingerprint = hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]
    prefix = value[:4] if len(value) >= 8 else ""
    return f"{prefix}***{fingerprint}" if prefix else f"***{fingerprint}"


def _mask_token(match: re.Match[str]) -> str:
    token = match.group(0)
    if shannon_entropy(token) >= 4.0:
        return "***"
    return token


def mask_snippet(snippet: str, secret: str = "") -> str:
    text = snippet or ""
    if secret and secret.upper() != "REDACTED":
        text = text.replace(secret, mask_value(secret))
    text = HIGH_ENTROPY_RE.sub(_mask_token, text)
    for pattern in SECRET_PATTERNS:
        text = pattern.sub("***", text)
    return text


def compute_finding_id(
    tool: str,
    rule: str,
    rule_id: str,
    normalized_path: str,
    line: int,
    masked_value: str,
    ordinal: int = 0,
) -> str:
    rule_identifier = rule_id or rule
    value_hash = hashlib.sha256((masked_value or "").encode("utf-8")).hexdigest()
    raw = "\0".join(
        [tool, rule_identifier, normalized_path, str(line), value_hash, str(ordinal)]
    )
    return "sha256:" + hashlib.sha256(raw.encode("utf-8")).hexdigest()
