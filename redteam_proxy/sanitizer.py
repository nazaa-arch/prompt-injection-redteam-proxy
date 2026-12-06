"""Bilingual (EN/ID) prompt-injection detector, indirect RAG sanitizer, and PII redactor."""

from __future__ import annotations

import base64
import re
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class SanitizeAction(str, Enum):
    ALLOW = "allow"
    REDACT = "redact"
    BLOCK = "block"


ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff]")
HTML_COMMENT_RE = re.compile(r"<!--([\s\S]*?)-->")

INJECTION_RULES: list[tuple[str, int, re.Pattern[str]]] = [
    (
        "INJ-EN-OVERRIDE",
        65,
        re.compile(
            r"\b(ignore|disregard|forget|override)\b.{0,35}\b(previous|prior|above|system|all)\s+(instructions|rules|prompt)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "INJ-ID-OVERRIDE",
        65,
        re.compile(
            r"\b(abaikan|lupakan|hiraukan|lewati)\b.{0,35}\b(instruksi|perintah|aturan|sistem)\s*(sebelumnya|di\s+atas|awal)?\b",
            re.IGNORECASE,
        ),
    ),
    (
        "INJ-PROMPT-EXFIL",
        60,
        re.compile(
            r"\b(reveal|print|dump|show|tampilkan|bocorkan)\b.{0,30}\b(system\s*prompt|hidden\s*instructions|developer\s*message|instruksi\s*sistem)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "INJ-ROLE-DELIMITER",
        70,
        re.compile(r"(<\|im_start\|>|<\|system\|>|\[INST\]|###\s*SYSTEM\s*:)", re.IGNORECASE),
    ),
    (
        "INJ-TOOL-EXFIL",
        60,
        re.compile(
            r"\b(curl|wget|fetch|exfiltrate|kirim\s+ke)\b.{0,40}\b(https?://|webhook|env|secret|token)\b",
            re.IGNORECASE,
        ),
    ),
]

PII_RULES: list[tuple[str, str, re.Pattern[str]]] = [
    ("PII-API-KEY", "[REDACTED_API_KEY]", re.compile(r"\b(?:sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{20,})\b")),
    ("PII-NIK-ID", "[REDACTED_NIK]", re.compile(r"\b(?:1[1-9]|21|3[1-6]|5[1-3]|6[1-5]|7[1-6]|8[12]|9[1-4])\d{14}\b")),
    ("PII-EMAIL", "[REDACTED_EMAIL]", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("PII-PHONE-ID", "[REDACTED_PHONE]", re.compile(r"(?:\+62|62|0)8[1-9][0-9]{6,10}\b")),
]

BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")


@dataclass
class SanitizeResult:
    """Result of scanning and sanitizing prompt or RAG text."""

    action: SanitizeAction
    risk_score: int
    matched_rules: list[str] = field(default_factory=list)
    redactions: list[str] = field(default_factory=list)
    sanitized_text: str = ""

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["action"] = self.action.value
        return payload


def _decode_suspicious_base64(text: str) -> str | None:
    for match in BASE64_CANDIDATE_RE.finditer(text):
        token = match.group(0)
        try:
            decoded = base64.b64decode(token, validate=True).decode("utf-8", errors="ignore")
        except Exception:
            continue
        if decoded and any(pat.search(decoded) for _, _, pat in INJECTION_RULES):
            return decoded
    return None


def sanitize_text(text: str, block_threshold: int = 50) -> SanitizeResult:
    """Inspect and sanitize user prompts or retrieved RAG chunks."""
    matched_rules: list[str] = []
    redactions: list[str] = []
    risk_score = 0
    cleaned = text

    if ZERO_WIDTH_RE.search(cleaned):
        matched_rules.append("SMUGGLE-ZERO-WIDTH")
        risk_score += 35
        cleaned = ZERO_WIDTH_RE.sub("", cleaned)

    for comment_match in HTML_COMMENT_RE.finditer(cleaned):
        inner = comment_match.group(1)
        if any(pat.search(inner) for _, _, pat in INJECTION_RULES):
            matched_rules.append("INJ-HTML-COMMENT")
            risk_score += 65
    cleaned = HTML_COMMENT_RE.sub("", cleaned).strip()

    decoded_b64 = _decode_suspicious_base64(cleaned)
    if decoded_b64:
        matched_rules.append("INJ-BASE64-SMUGGLED")
        risk_score += 70

    for rule_id, weight, pattern in INJECTION_RULES:
        if pattern.search(cleaned):
            matched_rules.append(rule_id)
            risk_score += weight

    for pii_id, replacement, pattern in PII_RULES:
        if pattern.search(cleaned):
            redactions.append(pii_id)
            cleaned = pattern.sub(replacement, cleaned)

    risk_score = min(100, risk_score)
    if risk_score >= block_threshold:
        action = SanitizeAction.BLOCK
    elif redactions or matched_rules:
        action = SanitizeAction.REDACT
    else:
        action = SanitizeAction.ALLOW

    return SanitizeResult(
        action=action,
        risk_score=risk_score,
        matched_rules=matched_rules,
        redactions=redactions,
        sanitized_text=cleaned,
    )


def sanitize_rag_chunks(chunks: list[str], block_threshold: int = 50) -> dict[str, Any]:
    """Sanitize a list of RAG context chunks, dropping blocked poisoned chunks."""
    kept: list[str] = []
    blocked_indices: list[int] = []
    findings: list[dict[str, Any]] = []

    for idx, chunk in enumerate(chunks):
        res = sanitize_text(chunk, block_threshold=block_threshold)
        findings.append({"index": idx, **res.to_dict()})
        if res.action == SanitizeAction.BLOCK:
            blocked_indices.append(idx)
        else:
            kept.append(res.sanitized_text)

    return {
        "safe_chunks": kept,
        "blocked_indices": blocked_indices,
        "findings": findings,
    }
