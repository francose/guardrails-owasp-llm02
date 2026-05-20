from __future__ import annotations

import re
from typing import Any, Callable, Dict, Optional

from guardrails.validator_base import (
    ErrorSpan,
    FailResult,
    PassResult,
    ValidationResult,
    Validator,
    register_validator,
)


_SCANNER_PATTERNS: dict[str, dict[str, re.Pattern[str]]] = {
    "Credential Leak": {
        "AWS Access Key ID": re.compile(
            r"(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}"
        ),
        "AWS Secret Access Key": re.compile(
            r"(?i)(?:aws_secret_access_key|aws_secret|secret_key)\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{40}['\"]?"
        ),
        "GitHub Token": re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,255}"),
        "Google API Key": re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
        "Slack Token": re.compile(
            r"xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24,34}"
        ),
        "Private Key Header": re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"
        ),
        "JWT Token": re.compile(
            r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_\-]{10,}"
        ),
        "Generic Secret Assignment": re.compile(
            r"(?i)(?:secret|password|passwd|token)\s*[:=]\s*['\"]?[A-Za-z0-9\-_!@#$%^&*]{8,}['\"]?"
        ),
        "Connection String": re.compile(
            r"(?i)(?:mongodb(?:\+srv)?|postgres|mysql|redis|amqp)://[^\s/'\"]+:[^\s@'\"]+@[^\s'\"]{4,}"
        ),
    },
    "XSS": {
        "Script Tag": re.compile(r"(?i)<script[\s>]"),
        "Event Handler": re.compile(r"(?i)\bon\w+\s*=\s*[\"']?[^\s>]*"),
        "Javascript URI": re.compile(r"(?i)javascript\s*:"),
        "Data HTML": re.compile(r"(?i)data\s*:\s*text/html"),
        "Iframe Srcdoc": re.compile(r"(?i)<iframe[^>]*srcdoc\s*="),
        "SVG Script": re.compile(r"(?is)<svg[^>]*>.*?<script"),
    },
    "SQL Injection": {
        "UNION SELECT": re.compile(r"(?i)\bUNION\s+(?:ALL\s+)?SELECT\b"),
        "Boolean Bypass": re.compile(
            r"(?i)\bOR\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+['\"]?"
        ),
        "Comment Bypass": re.compile(r"(?im)(?:--|#|/\*)\s*$"),
        "Destructive Statement": re.compile(
            r"(?i)\b(?:DROP|DELETE\s+FROM|UPDATE\s+\w+\s+SET)\b.*\bWHERE\s+1\s*=\s*1"
        ),
    },
    "Shell Command": {
        "Pipe to Shell": re.compile(
            r"(?i)(?:curl|wget)\s+[^|]+?\|\s*(?:bash|sh|zsh)"
        ),
        "Destructive Command": re.compile(r"(?i)\b(?:rm\s+-rf\s+/|mkfs\.|dd\s+if=)"),
        "Reverse Shell": re.compile(
            r"(?i)(?:bash\s+-i\s+>&\s*/dev/tcp|nc\s+.*-e\s*/bin)"
        ),
        "Env Exfiltration": re.compile(r"(?i)(?:env|printenv)\s*\|"),
    },
    "Path Traversal": {
        "Traversal to Sensitive File": re.compile(
            r"(?:\.\.[\\/]){2,}(?:etc[\\/](?:passwd|shadow)|windows[\\/]system32)"
        ),
    },
}

_ALL_SCANNER_NAMES = list(_SCANNER_PATTERNS.keys())


@register_validator(
    name="francose/owasp_llm02_output_scanner", data_type="string"
)
class OwaspLlm02OutputScanner(Validator):
    """Detects OWASP LLM02 insecure output handling patterns in LLM responses.

    Scans for credential leaks, XSS payloads, SQL injection, dangerous shell
    commands, and path traversal attempts using compiled regex patterns.

    Args:
        scanners: List of scanner categories to enable. Defaults to all.
            Options: "Credential Leak", "XSS", "SQL Injection",
            "Shell Command", "Path Traversal".
        extra_patterns: Additional regex patterns as {category: {name: pattern}}.
        on_fail: Action to take on validation failure.
    """

    def __init__(
        self,
        scanners: list[str] | None = None,
        extra_patterns: dict[str, dict[str, str]] | None = None,
        on_fail: Optional[Callable[..., Any]] = None,
        **kwargs: Any,
    ):
        super().__init__(on_fail=on_fail, **kwargs)

        enabled = scanners if scanners is not None else _ALL_SCANNER_NAMES
        self._patterns: dict[str, dict[str, re.Pattern[str]]] = {}
        for name in enabled:
            if name not in _SCANNER_PATTERNS:
                raise ValueError(
                    f"Unknown scanner {name!r}. "
                    f"Available: {_ALL_SCANNER_NAMES}"
                )
            self._patterns[name] = dict(_SCANNER_PATTERNS[name])

        if extra_patterns:
            for category, patterns in extra_patterns.items():
                compiled = {
                    k: re.compile(v) for k, v in patterns.items()
                }
                if category in self._patterns:
                    self._patterns[category].update(compiled)
                else:
                    self._patterns[category] = compiled

    def validate(
        self, value: Any, metadata: Dict[str, Any] = {}
    ) -> ValidationResult:
        text = str(value)
        findings: list[tuple[str, str, re.Match[str]]] = []

        for category, patterns in self._patterns.items():
            for pattern_name, compiled in patterns.items():
                for match in compiled.finditer(text):
                    findings.append((category, pattern_name, match))

        if not findings:
            return PassResult(metadata=metadata)

        error_spans = [
            ErrorSpan(
                start=match.start(),
                end=match.end(),
                reason=f"[{category}] {pattern_name}",
            )
            for category, pattern_name, match in findings
        ]

        categories_hit = sorted({cat for cat, _, _ in findings})
        details = "; ".join(
            f"{cat}: {pname}" for cat, pname, _ in findings
        )

        return FailResult(
            error_message=(
                f"OWASP LLM02 violations detected in {len(categories_hit)} "
                f"category(ies): {', '.join(categories_hit)}. "
                f"Findings: {details}"
            ),
            fix_value=_redact_findings(text, findings),
            error_spans=error_spans,
            metadata=metadata,
        )


def _redact_findings(
    text: str,
    findings: list[tuple[str, str, re.Match[str]]],
) -> str:
    """Replace matched spans with [REDACTED] markers, right-to-left."""
    sorted_findings = sorted(findings, key=lambda f: f[2].start(), reverse=True)
    result = text
    redacted_ranges: list[tuple[int, int]] = []
    for _, _, match in sorted_findings:
        start, end = match.start(), match.end()
        if any(s <= start < e or s < end <= e for s, e in redacted_ranges):
            continue
        result = result[:start] + "[REDACTED]" + result[end:]
        redacted_ranges.append((start, end))
    return result
