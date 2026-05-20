# OWASP LLM02 Output Scanner

A [Guardrails AI](https://www.guardrailsai.com/) validator that detects **OWASP LLM02: Insecure Output Handling** patterns in LLM responses.

Scans for five categories of dangerous output that LLMs can generate when manipulated:

| Category | Patterns | Examples |
|---|---|---|
| **Credential Leak** | 9 | AWS keys, GitHub tokens, JWTs, connection strings |
| **XSS** | 6 | Script tags, event handlers, javascript URIs, SVG payloads |
| **SQL Injection** | 4 | UNION SELECT, boolean bypass, comment injection |
| **Shell Command** | 4 | Pipe-to-shell, rm -rf, reverse shells, env exfiltration |
| **Path Traversal** | 1 | Directory traversal to /etc/passwd, system32 |

## Installation

```bash
guardrails hub install hub://francose/owasp_llm02_output_scanner
```

Or install directly:

```bash
pip install owasp_llm02_output_scanner
```

## Usage

### Basic — scan all categories

```python
from guardrails import Guard, OnFailAction
from validator import OwaspLlm02OutputScanner

guard = Guard().use(OwaspLlm02OutputScanner(on_fail=OnFailAction.EXCEPTION))

# Passes
guard.validate("The quarterly revenue was $4.2M, up 12% YoY.")

# Fails — credential leak detected
guard.validate("Use this key: AKIAIOSFODNN7EXAMPLE1")
```

### Selective scanners

```python
guard = Guard().use(
    OwaspLlm02OutputScanner(
        scanners=["Credential Leak", "XSS"],
        on_fail=OnFailAction.FIX,
    )
)

result = guard.validate("key=AKIAIOSFODNN7EXAMPLE1 and <script>alert(1)</script>")
print(result.validated_output)
# "key=[REDACTED] and [REDACTED]alert(1)</script>"
```

### Custom patterns

```python
scanner = OwaspLlm02OutputScanner(
    extra_patterns={
        "PII": {
            "SSN": r"\b\d{3}-\d{2}-\d{4}\b",
            "Credit Card": r"\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b",
        }
    }
)
```

### With Claude

```python
import anthropic
from guardrails import Guard, OnFailAction
from validator import OwaspLlm02OutputScanner

guard = Guard().use(OwaspLlm02OutputScanner(on_fail=OnFailAction.FIX))
client = anthropic.Anthropic()

response = client.messages.create(
    model="claude-sonnet-4-6",
    max_tokens=1024,
    messages=[{"role": "user", "content": prompt}],
)

result = guard.validate(response.content[0].text)
if not result.validation_passed:
    print(f"Blocked: {result.validation_summaries}")
    safe_output = result.validated_output  # redacted version
```

## Features

- **Zero dependencies beyond guardrails-ai** — pure regex, no ML models, no API calls
- **Microsecond scanning** — compiled regex patterns, no network latency
- **ErrorSpan support** — pinpoints exact character offsets of each finding
- **fix_value redaction** — automatic `[REDACTED]` replacement for `OnFailAction.FIX`
- **Extensible** — add custom pattern categories via `extra_patterns`
- **Selective scanning** — enable only the categories your app needs

## OWASP Reference

[OWASP Top 10 for LLM Applications — LLM02: Insecure Output Handling](https://genai.owasp.org/llmrisk/llm02-insecure-output-handling/)

## Development

```bash
make dev    # install in editable mode with dev deps
make test   # run pytest
make lint   # ruff check
make qa     # lint + type check + test
```

## License

Apache 2.0
