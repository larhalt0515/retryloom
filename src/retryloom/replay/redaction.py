"""Conservative output protection; does not authorize credential handling."""
import json
import re

REDACTED = "[REDACTED]"
_FIELDS = re.compile(r"(?i)(?:^|[_-])(?:api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|device[_-]?code|user[_-]?code|authorization[_-]?code|password|secret|cookie|authorization|credential)(?:$|[_-])")
_PATTERNS = (
    re.compile(r"\b(?:sk-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9_]{8,}|github_pat_[A-Za-z0-9_]{8,})\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"),
    re.compile(r"(?i)(\b(?:Bearer|Basic)\s+)[A-Za-z0-9_+/=.\-]+"),
    re.compile(r"(?im)(\b(?:[A-Z_]*API_KEY|[A-Z_]*ACCESS_TOKEN|[A-Z_]*REFRESH_TOKEN|DEVICE_CODE|USER_CODE|AUTHORIZATION_CODE|PASSWORD|SECRET|COOKIE|AUTHORIZATION)\s*[:=]\s*)([^\r\n]+)"),
    re.compile(r"-----BEGIN (?:[A-Z ]*PRIVATE KEY)-----.*?-----END (?:[A-Z ]*PRIVATE KEY)-----", re.S),
    re.compile(r"(https?://)[^\s/@]+:[^\s/@]+@"),
)


def _secret_key(key) -> bool:
    name = re.sub(r"([a-z])([A-Z])", r"\1_\2", str(key)).lower()
    return name in {"token", "credentials", "cookies"} or bool(_FIELDS.search(name))


def redact_value(value):
    if isinstance(value, dict):
        return {key: REDACTED if _secret_key(key) else redact_value(item)
                for key, item in value.items()}
    if isinstance(value, list):
        return [redact_value(item) for item in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


def redact_text(text: str) -> str:
    if type(text) is not str:
        raise ValueError("output protection requires text")
    # Preserve ordinary JSON byte-for-byte; only reserialize when a secret was removed.
    try:
        parsed = json.loads(text)
    except (ValueError, RecursionError):
        parsed = None
    if isinstance(parsed, (dict, list)):
        try:
            safe = redact_value(parsed)
            if safe != parsed:
                return json.dumps(safe, ensure_ascii=False)
        except RecursionError:
            return "[OUTPUT WITHHELD: nesting limit]"
    output = text
    for index, pattern in enumerate(_PATTERNS):
        output = pattern.sub((lambda m: m.group(1) + REDACTED) if index in (2, 3, 5)
                             else REDACTED, output)
    output = re.sub(r'(?i)(["\'](?:access_token|refresh_token|id_token|device_code|user_code|authorization_code|api_key|password|secret|cookie|authorization)["\']\s*:\s*["\'])([^"\'\r\n]*)',
                    lambda m: m.group(1) + REDACTED, output)
    # JSONL output is common for Codex. Keep record boundaries.
    if '\n' in output:
        output = ''.join(redact_text(line.rstrip('\r\n')) + line[len(line.rstrip('\r\n')):]
                         for line in output.splitlines(keepends=True))
    return output
