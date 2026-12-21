"""Remove secrets from configuration text before it is shown to an LLM or written to a report.

Config files routinely contain credentials (DB passwords, API tokens, private keys). Even a
local LLM should not see them: prompts and answers end up in logs, reports and caches.
Redaction is applied to `Setting.raw` and to any text that leaves the deterministic engine.
"""

from __future__ import annotations

import re

MASK = "<REDACTED>"

_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # PEM private keys / certificates bodies
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----"),
     f"-----BEGIN PRIVATE KEY-----{MASK}-----END PRIVATE KEY-----"),
    # key = value / key: value / "key": "value" where the key ENDS with a secret word
    # ("db_password", "client_secret"), so policy names such as MinimumPasswordLength or
    # PasswordAuthentication stay readable. Booleans / on-off flags are never secrets.
    (re.compile(
        r"(?i)(\"?[\w.-]*(?:pass(?:word|wd|phrase)?|secret|token|api[_-]?key|access[_-]?key|"
        r"private[_-]?key|credentials?|auth[_-]?key)\"?\s*[:=]\s*)"
        r"(?!(?:yes|no|on|off|true|false|0|1)\b)(\"[^\"]*\"|'[^']*'|[^\s,;]+)"
     ), rf"\1{MASK}"),
    # HTTP Authorization header values: base64 user:password for Basic, tokens for the rest
    # (nginx `proxy_set_header Authorization "Basic ..."`, curl -H, YAML/JSON headers)
    (re.compile(r"(?i)(\b(?:proxy-)?authorization\b[\"']?\s*[:=]?\s*[\"']?\s*"
                r"(?:basic|bearer|digest|negotiate|token)\s+)[^\s\"';,]+"), rf"\1{MASK}"),
    # credentials embedded in URLs: scheme://user:password@host
    (re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://[^\s:/@]+:)[^\s@/]+@"), rf"\1{MASK}@"),
    # well-known token formats
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), MASK),                         # AWS access key id
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), MASK),               # GitHub tokens
    (re.compile(r"\beyJ[\w-]+\.[\w-]+\.[\w-]+\b"), MASK),                # JWT
    (re.compile(r"\$(?:1|2[aby]?|5|6|y)\$[^\s:]+"), MASK),               # crypt(3) hashes
]


def redact(text: str) -> str:
    for rx, repl in _PATTERNS:
        text = rx.sub(repl, text)
    return text
