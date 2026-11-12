"""Small JSON file cache for LLM outputs (key -> raw text).

Robust to the failure seen on a full disk: an empty or corrupt file is treated as an empty
cache, and writes go to a temporary file that is then renamed, so a failed write never
truncates what was already cached.
"""

from __future__ import annotations

import json
import os
from pathlib import Path


class JsonCache:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.data: dict[str, str] = self._load()

    def _load(self) -> dict[str, str]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError, UnicodeDecodeError):
            return {}
        return data if isinstance(data, dict) else {}

    def get(self, key: str) -> str | None:
        return self.data.get(key)

    def __contains__(self, key: str) -> bool:
        return key in self.data

    def set(self, key: str, value: str) -> None:
        self.data[key] = value
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.write_text(json.dumps(self.data, indent=1), encoding="utf-8")
        os.replace(tmp, self.path)
