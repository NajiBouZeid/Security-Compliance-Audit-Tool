"""Source provenance: know exactly which file every control came from.

The lock file (data/raw/sources.lock.json) stores the SHA-256 of each source document. Ingestion
refuses files whose hash changed unexpectedly - a first line of defence against knowledge-base
poisoning (someone swapping or editing a standard to plant false guidance).
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

import yaml
from pydantic import BaseModel

from sca.core.config import PROJECT_ROOT, get_settings

SOURCES_FILE = PROJECT_ROOT / "configs" / "sources.yaml"


class Source(BaseModel):
    id: str
    framework: str
    version: str
    method: str                      # "auto" | "manual"
    file: str                        # relative to data/raw
    license: str = ""
    url: str | None = None
    instructions: str | None = None

    def path(self) -> Path:
        return (get_settings().paths.resolved("data_raw") / self.file).resolve()


class IntegrityError(RuntimeError):
    pass


def load_sources() -> list[Source]:
    data = yaml.safe_load(SOURCES_FILE.read_text(encoding="utf-8"))
    return [Source(**s) for s in data["sources"]]


def get_source(source_id: str) -> Source:
    for s in load_sources():
        if s.id == source_id:
            return s
    raise KeyError(source_id)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def lock_path() -> Path:
    return get_settings().paths.resolved("data_raw") / "sources.lock.json"


def read_lock() -> dict[str, dict]:
    p = lock_path()
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}


def record(source: Source) -> str:
    """Hash a source file and store it in the lock file (trust-on-first-use)."""
    digest = sha256_file(source.path())
    lock = read_lock()
    lock[source.id] = {
        "file": source.file,
        "sha256": digest,
        "recorded_at": datetime.now(UTC).isoformat(timespec="seconds"),
    }
    lock_path().write_text(json.dumps(lock, indent=2), encoding="utf-8")
    return digest


def verify(source: Source) -> str:
    """Return the file hash, raising IntegrityError if it differs from the lock file."""
    path = source.path()
    if not path.exists():
        raise FileNotFoundError(f"{source.id}: expected file at {path}")
    digest = sha256_file(path)
    expected = read_lock().get(source.id, {}).get("sha256")
    if expected is None:
        raise IntegrityError(
            f"{source.id}: not in sources.lock.json - run scripts/download_sources.py "
            "(or `--register` for manual files) to record its hash first"
        )
    if digest != expected:
        raise IntegrityError(
            f"{source.id}: hash mismatch (expected {expected[:12]}..., got {digest[:12]}...). "
            "The file changed since it was registered."
        )
    return digest
