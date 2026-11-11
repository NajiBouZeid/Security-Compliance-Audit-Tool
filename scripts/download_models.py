"""Download the Hugging Face models once (the tool then runs offline).

Usage:
    uv run python scripts/download_models.py

Built for slow / unstable links:
  * small files (config, tokenizer) go through huggingface_hub;
  * weight files are fetched with HTTP Range requests: an interrupted or stalled transfer
    RESUMES where it stopped instead of restarting (the hub client restarts big files from 0
    after a crash), with a stall timeout;
  * every weight file is verified against its SHA-256 (the hub publishes it as the ETag)
    before it is placed in the cache - the same integrity rule as for the standards.
ONNX / TF / Flax copies are skipped. The injection classifier is not downloaded: it is built
by scripts/train_injection.py (docs/decisions/0006-security-layer.md).
"""

from __future__ import annotations

import hashlib
import os
import time
from pathlib import Path

os.environ["SCA_ALLOW_DOWNLOADS"] = "1"
os.environ["HF_HUB_OFFLINE"] = "0"

import httpx  # noqa: E402
from huggingface_hub import HfApi, hf_hub_url, snapshot_download  # noqa: E402

from sca.core.config import get_settings  # noqa: E402

SKIP = ["onnx/*", "*.onnx", "imgs/*", "*.jpg", "*.png", "*.h5", "*.msgpack", "*.ot",
        "openvino/*", "tf_model*", "flax*", "rust_model*", "pytorch_model.bin*"]
WEIGHTS = ("model.safetensors", "pytorch_model.bin")
CHUNK = 1 << 20


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while block := f.read(CHUNK):
            h.update(block)
    return h.hexdigest()


def fetch_resumable(url: str, dest: Path, size: int, retries: int = 50) -> None:
    part = dest.with_suffix(dest.suffix + ".part")
    for attempt in range(1, retries + 1):
        have = part.stat().st_size if part.exists() else 0
        if have >= size:
            break
        try:
            headers = {"Range": f"bytes={have}-"}
            with httpx.stream("GET", url, headers=headers, follow_redirects=True,
                              timeout=httpx.Timeout(30, read=60)) as r:
                r.raise_for_status()
                mode = "ab" if r.status_code == 206 else "wb"   # 200 = server ignored Range
                with part.open(mode) as f:
                    t0, done = time.time(), 0
                    for block in r.iter_bytes(CHUNK):
                        f.write(block)
                        done += len(block)
                        if time.time() - t0 > 30:
                            pct = (have + done) / size
                            print(f"    {pct:6.1%}  {done / (time.time() - t0) / 1e6:.2f} MB/s",
                                  flush=True)
                            t0, done = time.time(), 0
        except httpx.HTTPError as exc:
            print(f"    attempt {attempt}: {type(exc).__name__}, resuming in 5 s", flush=True)
            time.sleep(5)
    part.replace(dest)


def fetch_model(repo: str) -> None:
    folder = Path(snapshot_download(repo, ignore_patterns=SKIP + list(WEIGHTS)))
    info = HfApi().model_info(repo, files_metadata=True)
    files = {s.rfilename: s for s in info.siblings}
    name = next((w for w in WEIGHTS if w in files), None)
    if name is None:
        raise RuntimeError(f"{repo}: no weight file found")
    target, meta = folder / name, files[name]
    expected = meta.lfs.sha256 if meta.lfs else None
    if target.exists() and (expected is None or sha256_of(target) == expected):
        print(f"  {name} already present and verified")
        return
    print(f"  {name}: {meta.size / 1e6:.0f} MB")
    fetch_resumable(hf_hub_url(repo, name), target, meta.size)
    if expected and sha256_of(target) != expected:
        target.unlink()
        raise RuntimeError(f"{repo}/{name}: SHA-256 mismatch, file removed")
    print("  verified SHA-256")


if __name__ == "__main__":
    s = get_settings()
    for repo in (s.embeddings.model, s.reranker.model, s.verifier.model):
        print(repo)
        fetch_model(repo)
    print("done - the tool now runs offline")
