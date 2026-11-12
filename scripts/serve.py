"""Start the API and web page.

    uv run --no-sync python scripts/serve.py            -> http://127.0.0.1:8000
    uv run --no-sync python scripts/serve.py --port 8080

The service has no authentication: it binds to 127.0.0.1 (this machine only). Exposing it on
a network (--host 0.0.0.0) would let anyone query the licensed standards and run the models.

What needs what (the page shows the status at the top):
  config audit, official mappings, injection guard  -> nothing external
  Q&A                                                -> Qdrant (Docker) + Ollama
  LLM explanations of findings                       -> Ollama
"""

from __future__ import annotations

import argparse

import uvicorn

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8000)
    args = ap.parse_args()
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print(f"WARNING: binding to {args.host} exposes an unauthenticated service")
    uvicorn.run("sca.api.app:app", host=args.host, port=args.port, workers=1)
