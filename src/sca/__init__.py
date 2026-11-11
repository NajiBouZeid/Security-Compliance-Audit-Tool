"""Security Compliance Audit (SCA): GenAI compliance auditing with RAG + transformers."""

import os

__version__ = "0.1.0"

# Offline by default: models are fetched once by scripts/download_models.py, then the tool never
# calls the network at runtime (reproducible, private, and no silent background downloads -
# transformers otherwise fetches a safetensors conversion in a background thread for
# .bin-only models such as bge-m3). Must be set before huggingface_hub is imported.
# Set SCA_ALLOW_DOWNLOADS=1 to let a run download missing models.
if os.environ.get("SCA_ALLOW_DOWNLOADS") != "1":
    os.environ.setdefault("HF_HUB_OFFLINE", "1")
    os.environ.setdefault("TRANSFORMERS_OFFLINE", "1")
