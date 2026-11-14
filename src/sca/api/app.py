"""HTTP API + built-in web page over the four capabilities (Phase 6).

    GET  /                      web page (src/sca/ui/static/index.html)
    GET  /api/health            which components are available (catalog, Qdrant, Ollama ...)
    POST /api/ask               cited compliance Q&A            (needs Qdrant + Ollama)
    POST /api/audit             audit uploaded config files     (no external service;
    POST /api/audit/sample/{n}  audit a bundled sample           explanations need Ollama)
    GET  /api/map               cross-framework mapping         (official graph always;
                                                                 model suggestions need GPU)
    POST /api/security/check    run the injection guard on a text

Run:  uv run --no-sync python scripts/serve.py      -> http://127.0.0.1:8000

Security of the service itself:
  * binds to 127.0.0.1 by default: no authentication, so it must not be exposed;
  * uploaded files: names reduced to safe relative paths (no '..', no absolute paths), size
    and count limits, written to a temporary folder deleted after the audit; secrets are
    redacted by the parsers before anything is returned;
  * one heavy model at a time (LLM, NLI, classifier, embeddings) behind a lock: a 16 GB laptop
    cannot hold them together, and parallel requests would only fight for the GPU.
"""

from __future__ import annotations

import tempfile
import threading
from functools import lru_cache
from pathlib import Path, PurePosixPath
from typing import Annotated

from fastapi import FastAPI, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from sca.core.config import PROJECT_ROOT, get_settings
from sca.core.logging import get_logger

log = get_logger(__name__)

STATIC = Path(__file__).resolve().parent.parent / "ui" / "static"
SAMPLES = PROJECT_ROOT / "data" / "samples"
MAX_FILES = 50
MAX_FILE_BYTES = 1_000_000
MAX_EXPLAIN = 5
MAX_QUESTION = 2000

app = FastAPI(title="Security Compliance Audit Tool", version="0.6.0",
              description="Cited Q&A, CIS config audit, cross-framework mapping, injection guard."
                          " Local use only.")
_heavy = threading.Lock()


class Unavailable(HTTPException):
    def __init__(self, what: str, how: str) -> None:
        super().__init__(status_code=503, detail=f"{what} is not available. {how}")


QDRANT_HOW = "Start Docker Desktop, then: docker compose up -d qdrant"
OLLAMA_HOW = "Start Ollama and pull the model set in SCA_LLM__GENERATOR_MODEL."


# --- component status -------------------------------------------------------------------------
def qdrant_ok() -> bool:
    try:
        from qdrant_client import QdrantClient

        from sca.retrieval import store

        qc = QdrantClient(url=get_settings().vector_store.url, timeout=3)  # fail fast
        return qc.collection_exists(store.collection_name())
    except Exception:          # noqa: BLE001 - any failure means "not usable"
        return False


def ollama_ok() -> bool:
    from sca.llm.client import OllamaClient

    llm = OllamaClient()
    try:
        return llm.is_alive() and llm.config.generator_model in llm.list_models()
    except Exception:          # noqa: BLE001
        return False


@lru_cache
def catalog_frameworks() -> dict[str, int]:
    try:
        from sca.mapping.predict import catalog

        counts: dict[str, int] = {}
        for uid in catalog():
            fw = uid.split(":", 1)[0]
            counts[fw] = counts.get(fw, 0) + 1
        return dict(sorted(counts.items()))
    except Exception:          # noqa: BLE001
        return {}


@app.get("/api/health")
def health() -> dict:
    from sca.security import classifier

    return {
        "catalog": bool(catalog_frameworks()),
        "qdrant": qdrant_ok(),
        "ollama": ollama_ok(),
        "model": get_settings().llm.generator_model,
        "classifier": classifier.available(),
        "frameworks": catalog_frameworks(),
        "samples": samples(),
    }


# --- Q&A --------------------------------------------------------------------------------------
class AskRequest(BaseModel):
    question: str = Field(min_length=3, max_length=MAX_QUESTION)
    frameworks: list[str] | None = None
    verify: bool = False                # NLI check of every claim (slower)


@app.post("/api/ask")
def ask(req: AskRequest) -> dict:
    if not qdrant_ok():
        raise Unavailable("The search index (Qdrant)", QDRANT_HOW)
    if not ollama_ok():
        raise Unavailable("The local LLM (Ollama)", OLLAMA_HOW)
    from sca.qa.answer import QAEngine
    from sca.qa.verify import verify, verify_literals

    with _heavy:
        engine = QAEngine()
        ans = engine.ask(req.question, req.frameworks or None)
        literals = [c.literal for c in verify_literals(ans) if not c.found]
        checks = []
        if req.verify and not ans.blocked and ans.citations:
            engine.llm.unload()                  # LLM and NLI never in memory together
            checks = [c.model_dump(mode="json") for c in verify(ans)]
    return {
        "text": ans.text, "grounded": ans.grounded, "blocked": ans.blocked,
        "not_found": ans.not_found, "model": ans.model,
        "citations": [c.model_dump(mode="json") for c in ans.citations],
        "invalid_tags": ans.invalid_tags, "dropped_sources": ans.dropped_sources,
        "security": [v.model_dump(mode="json") for v in ans.security if v.blocked or v.signals],
        "unverified_literals": literals, "checks": checks,
    }


# --- audit ------------------------------------------------------------------------------------
def safe_relpath(name: str) -> PurePosixPath:
    """Keep the folder structure of an upload (sshd_config.d/, sysctl.d/ matter for the
    parsers) but never let a name escape the temporary folder."""
    parts = [p for p in PurePosixPath(name.replace("\\", "/")).parts if p not in ("", ".", "/")]
    if not parts or any(p == ".." or ":" in p for p in parts):
        raise HTTPException(400, f"invalid file name {name!r}")
    return PurePosixPath(*parts[-4:])            # a few levels are enough for the parsers


def run_audit(paths: list[Path], kind: str | None, benchmark: str | None,
              explain: int, root: Path) -> dict:
    from sca.audit.engine import audit, group_by_kind
    from sca.audit.priority import prioritize_report
    from sca.audit.report import actual_of, expected_of, to_markdown

    try:
        groups = group_by_kind(paths, kind or None)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None
    if not groups:
        raise HTTPException(400, "no supported configuration file found "
                                 "(sshd_config, sysctl.d/*.conf, postgresql.conf, nginx.conf, "
                                 "daemon.json, secedit .inf)")
    with _heavy:
        reports = [audit(files, benchmark or None, k) for k, files in groups.items()]
        ranked = [prioritize_report(r) for r in reports]
        notes = []
        if explain:
            if ollama_ok():
                from sca.audit.explain import Explainer

                todo = [f for fs in ranked for f in fs[:explain]]
                for f, e in zip(todo, Explainer().explain_many(todo), strict=True):
                    f.explanation = e
            else:
                notes.append("Explanations skipped: " + OLLAMA_HOW)

    def rel(p: str) -> str:
        try:
            return Path(p).resolve().relative_to(root).as_posix()
        except ValueError:
            return Path(p).name

    out = []
    for r in reports:
        findings = []
        for f in r.findings:
            ev = next((c.evidence for c in f.results if c.evidence), None)
            e = f.explanation
            findings.append({
                "rec": f.rule.rec, "title": f.title, "status": f.status.value,
                "actual": actual_of(f), "expected": expected_of(f),
                "evidence": f"{rel(ev.file)}:{ev.line}" if ev else "",
                "fix": f.rule.fix if f.status.value != "pass" else "",
                "fix_file": f.rule.fix_file, "citation": f.citation,
                "profiles": f.profiles, "mapped": f.mapped, "remediation": f.remediation,
                "priority": f.priority.model_dump(mode="json") if f.priority else None,
                "explanation": ({"text": e.text, "issues": e.issues, "blocked": e.blocked}
                                if e else None),
            })
        md = to_markdown(r).replace(str(root), "")
        out.append({"target": r.target, "files": [rel(x) for x in r.files], "score": r.score,
                    "warnings": r.warnings, "findings": findings, "markdown": md})
    return {"reports": out, "notes": notes}


@app.post("/api/audit")
def audit_upload(
    files: Annotated[list[UploadFile], File(description="config files or a whole folder")],
    kind: Annotated[str, Form()] = "",
    benchmark: Annotated[str, Form()] = "",
    explain: Annotated[int, Form(ge=0, le=MAX_EXPLAIN)] = 0,
) -> dict:
    if len(files) > MAX_FILES:
        raise HTTPException(400, f"at most {MAX_FILES} files")
    with tempfile.TemporaryDirectory(prefix="sca-audit-") as tmp:
        root = Path(tmp).resolve()
        paths = []
        for up in files:
            rel = safe_relpath(up.filename or "")
            data = up.file.read(MAX_FILE_BYTES + 1)
            if len(data) > MAX_FILE_BYTES:
                raise HTTPException(400, f"{rel} is larger than {MAX_FILE_BYTES // 1000} kB")
            dest = root / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            paths.append(dest)
        return run_audit(paths, kind, benchmark, explain, root)


def samples() -> list[str]:
    return sorted(p.name for p in SAMPLES.iterdir() if p.is_dir()) if SAMPLES.is_dir() else []


@app.post("/api/audit/sample/{name}")
def audit_sample(name: str, explain: Annotated[int, Query(ge=0, le=MAX_EXPLAIN)] = 0) -> dict:
    if name not in samples():
        raise HTTPException(404, f"unknown sample {name!r}")
    root = SAMPLES.resolve()
    return run_audit([root / name], None, None, explain, root)


# --- mapping ----------------------------------------------------------------------------------
@app.get("/api/controls")
def find_controls(q: Annotated[str, Query(min_length=1, max_length=100)]) -> list[dict]:
    """Resolve 'AC-7' / 'A.5.17' / a uid to catalog controls (for the mapping form)."""
    from sca.mapping.predict import catalog

    cat = catalog()
    if q in cat:
        hits = [q]
    else:
        ql = q.lower()
        hits = [u for u in cat if u.split(":")[-1].lower() == ql]
        if not hits:
            hits = [u for u, c in cat.items() if ql in c.title.lower()][:20]
    return [{"uid": u, "citation": cat[u].citation()} for u in hits[:20]]


@app.get("/api/map")
def map_control(
    control: Annotated[str, Query(min_length=1)],
    to: Annotated[str, Query(min_length=1)],
    k: Annotated[int, Query(ge=1, le=30)] = 10,
    official_only: bool = False,
) -> dict:
    from sca.mapping.predict import MIN_GRAPH_EVIDENCE, catalog, suggest

    cat = catalog()
    if control not in cat:
        raise HTTPException(404, f"unknown control {control!r}: pick one from /api/controls")
    if to not in catalog_frameworks():
        raise HTTPException(400, f"unknown target framework {to!r}")
    notes = []
    with _heavy:
        try:
            rows = suggest(control, to, k, use_semantic=not official_only)
        except Exception as exc:   # noqa: BLE001 - title-only sources need the Qdrant index
            if official_only:
                raise
            log.warning("model suggestions failed (%s): official links only", exc)
            notes.append("Model suggestions unavailable (" + QDRANT_HOW + "); "
                         "official and inferred links only.")
            rows = suggest(control, to, k, use_semantic=False)
    # titles of the intermediate controls, so a path reads "Brute Force" instead of "T1110"
    names = {u: cat[u].title for s in rows for u in s.via if u in cat}
    return {"source": {"uid": control, "citation": cat[control].citation(),
                       "title": cat[control].title},
            "suggestions": [s.model_dump(mode="json") for s in rows], "notes": notes,
            "names": names, "min_graph_evidence": MIN_GRAPH_EVIDENCE}


# --- security layer ---------------------------------------------------------------------------
class SecurityRequest(BaseModel):
    text: str = Field(min_length=1, max_length=20_000)
    channel: str = Field("query", pattern="^(query|document)$")


@app.post("/api/security/check")
def security_check(req: SecurityRequest) -> dict:
    from sca.security.guard import Guard

    with _heavy:
        guard = Guard()
        v = (guard.check_query(req.text) if req.channel == "query"
             else guard.check_documents([req.text], ["untrusted"])[0])
    return v.model_dump(mode="json") | {"classifier": guard.use_classifier}


# --- web page ---------------------------------------------------------------------------------
@app.get("/", include_in_schema=False)
def index() -> FileResponse:
    return FileResponse(STATIC / "index.html")
