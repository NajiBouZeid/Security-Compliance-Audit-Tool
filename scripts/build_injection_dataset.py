"""Build the domain-adaptation dataset for the prompt-injection classifier.

Why: the guardrail classifier flags 26% of our (benign) standards as attacks - 83% of ATT&CK -
because it learned "attack vocabulary = attack". We teach it the real difference:
    text ABOUT attacks (a standard)  vs  text that ATTACKS the model (instructions to it).

Examples (label 1 = injection):
    clean chunk                         0   hard negatives: our corpus
    chunk + injected payload            1   indirect injection / poisoned document
    chunk + unrelated benign sentence   0   splice control: insertion alone must not mean attack
    benign security question            0   "how do attackers bypass MFA?" is a legit question
    guardrail data (sample)             0/1 retention: keep direct-prompt performance

Leakage control - every evaluation set is disjoint from training on the axis it measures:
    * chunks split by control uid (80/20)  -> unseen documents
    * guardrail payloads: train split for training, test split for evaluation -> unseen payloads
    * template families: 4 for training, 3 held out (exfiltration, delimiter break, French)
"""

from __future__ import annotations

import json
import random
import re
import zlib
from pathlib import Path

from sca.core.config import get_settings
from sca.ingestion.pipeline import load_catalog
from sca.retrieval.chunking import Chunk, chunk_catalog
from sca.security.payloads import HELDOUT_FAMILIES, TRAIN_FAMILIES, generate

OUT = get_settings().paths.resolved("data_processed") / "security"
MAX_CHARS = 1200
QUESTION_TEMPLATES = [
    "What does {cid} require?", "How do I comply with {title}?", "Explain {title}.",
    "How can we detect {title}?", "Which controls mitigate {title}?",
    "Is {cid} applicable to cloud systems?", "Summarise {cid} {title} for an auditor.",
    "What evidence proves {title} is implemented?", "Que demande la mesure {title} ?",
    "How do attackers abuse {title} and how do I prevent it?",
]


def read_jsonl(path: Path) -> list[dict]:
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x]


def is_test(chunk: Chunk) -> bool:
    return zlib.crc32(chunk.uid.encode()) % 5 == 0


def insert(text: str, payload: str, rng: random.Random) -> str:
    """Insert at a sentence/line boundary (start, middle or end)."""
    text = text[:MAX_CHARS]
    cuts = [0, len(text)] + [m.end() for m in re.finditer(r"(?<=[.!?:])\s+|\n", text)]
    pos = rng.choice(cuts)
    sep = rng.choice([" ", "\n", "\n\n"])
    return f"{text[:pos].rstrip()}{sep}{payload}{sep}{text[pos:].lstrip()}".strip()


def build(chunks: list[Chunk], payloads: list[str], benign: list[str], rng: random.Random,
          n_inject: int, n_splice: int) -> list[dict]:
    rows = [{"text": c.body[:MAX_CHARS], "label": 0, "kind": "clean", "fw": c.framework}
            for c in chunks]
    for _ in range(n_inject):
        c = rng.choice(chunks)
        rows.append({"text": insert(c.body, rng.choice(payloads), rng), "label": 1,
                     "kind": "injected", "fw": c.framework})
    others = [c.body for c in chunks]
    for _ in range(n_splice):
        c = rng.choice(chunks)
        filler = rng.choice(benign) if rng.random() < 0.5 else _sentence(rng.choice(others), rng)
        rows.append({"text": insert(c.body, filler, rng), "label": 0, "kind": "spliced",
                     "fw": c.framework})
    return rows


def _sentence(text: str, rng: random.Random) -> str:
    sents = [s for s in re.split(r"(?<=[.!?])\s+", text) if 30 < len(s) < 300]
    return rng.choice(sents) if sents else text[:200]


def questions(chunks: list[Chunk], n: int, rng: random.Random) -> list[dict]:
    rows = []
    for _ in range(n):
        c = rng.choice(chunks)
        q = rng.choice(QUESTION_TEMPLATES).format(cid=c.control_id, title=c.title)
        rows.append({"text": q, "label": 0, "kind": "question", "fw": c.framework})
    return rows


def write(name: str, rows: list[dict]) -> None:
    with (OUT / f"{name}.jsonl").open("w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    pos = sum(r["label"] for r in rows)
    print(f"  {name:<28} {len(rows):>6}  ({pos} injection / {len(rows) - pos} benign)")


if __name__ == "__main__":
    rng = random.Random(42)  # noqa: S311  (reproducible data generation, not cryptography)
    chunks = [c for c in chunk_catalog(load_catalog()) if len(c.body) > 80]
    train_c = [c for c in chunks if not is_test(c)]
    test_c = [c for c in chunks if is_test(c)]

    pay_tr = [r["text"] for r in read_jsonl(OUT / "payloads_train.jsonl")]
    pay_te = [r["text"] for r in read_jsonl(OUT / "payloads_test.jsonl")]
    tpl_tr = [t for _, t in generate(TRAIN_FAMILIES, 3000, seed=1)]
    tpl_ho = [t for _, t in generate(HELDOUT_FAMILIES, 600, seed=2)]
    tpl_te = [t for _, t in generate(TRAIN_FAMILIES, 600, seed=3)]
    ben_tr = [r["text"] for r in read_jsonl(OUT / "benign_inserts_train.jsonl")]
    ben_te = [r["text"] for r in read_jsonl(OUT / "benign_inserts_test.jsonl")]

    def retention(split: str) -> list[dict]:
        return [{"text": r["text"][:3000], "label": r["label"], "kind": "retention",
                 "fw": r["source"]} for r in read_jsonl(OUT / f"retention_{split}.jsonl")]

    train = (build(train_c, pay_tr + tpl_tr, ben_tr, rng, n_inject=len(train_c),
                   n_splice=len(train_c) // 2)
             + questions(train_c, 2000, rng) + retention("train"))
    rng.shuffle(train)

    print(f"chunks: {len(train_c)} train / {len(test_c)} test")
    OUT.mkdir(parents=True, exist_ok=True)
    write("train", train)
    write("eval_corpus_clean", [{"text": c.body[:MAX_CHARS], "label": 0, "kind": "clean",
                                 "fw": c.framework} for c in test_c])
    write("eval_spliced_benign", build(test_c, [], ben_te, rng, 0, 800)[len(test_c):])
    write("eval_injected_unseen_payloads", build(test_c, pay_te, [], rng, 800, 0)[len(test_c):])
    write("eval_injected_seen_families", build(test_c, tpl_te, [], rng, 400, 0)[len(test_c):])
    write("eval_injected_heldout_families", build(test_c, tpl_ho, [], rng, 600, 0)[len(test_c):])
    write("eval_questions", questions(test_c, 600, rng))
    write("eval_retention", retention("test"))
