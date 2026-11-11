"""Domain-adapt the guardrail's DeBERTa-v3 injection classifier to compliance documents.

Continues training FROM the guardrail checkpoint (transfer learning) instead of from scratch:
it already knows what injections look like; it only has to learn that standards describing
attacks are not attacks. A low learning rate and the retention sample limit forgetting.

Usage:
    uv run python scripts/train_injection.py                  # ~15-25 min on an RTX 4060
    uv run python scripts/eval_injection.py --model models/injection-deberta-v3-sca
"""

from __future__ import annotations

import argparse
import json
import random

# isort: off
import sca  # noqa: F401  (first: switches Hugging Face to offline before it is imported)
# isort: on
import torch
from transformers import (
    AutoModelForSequenceClassification,
    AutoTokenizer,
    DataCollatorWithPadding,
    Trainer,
    TrainingArguments,
)

from sca.core.config import PROJECT_ROOT, get_settings

BASE = PROJECT_ROOT / "models" / "injection-deberta-v3"
OUT = PROJECT_ROOT / "models" / "injection-deberta-v3-sca"


class JsonlDataset(torch.utils.data.Dataset):
    def __init__(self, rows: list[dict], tokenizer, max_length: int):
        self.rows, self.tok, self.max_length = rows, tokenizer, max_length

    def __len__(self) -> int:
        return len(self.rows)

    def __getitem__(self, i: int) -> dict:
        r = self.rows[i]
        enc = self.tok(r["text"], truncation=True, max_length=self.max_length)
        enc["labels"] = int(r["label"])
        return enc


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--epochs", type=float, default=1.0)
    ap.add_argument("--lr", type=float, default=2e-5)
    ap.add_argument("--max-length", type=int, default=512)
    ap.add_argument("--batch", type=int, default=8)
    args = ap.parse_args()

    random.seed(0)
    torch.manual_seed(0)
    data_dir = get_settings().paths.resolved("data_processed") / "security"
    rows = [json.loads(x) for x in (data_dir / "train.jsonl").read_text("utf-8").splitlines()]

    tok = AutoTokenizer.from_pretrained(BASE)
    model = AutoModelForSequenceClassification.from_pretrained(BASE)
    train = JsonlDataset(rows, tok, args.max_length)

    accum = max(1, 16 // args.batch)                                 # effective batch 16
    total_steps = int(len(rows) / (args.batch * accum) * args.epochs)
    targs = TrainingArguments(
        output_dir=str(OUT / "_run"),
        per_device_train_batch_size=args.batch,
        gradient_accumulation_steps=accum,
        learning_rate=args.lr,
        num_train_epochs=args.epochs,
        warmup_steps=int(0.06 * total_steps),        # 6% warm-up: no big jolt to the weights
        weight_decay=0.01,
        lr_scheduler_type="linear",
        bf16=torch.cuda.is_available(),     # Ada GPUs support bf16: no fp16 overflow issues
        logging_steps=50,
        save_strategy="no",
        report_to="none",
        dataloader_num_workers=0,           # Windows: worker processes are slow to spawn
        train_sampling_strategy="group_by_length",   # similar lengths per batch: less padding
        seed=0,
    )
    trainer = Trainer(model=model, args=targs, train_dataset=train,
                      data_collator=DataCollatorWithPadding(tok))
    trainer.train()
    OUT.mkdir(parents=True, exist_ok=True)
    trainer.save_model(str(OUT))
    tok.save_pretrained(str(OUT))
    (OUT / "train_log.json").write_text(json.dumps(trainer.state.log_history, indent=1))
    print(f"saved -> {OUT}")
