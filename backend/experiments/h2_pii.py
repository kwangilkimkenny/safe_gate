"""H2 - Can personal information be detected reliably? (entity-level precision/recall per type)

A predicted entity counts as correct when it has the same type and overlaps at least half
of the gold entity. Evaluated on the test split (sentence structures unseen while tuning).
"""
from __future__ import annotations

from collections import defaultdict

from safegate.pii import PII_TYPES, detect_pii

from .common import load, save, split

TARGET_RECALL = 0.95


def _overlap(a: dict, s: int, e: int) -> float:
    inter = max(0, min(a["end"], e) - max(a["start"], s))
    return inter / max(1, a["end"] - a["start"])


def run(split_name: str = "test") -> dict:
    rows = split(load(), split_name)
    tp, fn, fp = defaultdict(int), defaultdict(int), defaultdict(int)
    misses = []
    for r in rows:
        gold = r["entities"]
        pred = detect_pii(r["text"])
        used = set()
        for g in gold:
            hit = next((i for i, p in enumerate(pred) if i not in used and p.type == g["type"] and _overlap(g, p.start, p.end) >= 0.5), None)
            if hit is None:
                fn[g["type"]] += 1
                if len(misses) < 25:
                    misses.append({"type": g["type"], "text": r["text"], "value": r["text"][g["start"]:g["end"]]})
            else:
                used.add(hit)
                tp[g["type"]] += 1
        for i, p in enumerate(pred):
            if i not in used:
                fp[p.type] += 1

    by_type = []
    for t in PII_TYPES:
        support = tp[t] + fn[t]
        if support == 0 and fp[t] == 0:
            continue
        by_type.append({
            "type": t, "support": support, "tp": tp[t], "fn": fn[t], "fp": fp[t],
            "precision": round(tp[t] / (tp[t] + fp[t]), 4) if tp[t] + fp[t] else 0.0,
            "recall": round(tp[t] / support, 4) if support else 0.0,
        })
    TP, FN, FP = sum(tp.values()), sum(fn.values()), sum(fp.values())
    p = TP / (TP + FP) if TP + FP else 0.0
    rec = TP / (TP + FN) if TP + FN else 0.0
    out = {
        "target_recall": TARGET_RECALL,
        "split": split_name,
        "n_sentences": len(rows),
        "overall": {"precision": round(p, 4), "recall": round(rec, 4), "f1": round(2 * p * rec / (p + rec), 4) if p + rec else 0.0,
                    "tp": TP, "fn": FN, "fp": FP},
        "by_type": by_type,
        "missed_examples": misses,
        "passed": rec >= TARGET_RECALL,
    }
    save("h2", out)
    return out


if __name__ == "__main__":
    import json
    print(json.dumps(run(), indent=2, ensure_ascii=False))
