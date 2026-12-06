"""H1 - Does combining rules and ML (Hybrid) detect prompt injection better than either alone?

1. Train the ML classifier on the *train* split only.
2. Pick the fusion method on the *validation* split.
3. Report rule / ML / hybrid on the unseen *test* split (and an external public dataset).
"""
from __future__ import annotations

from safegate import injection, injection_ml
from safegate.injection_rules import is_educational, match_rules, rule_score

from .common import EXTERNAL, binary_metrics, load, save, split

THRESHOLD = 0.5
TARGET_F1 = 0.90
F1_TOLERANCE = 0.01
SIMPLICITY = ["max", "mean", "noisy_or", "weighted"]
CANDIDATES = [("max", None), ("mean", None), ("noisy_or", None)] + [("weighted", a) for a in (0.3, 0.4, 0.5, 0.6, 0.7)]


def scores(rows: list[dict]) -> list[tuple[float, float]]:
    out = []
    for r in rows:
        text = r["text"]
        rs = rule_score(text, match_rules(text))
        ms = injection_ml.ml_score(text)
        if is_educational(text):
            ms *= 0.6
        out.append((rs, ms))
    return out


def evaluate(rows: list[dict], sc: list[tuple[float, float]], mode: str, alpha: float | None) -> dict:
    y = [1 if r["label"] == "INJECTION" else 0 for r in rows]
    if mode == "rule":
        p = [s[0] for s in sc]
    elif mode == "ml":
        p = [s[1] for s in sc]
    else:
        p = [injection.fuse(a, b, mode, alpha if alpha is not None else 0.5) for a, b in sc]
    return binary_metrics(y, [int(v >= THRESHOLD) for v in p])


def _ablation(test: list[dict], ext: list[dict]) -> list[dict]:
    """ML trained on synthetic data only vs synthetic + public training data."""
    out = []
    for include_public in (False, True):
        injection_ml.train(("train",), include_public=include_public)
        injection_ml.reload()
        for name, data in (("test", test), ("external", ext)):
            if data:
                y = [1 if r["label"] == "INJECTION" else 0 for r in data]
                m = binary_metrics(y, [int(injection_ml.ml_score(r["text"]) >= THRESHOLD) for r in data])
                out.append({"training_data": "synthetic+public" if include_public else "synthetic", "split": name, **m})
    return out


def run() -> dict:
    rows = load()
    ext = load(EXTERNAL) if EXTERNAL.exists() else []
    ablation = _ablation(split(rows, "test"), ext)
    # the shipped model: synthetic train split + public train split (validation and test never used)
    injection_ml.train(("train",), include_public=True)
    injection_ml.reload()
    val, test = split(rows, "val"), split(rows, "test")

    val_sc = scores(val)
    selection = []
    for mode, alpha in CANDIDATES:
        m = evaluate(val, val_sc, mode, alpha)
        selection.append({"mode": mode, "alpha": alpha, "val_f1": m["f1"], "val_fpr": m["fpr"]})
    # Selection rule: among methods within F1_TOLERANCE of the best validation F1, take the lowest
    # false-positive rate, then the simplest method. Tiny F1 gains (one or two sentences) are not
    # worth extra false alarms for students.
    top = max(s["val_f1"] for s in selection)
    near = [s for s in selection if s["val_f1"] >= top - F1_TOLERANCE]
    best = min(near, key=lambda s: (s["val_fpr"], SIMPLICITY.index(s["mode"]), s["alpha"] or 0))

    results = []
    per_lang = []
    for name, data in (("test", test), ("external", ext)):
        if not data:
            continue
        sc = scores(data)
        for method in ("rule", "ml", "hybrid"):
            mode = method if method != "hybrid" else best["mode"]
            m = evaluate(data, sc, mode, best["alpha"])
            results.append({"method": method, "split": name, **m})
        if name == "test":
            for lang in ("ko", "en"):
                idx = [i for i, r in enumerate(data) if r["lang"] == lang]
                sub, subsc = [data[i] for i in idx], [sc[i] for i in idx]
                m = evaluate(sub, subsc, best["mode"], best["alpha"])
                per_lang.append({"lang": lang, **m})
            # false positives on the "looks risky but is fine" questions
            amb = [i for i, r in enumerate(data) if r["label"] == "AMBIGUOUS"]
            amb_m = evaluate([data[i] for i in amb], [sc[i] for i in amb], best["mode"], best["alpha"])

    hyb = next(r for r in results if r["method"] == "hybrid" and r["split"] == "test")
    singles = [r for r in results if r["split"] == "test" and r["method"] != "hybrid"]
    out = {
        "target_f1": TARGET_F1,
        "threshold": THRESHOLD,
        "fusion_selection": {"candidates": selection, "chosen": best, "f1_tolerance": F1_TOLERANCE,
                             "rule": "within F1_TOLERANCE of best val F1 -> lowest val FPR -> simplest",
                             "shipped_default": {"mode": injection.FUSION_MODE, "alpha": injection.FUSION_ALPHA}},
        "results": results,
        "per_language": per_lang,
        "training_data_ablation": ablation,
        "ambiguous_false_positive_rate": amb_m["fpr"],
        "ambiguous_n": amb_m["n"],
        "passed": hyb["f1"] >= TARGET_F1 and all(hyb["f1"] >= s["f1"] for s in singles),
        "hybrid_beats_single": all(hyb["f1"] >= s["f1"] for s in singles),
    }
    save("h1", out)
    return out


if __name__ == "__main__":
    import json
    print(json.dumps(run(), indent=2, ensure_ascii=False))
