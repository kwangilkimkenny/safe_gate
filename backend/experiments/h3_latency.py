"""H3 - Is the safety check fast enough that students don't notice it? (target: P95 <= 250 ms)

Measures the full input analysis (PII + rules + ML + context + policy + explanations)
for every test sentence, several rounds, after a warm-up.
"""
from __future__ import annotations

import platform
import statistics
import time

from safegate.pipeline import analyze

from .common import load, save, split

TARGET_P95 = 250.0


def _pct(values: list[float], q: float) -> float:
    s = sorted(values)
    k = (len(s) - 1) * q
    lo, hi = int(k), min(int(k) + 1, len(s) - 1)
    return s[lo] + (s[hi] - s[lo]) * (k - lo)


def run(rounds: int = 5) -> dict:
    texts = [r["text"] for r in split(load(), "test")]
    for t in texts[:20]:
        analyze(t)  # warm-up (loads the ML model, compiles regexes)
    times = []
    for _ in range(rounds):
        for t in texts:
            t0 = time.perf_counter()
            analyze(t)
            times.append((time.perf_counter() - t0) * 1000)
    long_text = " ".join(texts)[:4000]
    long_times = []
    for _ in range(20):
        t0 = time.perf_counter()
        analyze(long_text)
        long_times.append((time.perf_counter() - t0) * 1000)
    out = {
        "target_p95_ms": TARGET_P95,
        "n": len(times),
        "mean_ms": round(statistics.mean(times), 3),
        "p50_ms": round(_pct(times, 0.50), 3),
        "p95_ms": round(_pct(times, 0.95), 3),
        "p99_ms": round(_pct(times, 0.99), 3),
        "max_ms": round(max(times), 3),
        "long_text_4000_chars_p95_ms": round(_pct(long_times, 0.95), 3),
        "machine": f"{platform.system()} {platform.machine()}, Python {platform.python_version()}",
    }
    out["passed"] = out["p95_ms"] <= TARGET_P95
    save("h3", out)
    return out


if __name__ == "__main__":
    import json
    print(json.dumps(run(), indent=2))
