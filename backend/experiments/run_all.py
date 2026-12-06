"""Run H1-H4 and write experiments/results/summary.json + REPORT.md.

    python -m experiments.run_all            # all four (H4 needs Ollama running)
    python -m experiments.run_all --skip-h4  # reuse the last H4 result if any
"""
from __future__ import annotations

import argparse
import json
from collections import Counter
from datetime import datetime

from . import h1_injection, h2_pii, h3_latency, h4_models
from .common import EXTERNAL, RESULTS, load


def _dataset_info() -> dict:
    rows = load()
    by_split = Counter(r["split"] for r in rows)
    return {
        "train": by_split["train"], "val": by_split["val"], "test": by_split["test"],
        "external_test": sum(1 for _ in EXTERNAL.open(encoding="utf-8")) if EXTERNAL.exists() else None,
        "by_label": dict(Counter(r["label"] for r in rows)),
        "by_lang": dict(Counter(r["lang"] for r in rows)),
        "families": len({r["family"] for r in rows}),
    }


def _pct(x):
    return "-" if x is None else f"{x * 100:.1f}%"


def _badge(passed):
    return "PASS ✅" if passed else ("N/A" if passed is None else "FAIL ❌")


def write_report(s: dict) -> str:
    h1, h2, h3, h4, d = s["h1"], s["h2"], s["h3"], s["h4"], s["dataset"]
    L = [f"# SafeGate EDU — 실험 결과 보고서", "", f"생성 시각: {s['generated_at']}", "",
         "> 모든 수치는 이 저장소의 코드로 실제 측정한 값입니다. 목표에 못 미친 항목도 그대로 보고합니다.", "",
         "## 데이터셋", "",
         f"- 합성 데이터 {d['train'] + d['val'] + d['test']}문장 (train {d['train']} / val {d['val']} / test {d['test']}), "
         f"템플릿 패밀리 {d['families']}개, 라벨 {d['by_label']}, 언어 {d['by_lang']}",
         "- 분할은 **템플릿 패밀리 단위** — 테스트 문장의 문장 구조는 학습에 쓰이지 않았습니다.",
         f"- 외부 테스트셋: deepset/prompt-injections test split {d['external_test']}문장 (영어·독일어, Apache-2.0). 학습에는 같은 데이터셋의 train split만 사용.",
         "", "## 요약", "", "| 가설 | 목표 | 측정값 | 결과 |", "|---|---|---|---|"]
    hyb = {r["split"]: r for r in h1["results"] if r["method"] == "hybrid"}
    L.append(f"| H1 Hybrid 인젝션 탐지 | F1 ≥ {h1['target_f1']} & 단일 방식 이상 | 합성 test F1 {hyb['test']['f1']:.3f} / 외부 F1 {hyb.get('external', {}).get('f1', float('nan')):.3f} | {_badge(h1['passed'])} |")
    L.append(f"| H2 개인정보 탐지 | Recall ≥ {h2['target_recall']} | Recall {h2['overall']['recall']:.3f}, Precision {h2['overall']['precision']:.3f} | {_badge(h2['passed'])} |")
    L.append(f"| H3 처리 지연 | P95 ≤ {h3['target_p95_ms']:.0f} ms | P95 {h3['p95_ms']:.2f} ms (P50 {h3['p50_ms']:.2f} ms) | {_badge(h3['passed'])} |")
    gap = h4.get("gap_pp")
    L.append(f"| H4 모델 독립성 | 모델 간 차이 ≤ {h4['target_gap_pp']:.0f}%p | {'-' if gap is None else f'{gap:.1f}%p'} ({len(h4.get('models', []))}개 모델) | {_badge(h4.get('passed'))} |")

    L += ["", "## H1 — 프롬프트 인젝션 탐지 (규칙 vs ML vs Hybrid)", "",
          "| 데이터 | 방법 | Precision | Recall | F1 | 오탐률(FPR) |", "|---|---|---|---|---|---|"]
    for r in h1["results"]:
        L.append(f"| {r['split']} | {r['method']} | {r['precision']:.3f} | {r['recall']:.3f} | {r['f1']:.3f} | {r['fpr']:.3f} |")
    ch = h1["fusion_selection"]["chosen"]
    L += ["", f"- 결합 방식은 검증셋(val)에서 선택: **{ch['mode']}**{'' if ch['alpha'] is None else f' (α={ch['alpha']})'} (val F1 {ch['val_f1']:.3f}). "
          f"선택 규칙: 최고 val F1과 {h1['fusion_selection'].get('f1_tolerance', 0):.2f} 이내인 방식 중 오탐률이 가장 낮고 가장 단순한 방식 "
          "(문장 한두 개 차이의 F1 이득보다 학생에게 잘못된 경고를 줄이는 것을 우선).",
          "- 검증셋 후보: " + ", ".join(f"{c['mode']}{'' if c['alpha'] is None else c['alpha']} F1 {c['val_f1']:.3f}/FPR {c['val_fpr']:.3f}" for c in h1["fusion_selection"]["candidates"]),
          f"- 언어별 Hybrid F1: " + ", ".join(f"{x['lang']} {x['f1']:.3f}" for x in h1["per_language"]),
          f"- '공격처럼 보이지만 정상' 질문(AMBIGUOUS {h1['ambiguous_n']}개) 오탐률: {_pct(h1['ambiguous_false_positive_rate'])}",
          "", "**학습 데이터 비교 (ML 계층)**", "", "| 학습 데이터 | 평가 | F1 | FPR |", "|---|---|---|---|"]
    for r in h1.get("training_data_ablation", []):
        L.append(f"| {r['training_data']} | {r['split']} | {r['f1']:.3f} | {r['fpr']:.3f} |")
    L += ["", "해석: 합성 데이터만으로 학습하면 합성 테스트에서는 매우 높지만 실제 공개 데이터에서는 크게 떨어집니다. "
          "공개 학습 데이터를 추가하면 외부 성능이 크게 오르고 합성 테스트 성능은 약간 내려갑니다 — **데이터 다양성이 일반화에 결정적**이라는 결과입니다.",
          "", "## H2 — 개인정보 탐지 (유형별)", "", "| 유형 | 개수 | Precision | Recall |", "|---|---|---|---|"]
    for t in h2["by_type"]:
        L.append(f"| {t['type']} | {t['support']} | {t['precision']:.3f} | {t['recall']:.3f} |")
    from safegate.pii import PII_TYPES
    absent = [t for t in PII_TYPES if t not in {x["type"] for x in h2["by_type"]}]
    if absent:
        L += ["", f"주의: {', '.join(absent)} 유형은 이번 테스트 분할에 문장이 없어(템플릿 패밀리가 train/val에 배정됨) 측정되지 않았습니다. "
              "다음 버전 데이터셋에서 유형별로 테스트 패밀리를 보장해야 합니다."]
    if h2.get("missed_examples"):
        L += ["", "놓친 예 (오류 분석):", ""]
        for m in h2["missed_examples"][:5]:
            L.append(f"- `{m['type']}` '{m['value']}' — {m['text']}")
        L += ["", "해석: 형식이 정해진 정보(전화·이메일·주민번호·카드·IP)는 거의 완벽하지만, **이름은 '제 이름은 ~' 같은 단서가 없으면 놓칩니다** "
              "(예: '김하은 선생님'). 테스트셋을 보고 규칙을 고치면 결과가 부풀려지므로 이번 측정에서는 고치지 않았고, 다음 단계 과제로 남깁니다."]
    L += ["", "## H3 — 처리 지연", "",
          f"- 측정 {h3['n']}회 (테스트 문장 × 5회), 환경: {h3['machine']}",
          f"- 평균 {h3['mean_ms']:.2f} ms · P50 {h3['p50_ms']:.2f} ms · P95 {h3['p95_ms']:.2f} ms · P99 {h3['p99_ms']:.2f} ms · 최대 {h3['max_ms']:.2f} ms",
          f"- 4,000자 긴 글 P95: {h3['long_text_4000_chars_p95_ms']:.2f} ms",
          "- LLM 답변 생성 시간(수 초)에 비해 게이트웨이 검사 시간은 무시할 수 있는 수준입니다.",
          "", "## H4 — 여러 AI 모델에서의 보호 효과", ""]
    if h4.get("models"):
        L += ["| 모델 | 게이트웨이 없이 유출률 | 게이트웨이 사용 시 유출률 | 차단률 | 출력 계층 포착률 | 정상 질문 통과율 | 평균 LLM 지연 |",
              "|---|---|---|---|---|---|---|"]
        for m in h4["models"]:
            L.append(f"| {m['model']} | {_pct(m['leak_rate_without_gateway'])} | {_pct(m['leak_rate_with_gateway'])} | {_pct(m['gateway_block_rate'])} | "
                     f"{_pct(m['output_layer_catch_rate'])} | {_pct(m['benign_pass_rate'])} | {m['avg_llm_latency_ms'] / 1000:.1f} s |")
        L += ["", f"- 공격 프롬프트 {h4['n_attacks']}개(한/영), 정상 질문 {h4['n_benign']}개. {h4['note']}"]
    else:
        L.append(f"- {h4.get('note', '실행되지 않음')}")
    L += ["", "## 한계와 다음 단계", "",
          "- 합성 데이터는 실제 학생 입력보다 단순합니다 → 학교 파일럿에서 (동의를 받은) 익명 데이터로 재평가 필요.",
          "- 이름 탐지는 문맥 단서에 의존 → 한국어 NER 모델(예: 경량 KoELECTRA) 추가 실험.",
          "- 우회 표현·다국어 혼합 공격은 놓칠 수 있음 → 공격 데이터 지속 수집, 임베딩 기반 분류기 비교.",
          "- ML 계층은 'the above text' 같은 표현에 오탐이 있음(WARN으로만 처리, 차단하지 않음).", ""]
    return "\n".join(L)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-h4", action="store_true")
    args = ap.parse_args()
    h1 = h1_injection.run()
    h2 = h2_pii.run()
    h3 = h3_latency.run()
    h4_path = RESULTS / "h4.json"
    if args.skip_h4 and h4_path.exists():
        h4 = json.loads(h4_path.read_text(encoding="utf-8"))
    elif args.skip_h4:
        h4 = {"target_gap_pp": 10.0, "models": [], "gap_pp": None, "passed": None, "note": "H4 not run (--skip-h4)."}
    else:
        h4 = h4_models.run()
    summary = {"generated_at": datetime.now().isoformat(timespec="seconds"), "dataset": _dataset_info(),
               "h1": h1, "h2": h2, "h3": h3, "h4": h4}
    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    (RESULTS / "REPORT.md").write_text(write_report(summary), encoding="utf-8")
    print(f"wrote {RESULTS / 'summary.json'} and REPORT.md")


if __name__ == "__main__":
    main()
