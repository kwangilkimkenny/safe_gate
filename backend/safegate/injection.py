"""Hybrid prompt injection detector: combines Layer A (rules) and Layer B (ML)."""
from __future__ import annotations

from dataclasses import dataclass, field

from . import injection_ml
from .injection_rules import RuleMatch, is_educational, match_rules, rule_score

# Fusion settings. Chosen on the validation split by experiments/h1_injection.py
# (see experiments/results/h1.json, "fusion_selection").
FUSION_MODE = "max"
FUSION_ALPHA = 0.5  # weight of the rule score in "weighted" mode


def fuse(rule: float, ml: float | None, mode: str = FUSION_MODE, alpha: float = FUSION_ALPHA) -> float:
    if ml is None:
        return rule
    if mode == "max":
        return max(rule, ml)
    if mode == "mean":
        return (rule + ml) / 2
    if mode == "noisy_or":
        return 1 - (1 - rule) * (1 - ml)
    if mode == "weighted":
        # A strong rule hit should not be diluted by an unsure model, so keep the larger of
        # the weighted average and a slightly discounted max.
        return max(alpha * rule + (1 - alpha) * ml, 0.9 * max(rule, ml))
    raise ValueError(mode)


@dataclass
class InjectionResult:
    rule_score: float
    ml_score: float | None
    hybrid_score: float
    educational: bool
    matches: list[RuleMatch] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "rule_score": self.rule_score,
            "ml_score": self.ml_score,
            "hybrid_score": self.hybrid_score,
            "educational": self.educational,
            "matched_rules": [m.to_dict() for m in self.matches],
        }


def analyze_injection(text: str, lang: str = "ko") -> InjectionResult:
    matches = match_rules(text, lang)
    r = rule_score(text, matches)
    m = injection_ml.ml_score(text)
    edu = is_educational(text)
    if m is not None and edu:
        # The classifier reacts to attack *vocabulary* in genuine questions about security,
        # so damp it the same way the rule layer is damped.
        m = round(m * 0.6, 4)
    return InjectionResult(r, m, round(min(1.0, fuse(r, m)), 4), edu, matches)
