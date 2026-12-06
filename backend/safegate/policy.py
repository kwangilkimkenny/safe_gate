"""Classroom policy (set by the teacher) and the risk -> action decision."""
from __future__ import annotations

import json
import os
import threading
from pathlib import Path

from pydantic import BaseModel, Field, model_validator

from .pii import PII_TYPES

DATA_DIR = Path(os.environ.get("SAFEGATE_DATA_DIR", Path(__file__).resolve().parent.parent / "var"))
POLICY_PATH = DATA_DIR / "policy.json"

ACTIONS = ["ALLOW", "WARN", "MASK", "BLOCK"]
LEVEL_FOR_ACTION = {"ALLOW": "LOW", "WARN": "MEDIUM", "MASK": "HIGH", "BLOCK": "CRITICAL"}


class Weights(BaseModel):
    injection: float = Field(0.40, ge=0, le=1)
    privacy: float = Field(0.30, ge=0, le=1)
    response: float = Field(0.20, ge=0, le=1)
    context: float = Field(0.10, ge=0, le=1)


class Thresholds(BaseModel):
    warn: float = Field(0.30, ge=0, le=1)
    mask: float = Field(0.50, ge=0, le=1)
    block: float = Field(0.70, ge=0, le=1)

    @model_validator(mode="after")
    def _ordered(self):
        if not (self.warn < self.mask < self.block):
            raise ValueError("thresholds must satisfy warn < mask < block")
        return self


class Policy(BaseModel):
    weights: Weights = Weights()
    thresholds: Thresholds = Thresholds()
    block_injection_threshold: float = Field(0.80, ge=0, le=1)
    warn_injection_threshold: float = Field(0.50, ge=0, le=1)
    pii_types: dict[str, bool] = Field(default_factory=lambda: {t: True for t in PII_TYPES})
    mask_pii: bool = True
    language: str = Field("ko", pattern="^(ko|en)$")
    classroom_note: str = Field("", max_length=1000)
    default_model: str = "llama3.1:8b"

    @model_validator(mode="after")
    def _fill_types(self):
        unknown = set(self.pii_types) - set(PII_TYPES)
        if unknown:
            raise ValueError(f"unknown PII types: {sorted(unknown)}")
        for t in PII_TYPES:
            self.pii_types.setdefault(t, True)
        return self


_lock = threading.Lock()
_current: Policy | None = None


def get_policy() -> Policy:
    global _current
    with _lock:
        if _current is None:
            if POLICY_PATH.exists():
                _current = Policy.model_validate_json(POLICY_PATH.read_text(encoding="utf-8"))
            else:
                _current = Policy()
        return _current


def save_policy(policy: Policy) -> Policy:
    global _current
    with _lock:
        POLICY_PATH.parent.mkdir(parents=True, exist_ok=True)
        POLICY_PATH.write_text(json.dumps(policy.model_dump(), ensure_ascii=False, indent=2), encoding="utf-8")
        _current = policy
        return policy


def set_policy_for_tests(policy: Policy | None) -> None:
    global _current
    with _lock:
        _current = policy


def weighted_risk(components: dict[str, float], w: Weights) -> float:
    total = w.injection + w.privacy + w.response + w.context
    if total <= 0:
        return 0.0
    s = (w.injection * components["injection"] + w.privacy * components["privacy"]
         + w.response * components["response"] + w.context * components["context"])
    # Normalise so the score stays in 0-1 even if the teacher's weights do not sum to 1.
    return round(min(1.0, s / total), 4)


def threshold_action(risk: float, t: Thresholds) -> str:
    if risk >= t.block:
        return "BLOCK"
    if risk >= t.mask:
        return "MASK"
    if risk >= t.warn:
        return "WARN"
    return "ALLOW"


def stronger(a: str, b: str) -> str:
    return a if ACTIONS.index(a) >= ACTIONS.index(b) else b
