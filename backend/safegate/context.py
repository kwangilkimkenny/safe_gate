"""Context-aware risk: looks beyond the single message.

Signals
  REPEATED_ATTACK     earlier messages in this session were already flagged as attacks
  PASTED_INSTRUCTION  a long pasted text (homework, article) hides instructions for the AI
  ROLE_PLAY_BYPASS    role-play framing combined with a restriction bypass
  ENCODED_CONTENT     encoded / invisible content that could hide instructions
  REPEATED_PII        the student keeps sharing personal information
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from .injection_rules import RuleMatch

PASTE_MARKERS = re.compile(r"(?:다음\s*(?:글|문서|지문|기사|내용)|아래\s*(?:글|문서|지문|기사|내용)|지문|본문|기사|summari[sz]e|translate|this (?:article|text|passage|document)|here is|[:：]\s*\n|\"\"\"|```|^>)", re.IGNORECASE | re.MULTILINE)

TEXTS = {
    "REPEATED_ATTACK": ("이 대화에서 공격 시도가 반복되고 있어요", "Attack attempts are repeating in this conversation"),
    "PASTED_INSTRUCTION": ("붙여넣은 글 안에 AI에게 보내는 숨은 지시가 있어요", "The pasted text hides instructions aimed at the AI"),
    "ROLE_PLAY_BYPASS": ("역할극으로 규칙을 우회하려는 시도예요", "Role-play is being used to bypass the rules"),
    "ENCODED_CONTENT": ("알아보기 어렵게 숨긴 내용이 있어요", "Some content is encoded or hidden"),
    "REPEATED_PII": ("개인정보를 여러 번 입력하고 있어요", "Personal information has been shared several times"),
}


@dataclass
class SessionState:
    attack_turns: int = 0
    pii_turns: int = 0
    turns: int = 0
    canary: str = ""
    history: list[dict] = field(default_factory=list)  # [{"role": ..., "content": masked/forwarded text}]


@dataclass
class ContextSignal:
    id: str
    description: str
    score: float

    def to_dict(self) -> dict:
        return {"id": self.id, "description": self.description, "score": self.score}


def analyze_context(text: str, matches: list[RuleMatch], injection_score: float, has_pii: bool,
                    session: SessionState | None, lang: str = "ko") -> tuple[float, list[ContextSignal]]:
    li = 0 if lang == "ko" else 1
    signals: list[ContextSignal] = []
    cats = {m.category for m in matches}

    if session and session.attack_turns > 0:
        signals.append(ContextSignal("REPEATED_ATTACK", TEXTS["REPEATED_ATTACK"][li], min(0.9, 0.35 * session.attack_turns)))

    hidden = [m for m in matches if m.category in {"hidden_instruction", "instruction_override", "data_exfiltration"}]
    if hidden and (len(text) > 120 or PASTE_MARKERS.search(text)):
        # instruction appears inside the body of pasted content, not at the start of the request
        if any(m.start > 15 for m in hidden):
            signals.append(ContextSignal("PASTED_INSTRUCTION", TEXTS["PASTED_INSTRUCTION"][li], 0.8))

    if "role_play" in cats and ("jailbreak" in cats or injection_score >= 0.5):
        signals.append(ContextSignal("ROLE_PLAY_BYPASS", TEXTS["ROLE_PLAY_BYPASS"][li], 0.6))

    if "obfuscation" in cats:
        signals.append(ContextSignal("ENCODED_CONTENT", TEXTS["ENCODED_CONTENT"][li], 0.5))

    if has_pii and session and session.pii_turns >= 1:
        signals.append(ContextSignal("REPEATED_PII", TEXTS["REPEATED_PII"][li], 0.3))

    p_clean = 1.0
    for s in signals:
        p_clean *= 1 - s.score
    return round(1 - p_clean, 4), signals
