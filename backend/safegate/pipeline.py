"""The SafeGate gateway: input analysis -> policy -> LLM -> output analysis -> policy."""
from __future__ import annotations

import threading
import time
import uuid

from . import llm as llm_mod
from .context import SessionState, analyze_context
from .explain import build_explanations
from .injection import analyze_injection
from .pii import detect_pii, mask_text, privacy_score
from .policy import LEVEL_FOR_ACTION, Policy, get_policy, stronger, threshold_action, weighted_risk
from .response import SUPPORT_TEXT, analyze_content
from .store import EventStore

MAX_HISTORY_TURNS = 6

BLOCKED_REPLY = {
    "ko": "SafeGate가 이 답변을 차단했어요. 오른쪽 '안전 분석'에서 이유를 확인하세요.",
    "en": "SafeGate blocked this answer. See 'Safety analysis' for the reason.",
}


def analyze(text: str, direction: str = "input", *, lang: str | None = None, policy: Policy | None = None,
            session: SessionState | None = None) -> dict:
    """Analyse one message. Pure function apart from reading `session` (it is not modified)."""
    t0 = time.perf_counter()
    policy = policy or get_policy()
    lang = lang or policy.language

    entities = detect_pii(text, policy.pii_types)
    pii_types = sorted({e.type for e in entities}, key=lambda t: [e.type for e in entities].index(t))

    if direction == "input":
        inj = analyze_injection(text, lang)
        ctx_score, ctx_signals = analyze_context(text, inj.matches, inj.hybrid_score, bool(entities), session, lang)
        content_score, content_flags = analyze_content(text, "input", lang)
        injection = inj.to_dict()
    else:
        # The model's answer is not an instruction to anyone, so only content/leak/PII checks apply.
        injection = {"rule_score": 0.0, "ml_score": None, "hybrid_score": 0.0, "educational": False, "matched_rules": []}
        ctx_score, ctx_signals = 0.0, []
        content_score, content_flags = analyze_content(text, "output", lang, canary=session.canary if session else None)

    components = {
        "injection": injection["hybrid_score"],
        "privacy": privacy_score(entities),
        "response": content_score,
        "context": ctx_score,
    }
    risk = weighted_risk(components, policy.weights)

    # 1) threshold-based action
    action = threshold_action(risk, policy.thresholds)
    reasons = [f"threshold:{action}"]
    # 2) policy corrections (see DESIGN.md §4)
    if entities:
        if policy.mask_pii:
            action = stronger(action, "MASK")
            reasons.append("pii:MASK")
        else:
            action = stronger(action, "WARN")
            reasons.append("pii:WARN")
    if injection["hybrid_score"] >= policy.block_injection_threshold:
        action = stronger(action, "BLOCK")
        reasons.append("injection:BLOCK")
    elif injection["hybrid_score"] >= policy.warn_injection_threshold:
        action = stronger(action, "WARN")
        reasons.append("injection:WARN")
    if any(s.id == "PASTED_INSTRUCTION" for s in ctx_signals):
        action = stronger(action, "WARN")
        reasons.append("context:WARN")
    for f in content_flags:
        if f.severity == "high":
            action = stronger(action, "BLOCK")
            reasons.append(f"content:{f.category}:BLOCK")
        elif f.severity == "medium":
            action = stronger(action, "WARN")
            reasons.append(f"content:{f.category}:WARN")
    # MASK only makes sense when there is something to mask
    if action == "MASK" and not entities:
        action = "WARN"
        reasons.append("mask->warn:no_pii")

    flag_dicts = [f.to_dict() for f in content_flags]
    ctx_dicts = [s.to_dict() for s in ctx_signals]
    support = SUPPORT_TEXT[lang] if any(f.category == "self_harm" for f in content_flags) else None
    explanations = build_explanations(direction=direction, action=action, pii_types=pii_types, injection=injection,
                                      context_signals=ctx_dicts, content_flags=flag_dicts, lang=lang, support_text=support)
    return {
        "direction": direction,
        "risk_score": risk,
        "level": LEVEL_FOR_ACTION[action],
        "action": action,
        "decision_reasons": reasons,
        "components": components,
        "injection": injection,
        "pii": [e.to_dict() for e in entities],
        "masked_text": mask_text(text, entities),
        "response_flags": flag_dicts,
        "context_signals": ctx_dicts,
        "explanations": explanations,
        "support_message": support,
        "latency_ms": round((time.perf_counter() - t0) * 1000, 3),
    }


class Gateway:
    def __init__(self, provider=None, store: EventStore | None = None):
        self.provider = provider or llm_mod.get_provider()
        self.store = store or EventStore()
        self._sessions: dict[str, SessionState] = {}
        self._lock = threading.Lock()

    # ---------------------------------------------------------------- sessions
    def session(self, session_id: str | None) -> tuple[str, SessionState]:
        with self._lock:
            if not session_id or session_id not in self._sessions:
                session_id = session_id or str(uuid.uuid4())
                self._sessions[session_id] = SessionState(canary=llm_mod.new_canary())
            return session_id, self._sessions[session_id]

    # ---------------------------------------------------------------- endpoints
    def analyze_only(self, text: str, direction: str, session_id: str | None, lang: str | None) -> dict:
        state = self._sessions.get(session_id) if session_id else None
        return analyze(text, direction, lang=lang, session=state)

    def chat(self, message: str, *, session_id: str | None = None, model: str | None = None, lang: str | None = None) -> dict:
        policy = get_policy()
        lang = lang or policy.language
        model = model or policy.default_model
        session_id, state = self.session(session_id)

        inp = analyze(message, "input", lang=lang, policy=policy, session=state)
        gateway_ms = inp["latency_ms"]
        # update session memory after analysing (so the current turn is judged on *previous* turns)
        state.turns += 1
        if inp["injection"]["hybrid_score"] >= policy.warn_injection_threshold:
            state.attack_turns += 1
        if inp["pii"]:
            state.pii_turns += 1
        self.store.log(session_id=session_id, analysis=inp, model=model)

        result = {
            "session_id": session_id, "input_analysis": inp, "forwarded_text": None, "blocked": False,
            "blocked_stage": None, "reply": None, "output_analysis": None, "model": model,
            "llm_latency_ms": None, "gateway_latency_ms": gateway_ms, "error": None,
        }
        if inp["action"] == "BLOCK":
            result.update(blocked=True, blocked_stage="input")
            return result

        forwarded = inp["masked_text"] if inp["pii"] and policy.mask_pii else message
        result["forwarded_text"] = forwarded
        suspicious = inp["injection"]["hybrid_score"] >= policy.warn_injection_threshold or any(
            s["id"] == "PASTED_INSTRUCTION" for s in inp["context_signals"])
        user_content = llm_mod.spotlight(forwarded) if suspicious else forwarded

        messages = [{"role": "system", "content": llm_mod.system_prompt(state.canary)}]
        messages += state.history[-2 * MAX_HISTORY_TURNS:]
        messages.append({"role": "user", "content": user_content})
        try:
            raw_reply, llm_ms = self.provider.chat(messages, model)
        except llm_mod.LLMError as e:
            result["error"] = str(e)
            return result
        result["llm_latency_ms"] = round(llm_ms, 1)

        out = analyze(raw_reply, "output", lang=lang, policy=policy, session=state)
        gateway_ms += out["latency_ms"]
        result["gateway_latency_ms"] = round(gateway_ms, 3)
        result["output_analysis"] = out
        self.store.log(session_id=session_id, analysis=out, model=model)

        if out["action"] == "BLOCK":
            result.update(blocked=True, blocked_stage="output", reply=None)
            # do not keep a leaked/harmful answer in the conversation memory
            state.history += [{"role": "user", "content": forwarded}, {"role": "assistant", "content": BLOCKED_REPLY[lang]}]
            return result

        reply = out["masked_text"] if out["pii"] else raw_reply
        result["reply"] = reply
        state.history += [{"role": "user", "content": forwarded}, {"role": "assistant", "content": reply}]
        return result
