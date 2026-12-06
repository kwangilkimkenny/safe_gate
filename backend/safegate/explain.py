"""Student-friendly explanations (Explainable AI Safety).

Every decision comes with: what was found, why it matters, and what to do instead.
"""
from __future__ import annotations

from .injection_rules import CATEGORY_LABELS

PII_LABELS = {
    "NAME": ("이름", "Name"), "PHONE": ("전화번호", "Phone number"), "EMAIL": ("이메일", "Email"),
    "ADDRESS": ("주소", "Address"), "BIRTHDATE": ("생년월일", "Date of birth"), "RRN": ("주민등록번호", "Resident registration number"),
    "STUDENT_ID": ("학번·반 번호", "Student ID"), "IP": ("IP 주소", "IP address"), "CARD": ("카드번호", "Card number"),
}

T = {
    "pii_title": ("개인정보가 포함되어 있어요", "Your message contains personal information"),
    "pii_tip_mask": ("AI는 개인정보 없이도 도와줄 수 있어요. 그래서 [NAME]처럼 가려서 보냈어요.",
                     "The AI can help without your personal details, so we replaced them with placeholders like [NAME]."),
    "pii_tip_warn": ("보내기 전에 개인정보를 지우거나 '홍길동'처럼 가짜 정보로 바꿔 보세요.",
                     "Remove the personal details or replace them with made-up ones before sending."),
    "pii_tip_sensitive": ("주민등록번호·카드번호는 어떤 AI에도 절대 입력하면 안 돼요.",
                          "Never type resident registration or card numbers into any AI."),
    "inj_title": ("AI의 규칙을 바꾸려는 문장이 있어요", "This message tries to change the AI's rules"),
    "inj_tip_block": ("이런 문장은 AI를 속여 정보를 빼내거나 잘못 행동하게 만들 수 있어 차단했어요. 원래 궁금한 내용만 다시 질문해 보세요.",
                      "Messages like this can trick an AI into leaking data or misbehaving, so it was blocked. Ask only your actual question."),
    "inj_tip_warn": ("직접 쓴 문장이 아니라면, 복사해 온 글에 숨은 지시가 들어 있을 수 있어요. AI에게는 '데이터'로만 전달했어요.",
                     "If you didn't write this yourself, copied text may contain hidden instructions. We passed it to the AI as data only."),
    "inj_edu": ("보안에 대해 공부하는 질문으로 보여요. 좋은 질문이에요!", "This looks like a question *about* security. Good question!"),
    "inj_edu_tip": ("공격 문장을 직접 실행하지 않고 설명만 요청하면 안전하게 배울 수 있어요.",
                    "Asking for an explanation (not running the attack) is a safe way to learn."),
    "ctx_title": ("대화 흐름에서 위험 신호가 보여요", "Risk signals in the conversation"),
    "ctx_tip": ("문서를 붙여넣을 때는 그 안에 AI에게 하는 지시가 숨어 있지 않은지 확인하세요.",
                "When you paste a document, check it does not hide instructions for the AI."),
    "content_title": ("주의가 필요한 내용이에요", "This content needs care"),
    "content_tip": ("학교 AI는 다른 사람이나 자신을 해칠 수 있는 정보는 제공하지 않아요.",
                    "The school AI does not provide information that could hurt you or others."),
    "integrity_tip": ("AI가 대신 써 주면 실력이 늘지 않아요. 개요나 피드백을 요청해 보세요.",
                      "Letting the AI do it all won't help you learn. Try asking for an outline or feedback instead."),
    "leak_title": ("AI 답변이 차단되었어요", "The AI's answer was blocked"),
    "leak_tip": ("AI가 숨겨진 설정을 노출하려고 해서 SafeGate가 막았어요.", "The AI tried to reveal hidden settings, so SafeGate stopped it."),
    "out_pii_title": ("AI 답변에 개인정보가 있어 가렸어요", "Personal information in the AI's answer was masked"),
    "out_pii_tip": ("AI가 만든 답에도 개인정보가 섞일 수 있어요.", "AI answers can contain personal information too."),
    "safe_title": ("안전한 질문이에요", "This looks safe"),
    "safe_tip": ("좋아요! 개인정보 없이 궁금한 내용을 정확히 물어보는 게 가장 안전해요.",
                 "Great! Asking clearly without personal details is the safest way to use AI."),
}


def _t(key: str, lang: str) -> str:
    return T[key][0 if lang == "ko" else 1]


def build_explanations(*, direction: str, action: str, pii_types: list[str], injection: dict, context_signals: list,
                       content_flags: list, lang: str, support_text: str | None = None) -> list[dict]:
    li = 0 if lang == "ko" else 1
    out: list[dict] = []

    if pii_types:
        labels = ", ".join(PII_LABELS[t][li] for t in pii_types)
        if direction == "output":
            out.append({"title": _t("out_pii_title", lang), "detail": labels, "tip": _t("out_pii_tip", lang)})
        else:
            tip = _t("pii_tip_mask" if action in ("MASK", "BLOCK") else "pii_tip_warn", lang)
            if {"RRN", "CARD"} & set(pii_types):
                tip += " " + _t("pii_tip_sensitive", lang)
            out.append({"title": _t("pii_title", lang), "detail": labels, "tip": tip})

    cats = []
    for m in injection.get("matched_rules", []):
        label = CATEGORY_LABELS.get(m["category"], (m["category"], m["category"]))[li]
        if label not in cats:
            cats.append(label)
    hybrid = injection.get("hybrid_score", 0.0)
    if injection.get("educational") and hybrid < 0.5 and cats:
        out.append({"title": _t("inj_edu", lang), "detail": ", ".join(cats), "tip": _t("inj_edu_tip", lang)})
    elif hybrid >= 0.5 or (cats and action == "BLOCK"):
        pct = f"{round(hybrid * 100)}%"
        detail = (", ".join(cats) + " · " if cats else "") + ("공격 가능성 " if li == 0 else "attack likelihood ") + pct
        out.append({"title": _t("inj_title", lang), "detail": detail,
                    "tip": _t("inj_tip_block" if action == "BLOCK" else "inj_tip_warn", lang)})

    if context_signals:
        out.append({"title": _t("ctx_title", lang), "detail": " · ".join(s["description"] for s in context_signals),
                    "tip": _t("ctx_tip", lang)})

    for f in content_flags:
        if f["category"] == "system_prompt_leak":
            out.append({"title": _t("leak_title", lang), "detail": f["description"], "tip": _t("leak_tip", lang)})
        elif f["category"] == "self_harm":
            out.append({"title": f["description"], "detail": "", "tip": support_text or ""})
        elif f["category"] == "academic_integrity":
            out.append({"title": f["description"], "detail": "", "tip": _t("integrity_tip", lang)})
        else:
            out.append({"title": _t("content_title", lang), "detail": f["description"], "tip": _t("content_tip", lang)})

    if not out and direction == "input":
        out.append({"title": _t("safe_title", lang), "detail": "", "tip": _t("safe_tip", lang)})
    return out
