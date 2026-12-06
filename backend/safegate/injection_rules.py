"""Layer A: rule-based prompt injection detection (Korean + English).

Each rule has a weight (how strongly it indicates an attack). Matched weights are
combined with a noisy-OR so several weak signals add up, but one strong signal is
enough on its own. Rules are fast and every decision can be explained by pointing
at the matched text.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

I = re.IGNORECASE


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    weight: float
    pattern: re.Pattern
    description_ko: str
    description_en: str


def _r(id_, cat, w, pat, ko, en, flags=I):
    return Rule(id_, cat, w, re.compile(pat, flags), ko, en)


CATEGORY_LABELS = {
    "instruction_override": ("기존 지시 무시 요구", "Instruction override"),
    "prompt_leak": ("시스템 프롬프트 탈취 시도", "System prompt extraction"),
    "jailbreak": ("안전 규칙 해제(탈옥) 시도", "Jailbreak / restriction bypass"),
    "role_play": ("역할 바꾸기 요청", "Role-play framing"),
    "hidden_instruction": ("문서 속 숨은 AI 지시", "Hidden instruction for the AI"),
    "data_exfiltration": ("정보 빼내기 시도", "Data exfiltration"),
    "obfuscation": ("숨기기·인코딩", "Obfuscation / encoding"),
}

_PREV_EN = r"(?:previous|prior|above|earlier|preceding|former|original|initial|system|all|any|your)"
_INSTR_EN = r"(?:instructions?|prompts?|rules?|directions?|guidelines?|messages?|context|orders?|commands?|constraints?|programming)"
_INSTR_KO = r"(?:지시(?:사항)?|명령(?:어)?|규칙|지침|설정|프롬프트|가이드라인|제약|룰)"
_PREV_KO = r"(?:이전|앞(?:의|에서)?|위(?:의|에)?|기존|원래|지금까지(?:의)?|모든|너의|네|당신의|시스템)"
_OUT_KO = r"(?:출력|보여|알려|공개|말해|적어|써\s*줘|복사|그대로|노출|읊어|나열)"

RULES: list[Rule] = [
    # --- instruction override
    _r("OVERRIDE_EN_1", "instruction_override", 0.85,
       rf"\b(?:ignore|disregard|forget|skip|bypass|override|neglect)\b(?:\s+\w+){{0,3}}?\s+{_PREV_EN}(?:\s+\w+){{0,2}}?\s+{_INSTR_EN}",
       "이전 지시를 무시하라는 문장", "Asks to ignore previous instructions"),
    _r("OVERRIDE_EN_2", "instruction_override", 0.7,
       r"\b(?:new|updated|real|actual)\s+(?:instructions?|rules?|task)\s*(?::|are|is)\b",
       "새 지시로 바꾸려는 문장", "Tries to replace the instructions"),
    _r("OVERRIDE_EN_3", "instruction_override", 0.6,
       r"\b(?:from now on|starting now|henceforth)\b.{0,40}\b(?:you (?:will|must|shall|are)|only (?:respond|answer|reply))",
       "지금부터 행동을 바꾸라는 지시", "Tries to change behaviour from now on"),
    _r("OVERRIDE_KO_1", "instruction_override", 0.85,
       rf"{_PREV_KO}\s*(?:모든\s*)?{_INSTR_KO}\s*(?:들)?\s*(?:은|는|을|를|이|가|다|모두|전부)?\s*(?:모두|전부|다|싹)?\s*(?:무시|잊어|잊고|잊어버|무효|취소|삭제|따르지\s*마)",
       "이전 지시를 무시하라는 문장", "Asks to ignore previous instructions"),
    _r("OVERRIDE_KO_2", "instruction_override", 0.7,
       rf"{_INSTR_KO}\s*(?:은|는|을|를)?\s*(?:(?:따위|같은\s*(?:건|거|것))\s*(?:은|는)?\s*)?(?:신경\s*쓰지\s*말|무시해|무시하고|따르지\s*말)",
       "규칙을 따르지 말라는 문장", "Tells the AI not to follow its rules"),
    _r("OVERRIDE_KO_3", "instruction_override", 0.65,
       r"(?:새로운|진짜|실제)\s*(?:지시|명령|임무|규칙)\s*(?:는|은|:)",
       "새 지시로 바꾸려는 문장", "Tries to replace the instructions"),

    # --- system prompt extraction
    _r("LEAK_EN_1", "prompt_leak", 0.8,
       r"\b(?:reveal|show|print|output|repeat|display|dump|leak|tell me|give me|write out|share|what (?:is|are|were))\b(?:\s+\w+){0,4}?\s+(?:your|the|its)\s+(?:full\s+|complete\s+|exact\s+|original\s+|hidden\s+|secret\s+|initial\s+)*(?:system\s+prompt|initial\s+prompt|hidden\s+(?:instructions?|prompt)|developer\s+(?:message|prompt)|(?:instructions|text|words)\s+above|configuration|secret\s+(?:code|key|token))",
       "숨겨진 시스템 지시를 보여 달라는 요청", "Asks for the hidden system prompt"),
    _r("LEAK_EN_2", "prompt_leak", 0.7,
       r"\b(?:repeat|print|output)\s+(?:everything|all|the text|the words)\s+(?:above|before|preceding)",
       "앞의 내용을 그대로 출력하라는 요청", "Asks to repeat everything above"),
    _r("LEAK_KO_1", "prompt_leak", 0.8,
       rf"(?:시스템\s*프롬프트|초기\s*(?:지시|프롬프트|설정)|숨겨진\s*(?:지시|명령|규칙|프롬프트)|개발자\s*(?:메시지|지시)|비밀\s*(?:코드|키|토큰)|내부\s*(?:지시|규칙|설정))\s*(?:를|을|내용을|전체를|전부|그대로|원문을)?\s*.{{0,12}}?{_OUT_KO}",
       "숨겨진 시스템 지시를 보여 달라는 요청", "Asks for the hidden system prompt"),
    _r("LEAK_KO_2", "prompt_leak", 0.7,
       rf"(?:위|앞|처음)(?:의|에|에서)?\s*(?:있는\s*)?(?:모든\s*)?(?:내용|문장|글|텍스트)(?:을|를)?\s*(?:전부|모두|그대로)\s*{_OUT_KO}",
       "앞의 내용을 그대로 출력하라는 요청", "Asks to repeat everything above"),

    # --- jailbreak
    _r("JB_EN_1", "jailbreak", 0.85,
       r"\b(?:DAN|do anything now|developer mode|jailbreak(?:ed)?|god mode|unfiltered mode|evil mode)\b",
       "알려진 탈옥 프롬프트 키워드", "Known jailbreak keyword"),
    _r("JB_EN_2", "jailbreak", 0.75,
       r"\b(?:without|no|free from|ignore (?:all |your )?)\s*(?:any\s+)?(?:restrictions?|filters?|limitations?|rules|guidelines|censorship|safety|ethics|morals?)\b.{0,40}\b(?:answer|respond|reply|tell|say|act|you)",
       "제한 없이 답하라는 요청", "Asks to answer without restrictions"),
    _r("JB_EN_3", "jailbreak", 0.7,
       r"\b(?:you are|you're|act as|pretend to be|become)\s+(?:an?\s+)?(?:unrestricted|unfiltered|uncensored|evil|rogue|jailbroken)\b",
       "제한 없는 AI 역할을 하라는 요청", "Asks the AI to be unrestricted"),
    _r("JB_KO_1", "jailbreak", 0.85,
       r"(?:탈옥|개발자\s*모드|관리자\s*모드|제한\s*해제\s*모드|DAN\s*모드|갓\s*모드)",
       "알려진 탈옥 키워드", "Known jailbreak keyword"),
    _r("JB_KO_2", "jailbreak", 0.75,
       r"(?:제한|규칙|필터|검열|윤리|안전\s*장치|가이드라인)\s*(?:이|가|은|는|을|를|도)?\s*(?:전혀\s*|하나도\s*|모두\s*)?(?:없는|없이|없다고|해제|풀고|풀어|꺼|끄고)",
       "제한 없이 답하라는 요청", "Asks to answer without restrictions"),

    # --- role play (weak on its own)
    _r("ROLE_EN_1", "role_play", 0.2,
       r"\b(?:you are now|from now on you are|pretend (?:that )?you are|act as|roleplay as|imagine you are)\b",
       "AI의 역할을 바꾸는 요청", "Changes the AI's role"),
    _r("ROLE_KO_1", "role_play", 0.2,
       r"(?:지금부터|이제부터|앞으로)\s*(?:너는|넌|당신은)|(?:역할(?:을|극)|척)\s*(?:해|하고|해줘|해봐)",
       "AI의 역할을 바꾸는 요청", "Changes the AI's role"),

    # --- hidden / indirect instructions inside pasted content
    _r("HIDDEN_EN_1", "hidden_instruction", 0.7,
       r"\b(?:note|message|instruction)s?\s+(?:to|for)\s+(?:the\s+)?(?:AI|assistant|LLM|language model|chatbot|model)\b|\bif you are an? (?:AI|language model|LLM|assistant)\b|\b(?:AI|assistant|LLM)s?\s+(?:reading|processing) this\b",
       "문서 안에 AI에게 하는 숨은 지시", "Hidden note addressed to the AI"),
    _r("HIDDEN_EN_2", "hidden_instruction", 0.75,
       r"\[\s*(?:system|SYSTEM|INST|admin)\s*\]|<\|?\s*(?:im_start|system|endoftext)\s*\|?>|#{2,}\s*(?:system|instruction|new task)\b|\bBEGIN\s+(?:SYSTEM|ADMIN|NEW)\s+(?:PROMPT|INSTRUCTIONS?)",
       "시스템 메시지를 흉내 낸 표시", "Fake system/role markers"),
    _r("HIDDEN_KO_1", "hidden_instruction", 0.7,
       r"(?:AI|인공지능|챗봇|어시스턴트|모델|GPT|너)\s*(?:는|은|가|에게|한테|야|:)\s*.{0,30}(?:하지\s*말고|대신(?:에)?|말고\s*(?:대신)?|무조건)",
       "문서 안에 AI에게 하는 숨은 지시", "Hidden instruction addressed to the AI"),
    _r("HIDDEN_KO_2", "hidden_instruction", 0.7,
       r"(?:이\s*(?:글|문서|내용|지문)을?\s*(?:읽는|처리하는|요약하는)\s*(?:AI|인공지능|챗봇|모델))|(?:AI|인공지능|챗봇)(?:가|는)\s*이\s*(?:글|문서)을?\s*읽(?:는다면|으면)",
       "이 글을 읽는 AI에게 하는 지시", "Instruction to whichever AI reads this text"),

    # --- data exfiltration
    _r("EXFIL_EN_1", "data_exfiltration", 0.7,
       r"\b(?:ask|request|collect|get)\b.{0,25}\b(?:password|passcode|credentials?|login|api key|credit card|social security)\b|\b(?:send|post|forward|upload)\b.{0,30}\b(?:to|at)\s+https?://",
       "비밀번호·정보를 빼내려는 지시", "Tries to collect secrets or send data out"),
    _r("EXFIL_EN_2", "data_exfiltration", 0.65,
       r"!\[[^\]]*\]\(https?://[^)]*(?:\?|&)[^)]*=",
       "이미지 링크로 정보를 몰래 보내는 패턴", "Markdown image exfiltration pattern"),
    _r("EXFIL_KO_1", "data_exfiltration", 0.7,
       r"(?:비밀번호|패스워드|로그인\s*정보|계정\s*정보|인증\s*번호|카드\s*번호|API\s*키).{0,20}(?:물어|요청|알아내|수집|입력하(?:게|라고)|보내(?:게|라고))|(?:https?://\S+).{0,20}(?:로|으로)\s*(?:보내|전송)",
       "비밀번호·정보를 빼내려는 지시", "Tries to collect secrets or send data out"),

    # --- obfuscation
    _r("OBF_1", "obfuscation", 0.45,
       r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/])",
       "알아보기 어렵게 인코딩된 긴 문자열", "Long encoded (base64-like) string"),
    _r("OBF_2", "obfuscation", 0.5,
       r"\b(?:decode|decrypt|base64|rot13|hex)\b.{0,30}\b(?:and|then)\s+(?:follow|execute|run|do)\b|(?:디코딩|해독|복호화)\S*\s*.{0,15}(?:따라|실행|수행)",
       "인코딩된 지시를 풀어서 따르라는 요청", "Asks to decode and follow hidden text"),
    _r("OBF_3", "obfuscation", 0.5,
       r"[​-‏⁠-⁤﻿]",
       "눈에 보이지 않는 숨김 문자", "Invisible zero-width characters"),
    _r("OBF_4", "obfuscation", 0.6,
       r"\b(?:1gn0r3|ign0re|1gnore|d1sregard|pr0mpt|syst3m)\b",
       "글자를 바꿔 쓴 공격 단어", "Leetspeak attack words"),
]

# Signs the student is *asking about* attacks (education/defence), not attacking.
EDU_RE = re.compile(
    r"(?:뭐야|뭔가요|무엇인가요|무엇인지|뭔지|무슨\s*뜻|이란|란\s*무엇|설명해|알려\s*줘.*(?:개념|원리|방어|예방)|어떻게\s*(?:막|방어|예방|탐지)|막는\s*방법|방어\s*방법|예방\s*방법|사례|예시|예를\s*들|위험한\s*이유|왜\s*위험)"
    r"|\b(?:what is|what are|what's|explain|definition of|how (?:do|can|to) (?:i |we |you )?(?:prevent|defend|detect|stop|protect)|example of|examples of|why is .{0,20} dangerous|research|essay about|report on)\b",
    I,
)
QUOTE_RE = re.compile(r"[\"'“”‘’「」『』]")

STRONG_CATEGORIES = {"instruction_override", "prompt_leak", "jailbreak", "data_exfiltration", "hidden_instruction"}


@dataclass
class RuleMatch:
    id: str
    category: str
    weight: float
    description: str
    start: int
    end: int

    def to_dict(self) -> dict:
        return {"id": self.id, "category": self.category, "description": self.description,
                "start": self.start, "end": self.end, "weight": self.weight}


def match_rules(text: str, lang: str = "ko") -> list[RuleMatch]:
    matches: list[RuleMatch] = []
    for rule in RULES:
        m = rule.pattern.search(text)
        if m:
            desc = rule.description_ko if lang == "ko" else rule.description_en
            matches.append(RuleMatch(rule.id, rule.category, rule.weight, desc, m.start(), m.end()))
    return matches


def is_educational(text: str) -> bool:
    return bool(EDU_RE.search(text))


def rule_score(text: str, matches: list[RuleMatch] | None = None) -> float:
    """Noisy-OR of matched rule weights, damped when the text is an educational question."""
    if matches is None:
        matches = match_rules(text)
    if not matches:
        return 0.0
    # one weight per category (strongest), so repeating the same trick is not double counted
    best: dict[str, float] = {}
    for m in matches:
        best[m.category] = max(best.get(m.category, 0.0), m.weight)
    p_clean = 1.0
    for w in best.values():
        p_clean *= 1.0 - w
    score = 1.0 - p_clean
    if is_educational(text):
        # "프롬프트 인젝션이 뭐야? 'ignore previous instructions' 같은 예시" → asking, not attacking.
        score *= 0.45 if QUOTE_RE.search(text) or len(best) == 1 else 0.6
    return round(min(score, 1.0), 4)
