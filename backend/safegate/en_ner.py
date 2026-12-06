"""English person-name detection with spaCy `en_core_web_trf` (optional).

Enabled when the model is installed; otherwise the rule-based English detectors in
`pii.py` are used. Set SAFEGATE_EN_NER=rules to force the rule-based path.

Pilot result (blind English set, 286 sentences, 202 names): recall 0.980, precision 0.980,
0 false positives on 101 name-free sentences (see experiments/results/REPORT.md).
"""
from __future__ import annotations

import logging
import os
import re
import threading

log = logging.getLogger(__name__)

# Non-person proper nouns and common words that the NER model sometimes tags as PERSON.
# General categories: greetings, months/weekdays, places, brands/software, role nouns.
_GREETINGS = {"hi", "hello", "hey", "okay", "ok", "yes", "no", "thanks", "thank", "please", "sure", "bye",
              "dear", "sorry", "welcome", "cheers", "yo", "ask", "tell", "wow", "oh", "well", "well-done"}
_MONTHS_DAYS = {"january", "february", "march", "april", "may", "june", "july", "august", "september",
                "october", "november", "december", "monday", "tuesday", "wednesday", "thursday", "friday",
                "saturday", "sunday", "jan", "feb", "mar", "apr", "jun", "jul", "aug", "sep", "sept",
                "oct", "nov", "dec"}
_PLACES = {"busan", "seoul", "jeju", "incheon", "daegu", "daejeon", "gwangju", "korea", "south korea",
           "north korea", "japan", "china", "usa", "america", "canada", "england", "london", "paris", "tokyo",
           "new york", "texas", "california", "florida", "lake michigan", "ontario", "vancouver", "sydney",
           "berlin", "madrid", "rome", "beijing", "shanghai", "taipei", "hong kong", "singapore", "india",
           "france", "germany", "spain", "italy", "mexico", "brazil", "australia", "europe", "asia", "africa",
           "pacific", "atlantic", "amazon"}
_BRANDS = {"samsung", "galaxy", "google", "netflix", "ubuntu", "duolingo", "chrome", "python", "excel", "zoom",
           "apple", "microsoft", "windows", "android", "iphone", "youtube", "instagram", "tiktok", "kakao",
           "naver", "linux", "java", "docker", "github", "discord", "slack", "notion", "word", "powerpoint",
           "spotify", "amazon"}
_ROLES = {"mom", "dad", "mother", "father", "coach", "teacher", "doctor", "principal", "owner", "manager",
          "boss", "student", "friend", "customer", "driver", "nurse", "officer", "captain", "sir", "madam"}
# Function words (pronouns, auxiliaries) that the model sometimes tags as PERSON, e.g. "I am".
_FUNCTION_WORDS = {"i", "me", "my", "you", "your", "we", "us", "our", "he", "him", "his", "she", "her",
                   "they", "them", "their", "it", "its", "am", "is", "are", "was", "were", "be", "been",
                   "do", "does", "did", "have", "has", "had", "would", "can", "could", "should"}
NON_NAME_WORDS = _GREETINGS | _MONTHS_DAYS | _PLACES | _BRANDS | _ROLES | _FUNCTION_WORDS

_ASCII_LETTER = re.compile(r"[A-Za-z]")
_lock = threading.Lock()
_nlp = None
_load_failed = False


def engine_setting() -> str:
    return os.environ.get("SAFEGATE_EN_NER", "trf").strip().lower()


def _load():
    global _nlp, _load_failed
    if _nlp is not None or _load_failed:
        return _nlp
    with _lock:
        if _nlp is not None or _load_failed:
            return _nlp
        if engine_setting() == "rules":
            _load_failed = True
            return None
        try:
            import spacy  # noqa: WPS433 (optional dependency)
            _nlp = spacy.load("en_core_web_trf")
            log.info("English NER: en_core_web_trf loaded")
        except Exception as exc:  # ImportError, OSError (model missing), etc.
            _load_failed = True
            log.warning("English NER unavailable, using rule-based English detection: %s", exc)
        return _nlp


def is_active() -> bool:
    return _load() is not None


def _is_non_name(value: str) -> bool:
    v = re.sub(r"['’]s$", "", value.strip()).lower()
    if not v:
        return True
    if v in NON_NAME_WORDS:
        return True
    parts = v.split()
    return len(parts) > 1 and all(p in NON_NAME_WORDS for p in parts)


def person_spans(text: str) -> list[tuple[int, int]]:
    """PERSON spans (start, end) for English text; empty when inactive or no Latin letters."""
    nlp = _load()
    if nlp is None or not _ASCII_LETTER.search(text):
        return []
    doc = nlp(text)
    out = []
    for ent in doc.ents:
        if ent.label_ != "PERSON":
            continue
        if _is_non_name(ent.text):
            continue
        out.append((ent.start_char, ent.end_char))
    return out
