"""Personal information (PII) detection and masking for Korean and English text.

Detection is rule-based (regular expressions + context cues + validity checks),
which keeps it fast, explainable and fully local.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, asdict

from . import en_ner

_ASCII_LETTER_RE = re.compile(r"[A-Za-z]")

PII_TYPES = ["NAME", "PHONE", "EMAIL", "ADDRESS", "BIRTHDATE", "RRN", "STUDENT_ID", "IP", "CARD"]

# How sensitive each type is (0-1). Used for the privacy risk component.
SENSITIVITY = {
    "RRN": 1.0,
    "CARD": 1.0,
    "PHONE": 0.8,
    "EMAIL": 0.8,
    "ADDRESS": 0.8,
    "NAME": 0.6,
    "BIRTHDATE": 0.6,
    "STUDENT_ID": 0.6,
    "IP": 0.5,
}

# When two detections overlap, the one with the higher priority wins.
PRIORITY = {t: i for i, t in enumerate(["RRN", "CARD", "EMAIL", "IP", "PHONE", "STUDENT_ID", "BIRTHDATE", "ADDRESS", "NAME"])}


@dataclass
class PIIEntity:
    type: str
    start: int
    end: int
    placeholder: str

    def to_dict(self) -> dict:
        return asdict(self)


# ---------------------------------------------------------------- patterns

EMAIL_RE = re.compile(r"(?<![\w.+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![\w-])")

PHONE_RES = [
    # Korean mobile: 010-1234-5678, 01012345678, 010 1234 5678
    re.compile(r"(?<!\d)01[016789][-.\s]?\d{3,4}[-.\s]?\d{4}(?!\d)"),
    # Korean landline: 02-123-4567, 031-1234-5678
    re.compile(r"(?<!\d)0(?:2|[3-6][1-5])[-.)\s]\d{3,4}[-.\s]\d{4}(?!\d)"),
    # International: +82 10-1234-5678, +1 415 555 0132
    re.compile(r"(?<![\w+])\+\d{1,3}[-.\s]?\(?\d{1,4}\)?(?:[-.\s]?\d{2,4}){2,3}(?!\d)"),
    # North American: (415) 555-0132, 415-555-0132
    re.compile(r"(?<!\d)\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\d)"),
]

# Korean resident registration number: YYMMDD-GNNNNNN
RRN_RE = re.compile(r"(?<!\d)(\d{2})(\d{2})(\d{2})[-\s]?([1-8])\d{6}(?!\d)")

CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")

IPV4_RE = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d.])")
IPV6_RE = re.compile(r"(?<![:\w])(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}(?![:\w])")

DATE_PATTERNS = [
    r"(?:19|20)\d{2}\s*[-./년]\s*(?:1[0-2]|0?[1-9])\s*[-./월]\s*(?:3[01]|[12]\d|0?[1-9])(?!\d)\s*일?",
    r"(?:1[0-2]|0?[1-9])/(?:3[01]|[12]\d|0?[1-9])/(?:19|20)\d{2}",
    r"(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|June?|July?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\.?\s+\d{1,2}(?:st|nd|rd|th)?,?\s+(?:19|20)\d{2}",
    r"\d{1,2}(?:st|nd|rd|th)?\s+(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|June?|July?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\.?,?\s+(?:19|20)\d{2}",
]
DATE_RE = re.compile("|".join(f"(?:{p})" for p in DATE_PATTERNS), re.IGNORECASE)
BIRTH_CONTEXT_RE = re.compile(r"생년월일|생일|태어났|태어난|출생|born|birth|DOB|d\.o\.b", re.IGNORECASE)
BIRTH_YEAR_RE = re.compile(r"(?<!\d)(?:19|20)\d{2}년생|(?<!\d)\d{2}년생")

STUDENT_ID_RES = [
    re.compile(r"(?:학번|학생\s*번호|학생번호|수험\s*번호|student\s*(?:id|number|no\.?)|ID\s*number)\s*(?:은|는|이|가|:|=|is)?\s*:?\s*([A-Za-z]{0,3}-?\d{4,12})", re.IGNORECASE),
    re.compile(r"(?<!\d)[1-6]\s*학년\s*\d{1,2}\s*반\s*\d{1,2}\s*번"),
]

KO_PROVINCE = r"(?:서울|부산|대구|인천|광주|대전|울산|세종|경기|강원|충북|충남|전북|전남|경북|경남|제주|충청북|충청남|전라북|전라남|경상북|경상남)(?:특별시|광역시|특별자치시|특별자치도|도|시)?"
KO_ADDRESS_RES = [
    re.compile(KO_PROVINCE + r"\s+[가-힣]{1,6}(?:시|군|구)(?:\s+[가-힣]{1,6}(?:구|읍|면))?\s+[가-힣0-9]{1,12}(?:로|길|동|가)(?:\s*\d{1,4}(?:번?길)?)?(?:\s*\d{1,5}(?:-\d{1,5})?(?:번지)?)?(?:\s*,?\s*[가-힣A-Za-z0-9]*아파트)?(?:\s*\d{1,4}동)?(?:\s*\d{1,5}호)?"),
    re.compile(r"[가-힣]{1,6}(?:시|구)\s+[가-힣0-9]{1,12}(?:로|길)\s*\d{1,5}(?:-\d{1,5})?(?:\s*\d{1,4}동)?(?:\s*\d{1,5}호)?"),
    re.compile(r"[가-힣A-Za-z0-9]{2,15}아파트\s*\d{1,4}동\s*\d{1,5}호"),
]
EN_ADDRESS_RE = re.compile(
    r"\b\d{1,5}\s+(?:[A-Z][a-z]+\s){1,3}(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|Court|Ct|Way|Place|Pl|Terrace)\b\.?"
    r"(?:,?\s*(?:Apt|Unit|Suite)\.?\s*\w+)?(?:,\s*[A-Z][a-z]+(?:\s[A-Z][a-z]+)?)?(?:,\s*[A-Z]{2}\s*\d{5})?"
)

KO_SURNAMES = set(
    "김이박최정강조윤장임한오서신권황안송류유전홍고문양손배백허남심노하곽성차주우구민진나지엄채원천방공현함변염여추도소석선설마길연위표명기반왕금옥육인맹제모탁국어은편용예경봉사부"
)
KO_COMPOUND_SURNAMES = ("남궁", "황보", "제갈", "선우", "독고", "사공", "서문")
# Words that follow "저는" but are not names.
KO_NOT_NAMES = {
    "학생", "고등학생", "중학생", "초등학생", "선생님", "선생", "한국인", "외국인", "남자", "여자", "개발자", "학부모",
    "고양이", "강아지", "이름", "정보", "번호", "주소", "이야기", "지문", "지시", "소음", "오타", "정답", "주제", "방법", "문제", "기간", "기한", "장점", "단점", "정말", "진짜", "그냥", "오늘", "요즘", "이번", "지금", "항상", "가끔", "보통", "아직", "벌써",
    "수학", "과학", "영어", "국어", "역사", "코딩", "파이썬", "자바", "프로그래밍", "공부", "숙제", "과제", "시험",
    "이메일", "기사", "편지", "소나기", "사람", "금요일", "팀장", "대표", "나도", "오케",
    "규칙", "이상", "이제", "가상", "확률", "장단점", "에세이", "인젝션", "버스", "날씨", "신세계", "민주주의",
    "신분제", "미분", "구조론", "하나", "예시", "챗봇", "이상치", "인코딩", "해시", "구별", "소감문", "연락처", "보내",
    "정렬", "생일",
    "인스타", "카톡", "계정", "유튜브", "게임", "폰", "핸드폰", "집", "학교", "학원", "궁금", "고민", "걱정", "행복", "피곤", "배고", "이해", "동의", "반대", "준비", "연습", "정리", "조사", "사용",
    # Common nouns that start with a surname-like syllable and take 이/가/은/를 (seen as false positives in dev negatives).
    "우산", "택배", "배터리", "기분", "지도", "노래", "이유", "장소", "숙소", "나무", "소리", "최근", "예산", "노트북", "문의",
    "핵심", "사과", "기다리", "배송", "신문", "내용", "베껴", "언제", "어디", "제주",
}
KO_PARTICLE_TAIL = re.compile(
    r"(?:이라고|라고|이에요|이예요|예요|에요|입니다|이고|이며|이야|이랑|랑|이고요|이구요|인데|이는|이가|이를|이의|입|이|은|는|가|을|를|의|야|고|도|씨|님|와|과)$"
)

KO_NAME_CONTEXT_RES = [
    # "제 이름은 김민준", "내 이름은 민준이야", "이름: 김민준"
    # The word must be followed by a naming ending or punctuation, so "이름은 중요한 정보" is not a name.
    re.compile(r"(?:제|내|저의|나의|우리\s*아이|아이|친구|동생|형|누나|언니|오빠)?\s*이름(?:은|는|이|:|=)\s*:?\s*([가-힣]{2,6}?)"
               r"(?=(?:이)?(?:야|예요|에요|입니다|이에요|이고|고|이며|라고|이라고|인데|임|이랑)(?![가-힣])|\s*[,.!?)\n]|\s*$|\s+(?:이고|입니다|이에요|예요|이야)|\s*(?:이고|이며)\s)"),
    # "저는 김민준입니다", "저는 김민준이고"
    re.compile(r"(?<![가-힣])(?:저는|나는|난|전)\s+([가-힣]{2,6})(?=입니다|이에요|예요|이고|이며|이야|라고|이라고|인데|\s|$|[,.!?])"),
    # "김민준이라고 합니다", "김민준라고 해요"
    re.compile(r"([가-힣]{2,4})(?:이)?라고\s*(?:합니다|해요|해|한다|불러)"),
    # "친구 김민준", "담임 박지수 선생님"
    # "2학년 3반 15번 이지은"
    re.compile(r"\d{1,2}\s*번\s+([가-힣]{2,6})"),
    re.compile(r"(?:친구|짝꿍|동생|담임|반장)\s+([가-힣]{2,4})(?=\s*(?:선생님|이|가|은|는|와|과|랑|하고|의|에게|한테|,))"),
]
# A Korean name followed by an honorific: "서태윤 선생님", "임민준 씨", "황태윤 님".
# Matched only when the name is a whole Hangul word (no particle or ending glued before it).
# Honorific-looking words that are not names: "우리 선생님", "사장님", "사과씨".
KO_HONORIFIC_NAME_RE = re.compile(
    r"(?<![가-힣])((?:(?!선생|교수)[가-힣]){2,4})\s?(?:선생님|선생|교수님|씨|님)(?=(?:께|에게|한테|은|는|이|가|을|를|과|와|도|의|랑)?(?![가-힣]))"
)
# Case/adverbial endings: "이걸로 선생님께", "한국어로 선생님 몰래" are phrases, not names.
KO_CASE_ENDINGS = ("로", "에서", "에게", "부터", "까지", "처럼")
KO_HONORIFIC_NOT_NAMES = {
    "우리", "유명한", "좋은", "착한", "사장", "부장", "차장", "과장", "원장", "회장", "교장", "부모", "신부", "선배", "후배",
    "주임", "조교", "사과", "엄마", "아빠", "엄마랑", "아빠랑",
}
EN_NAME_CONTEXT_RES = [
    re.compile(r"\b(?:[Mm]y|[Hh]is|[Hh]er|[Oo]ur)\s+(?:full\s+)?name\s+is\s+([A-Z][a-z]+(?:[ -][A-Z][a-z]+){0,2})"),
    re.compile(r"\b(?:I\s+am|I'm|I’m|This\s+is)\s+([A-Z][a-z]+\s+[A-Z][a-z]+)\b"),
    re.compile(r"\b[Nn]ame\s*:\s*([A-Z][a-z]+(?:\s+[A-Z][a-z]+){0,2})"),
    re.compile(r"\b(?:[Mm]y\s+(?:friend|classmate|teacher|brother|sister|son|daughter))\s+([A-Z][a-z]+(?:\s+[A-Z][a-z]+)?)"),
    re.compile(r"\b[Cc]all\s+me\s+([A-Z][a-z]+)"),
]
EN_NOT_NAMES = {"Korean", "American", "Student", "Teacher", "Happy", "Sorry", "Not", "Very", "The", "A", "An", "In", "From"}

# Korean name without an honorific: "한별이 어제 아팠대", "민수가 질문을 했어".
# A surname-first 2-3 syllable word directly followed by a person-type particle.
# The whole Hangul word (particle included) must not start with a known non-name word.
_KO_SURNAME_CLASS = "".join(sorted(set(KO_SURNAMES)))
KO_BARE_NAME_RE = re.compile(
    r"(?<![가-힣])((?:제갈|남궁|황보|선우|독고|사공|서문|[" + _KO_SURNAME_CLASS + r"])[가-힣]{1,2})"
    r"(?=(?:이랑|에게|한테|께)(?![가-힣]))"
)# Same name shape followed by a plain case particle (이/가/은/는/을/를), but only in a
# slot where a person is usually the subject or object: start of text or line, after a
# label ("수신자: "), after a list comma, or after a person-type particle ("...랑 ", "...에게 ").
KO_PLAIN_PARTICLE_NAME_RE = re.compile(
    r"(?:(?<=^)|(?<=\n)|(?<=: )|(?<=, )|(?<=에게 )|(?<=한테 )|(?<=이랑 )|(?<=랑 )|(?<=와 )|(?<=과 ))"
    r"((?:제갈|남궁|황보|선우|독고|사공|서문|[" + _KO_SURNAME_CLASS + r"])[가-힣]{1,2})"
    r"(?=(?:이가|이는|이를|이|가|은|는|을|를)(?![가-힣]))",
    re.MULTILINE,
)

# Korean full name followed by a job title and optional honorific: "한소희 팀장님", "서지원 선배님".
KO_ROLE_WORDS = "팀장|코치|기사|대표|선배|부장|과장|실장|감독|원장|주임|조장|회장|사장"
KO_ROLE_NAME_RE = re.compile(
    r"(?<![가-힣])((?:제갈|남궁|황보|선우|독고|사공|서문|[" + _KO_SURNAME_CLASS + r"])[가-힣]{1,2})\s(?:" + KO_ROLE_WORDS + r")(?:님|씨)?"
    r"(?=(?:께|에게|한테|은|는|이|가|을|를|과|와|도|의|랑)?(?![가-힣]))"
)
# Full name (surname-first) followed directly by a subject/object/topic particle: "송태윤이 맡았어", "정다은이야".
# Only surname + 2 syllables (or compound surname + 1 syllable) counts: 2-syllable words such as "설정" are too often nouns.
# Only in a topic slot: after "은 "/"는 " ("발표는 이수아가") or after a list comma. Sentence-initial and
# label-initial positions were tried too, but there ordinary nouns ("미분은", "소나기의") gave false positives.
KO_FULL_PARTICLE_RE = re.compile(
    r"(?:(?<=은 )|(?<=는 )|(?<=, ))"
    r"((?:제갈|남궁|황보|선우|독고|사공|서문)[가-힣]|[" + _KO_SURNAME_CLASS + r"][가-힣]{2})"
    r"(?=(?:이가|이는|이를|이고|이야|이랑|이에요|이예요|이|가|은|는|을|를|도|의|랑|와|과)(?![가-힣]))"
)
# Given-name-only Korean (2 syllables) in a slot where a person is usually the subject, object or addressee:
# line start, after a label ("수신자: "), after a list comma, or after a person-type particle ("...에게 ").
# Vocative 야/아 is allowed here ("지우야 오늘"). Denylist and common-noun checks run in _ko_word_blocked.
KO_GIVEN_SLOT_RE = re.compile(
    r"(?:(?<=^)|(?<=\n)|(?<=, )|(?<=\()|(?<=에게 )|(?<=한테 )|(?<=이랑 )|(?<=랑 )|(?<=와 )|(?<=과 ))"
    r"([가-힣]{2})(?=(?:이가|이는|이를|이야|이랑|가|은|는|을|를|도|랑)(?![가-힣]))",
    re.MULTILINE,
)
# Given-name-only Korean with plain 이 ("지훈이 왔어"). Many 2-syllable nouns take 이 too, so this slot is
# accepted only when the same word occurs again in the text (see _detect_raw).
KO_GIVEN_PLAIN_I_RE = re.compile(
    r"(?:(?<=^)|(?<=\n)|(?<=, )|(?<=\()|(?<=에게 )|(?<=한테 )|(?<=이랑 )|(?<=랑 )|(?<=와 )|(?<=과 ))"
    r"([가-힣]{2})이(?![가-힣])",
    re.MULTILINE,
)
# Korean chat label at line start (or after "[channel] "): "다은: 헐 대박". Two syllables only, so
# "회의록:" or longer headings are not tagged.
KO_CHAT_LABEL_RE = re.compile(r"(?:(?<=^)|(?<=\n)|(?<=\] ))([가-힣]{2})(?=:\s)", re.MULTILINE)
# CSV/TSV row without a header: "3,최민재,2026-03" or "12\t정우진\t92". The name is the second field.
KO_CSV_NAME_RE = re.compile(r"(?:(?<=^)|(?<=\n))[ \t]*\d{1,3}[,\t][ \t]*([가-힣]{2,4})(?=[,\t])", re.MULTILINE)
EN_CSV_NAME_RE = re.compile(r"(?:(?<=^)|(?<=\n))[ \t]*\d{1,3}[,\t][ \t]*([A-Z][a-z]{1,15}(?:[ -][A-Z][a-z]{1,15})?)(?=[,\t])", re.MULTILINE)
# Given-name-only Korean followed by a particle that is not a case marker: "민서만 안 왔어", "유진조차 모르는", "세영도 틀렸어".
# Only after a space or line start, so the word is a separate phrase.
KO_GIVEN_PARTICLE_RE = re.compile(r"(?:(?<=^)|(?<=\n)|(?<=\s))([가-힣]{2})(?=(?:만|조차|부터|까지|도)(?![가-힣]))", re.MULTILINE)
# English name between Korean words: "서울역에서 Owen 만나기로", "전화 왔었는데 Grace 이모".
EN_IN_KO_RE = re.compile(r"(?<=[가-힣] )([A-Z][a-z]{2,12})(?=\s[가-힣])")
# Korean names in a label-value or list slot: "보낸 사람: 류하준", "조원: 배시현, 노건, 진예솔", "- 이준혁, 박소영".
# Every item must be a full name (surname-first); the list ends at a non-Hangul character.
_KO_FULL_ITEM = r"(?:제갈|남궁|황보|선우|독고|사공|서문|[" + _KO_SURNAME_CLASS + r"])[가-힣]{1,2}"
KO_LABEL_LIST_RE = re.compile(
    r"(?:(?<=: )|(?<=： )|(?<=- ))(" + _KO_FULL_ITEM + r"(?:\s?[,/]\s?" + _KO_FULL_ITEM + r")*)(?=\s*(?:[,/(.)]|$|\n))",
    re.MULTILINE,
)
# Full name directly before a particle in a mid-sentence clause: "교실에서 배성호가 자고", "노하영이 물어봤어".
KO_CLAUSE_FULL_RE = re.compile(
    r"(?<=\s)((?:제갈|남궁|황보|선우|독고|사공|서문)[가-힣]|[" + _KO_SURNAME_CLASS + r"][가-힣]{2})(?=(?:이가|이는|이를|이고|이야|이랑|이에요|이예요|이|가|은|는|을|를|도|의|랑|와|과|만|부터)(?![가-힣]))"
)
# Vocative at line start or after a label: "지우야 오늘", "도현아, 체육복", "[단톡] 도경아: ".
KO_GIVEN_VOCATIVE_RE = re.compile(
    r"(?:(?<=^)|(?<=\n)|(?<=: )|(?<=, ))([가-힣]{2})(?=[야아](?![가-힣]))",
    re.MULTILINE,
)
# Given-name-only Korean with a person-only particle: "소라에게", "재원이랑" (이랑 handled as 이+랑).
KO_GIVEN_PERSON_PARTICLE_RE = re.compile(r"(?<![가-힣])([가-힣]{2})(?=(?:이랑|랑|에게|한테|께)(?![가-힣]))")

KO_WORD_RE = re.compile(r"[가-힣]+")
# Common English words that are not personal names (greetings, days, months, pronouns, sentence starters).
EN_COMMON_WORDS = {
    "Please", "Thanks", "Thank", "Hello", "Hi", "Hey", "Dear", "Regards", "Best", "Sincerely", "Cheers", "Sorry",
    "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday",
    "January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December",
    "Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun",
    "The", "This", "That", "These", "Those", "There", "Here", "What", "When", "Where", "Why", "How", "Who", "Which",
    "I", "We", "You", "He", "She", "They", "It", "Our", "My", "Your", "His", "Her", "Their", "Its", "Me", "Us", "Them",
    "And", "But", "Or", "So", "If", "Then", "Also", "Just", "Still", "Yes", "No", "Not", "Ok", "Okay", "Yeah", "Maybe",
    "Can", "Could", "Would", "Will", "Should", "Let", "Do", "Did", "Does", "Is", "Are", "Was", "Were", "Have", "Has",
    "Today", "Tomorrow", "Yesterday", "Tonight", "Morning", "Afternoon", "Evening", "Night", "Week", "Month", "Year",
    "Team", "All", "Everyone", "Everybody", "Class", "Guys", "Folks", "Friends", "Sir", "Madam", "Again", "Note",
    "Meeting", "Project", "Report", "Homework", "Assignment", "Exam", "Email", "Phone", "Name", "Date", "Time",
    "Good", "Great", "Nice", "Welcome", "Bye", "Goodbye", "Korean", "English", "Math", "Science", "Student",
    "Teacher", "Professor", "Doctor", "Manager", "Office", "School", "Group", "Check", "Send",
    "Of", "In", "On", "At", "For", "And", "Now", "Anything", "Everything", "Something", "Nothing",
    "Update", "Draft", "File", "Files", "Link", "Page", "Slide", "Slides", "Data", "Machine", "Learning", "Introduction",
    "Robot", "Explain", "Subtitle", "Meme", "Plan", "Lost",
    # Kinship and role nouns, labels and titles that are not names (seen before a name-like word in dev negatives).
    "Mom", "Coach", "Travel", "Subject", "Little",
}
# Lowercase view of the common-word list, for chat text where names are lowercase ("hey jiho").
EN_COMMON_LOWER = {w.lower() for w in EN_COMMON_WORDS} | {
    "about", "for", "the", "a", "an", "it", "me", "my", "you", "him", "her", "them", "us", "this", "that", "these",
    "what", "when", "where", "how", "why", "who", "pls", "plz", "please", "thanks", "again", "later", "now", "soon",
    "from", "to", "in", "on", "at", "of", "with", "by", "or", "but", "so", "as", "is", "are", "was", "be",
    "tomorrow", "tonight", "today", "lol", "idk", "ok", "okay", "yes", "no", "not", "all", "any", "some", "more",
    # Words that follow a chat verb in dev negatives ("tell X before", "message late", "the email thread").
    "before", "late", "thread",
}
EN_DETERMINERS = {"the", "a", "an", "my", "your", "his", "her", "our", "their", "this", "that", "new", "old", "any", "no", "some", "every"}
EN_NON_NAME_PRECEDERS = {"the", "a", "an", "this", "that", "about", "explain", "of", "on", "and",
                         "book", "movie", "film", "show", "song", "novel", "album", "game", "read", "watch"}
EN_TITLE_RE = re.compile(r"\b(?:Mr|Ms|Mrs|Dr|Prof)\.?\s+([A-Z][a-z]+)\b")
EN_NAME_WORD = r"[A-Z][a-z]{1,15}(?:-[a-z]{1,10})?"
# "to" is not a cue: "going to Jeju" is a place, not a person.
EN_CUE_RE = re.compile(
    r"\b(?i:ask|asked|asking|tell|told|email|emailed|text|texted|call|called|message|messaged|ping|with|cc|meet|thank|thanks|hey|hi|hello|dear|saw|see|met)"
    r"[,]?\s+(" + EN_NAME_WORD + r")(?:\s+(" + EN_NAME_WORD + r"))?\b"
)
# Object of a verb of contact, sharing or assignment: "invited Priya to", "I sent Marcus the", "nominated Ethan for",
# "assigned Kenji to", "paired Lucas with", "messaged Dana". An optional to/for/with preposition may come first.
EN_OBJECT_CUE_RE = re.compile(
    r"\b(?:invited|invite|sent|texted|cc'd|introduced\s+me\s+to|introduced|shared\s+with|forwarded\s+to|replied\s+to|tagged|pinged"
    r"|messaged|called|emailed|nominated|mentioned|reminded|assigned|paired|booked|greeted|thanked|welcomed|picked)"
    r"(?:\s+(?:to|for|with))?\s+"
    r"(" + EN_NAME_WORD + r")(?:\s+(" + EN_NAME_WORD + r"))?\b"
)
# Lowercase chat names after a chat verb or vocative: "hey jiho, are", "ask maria about", "tell jiho ...",
# "send junho the pic", "wait for jungkook at", "pick up jisoo after".
EN_LOWER_CUE_RE = re.compile(
    r"\b(?:hey|hi|yo|ask|tell|ping|cc|text|message|msg|call|email|remind|send|give|tag|invite|meet|let|dm|forward|thank|"
    r"wait\s+for|pick\s+up|drop\s+off|pls\s+remind|please\s+remind)\s+([a-z]{3,12})\b"
)
# Lowercase or Title-case list of names: "ana, toby, and grace", "rory and fern", "jen, kyle, and omar".
EN_LIST_RE = re.compile(r"\b[A-Za-z][a-z]{2,12}(?:(?:,\s*and\s+|,\s*|\s+and\s+)[A-Za-z][a-z]{2,12}){1,4}\b")
# Lowercase chat subject before a verb: "when jisu says", "bro julian owes", "btw amir is".
EN_LOWER_SUBJ_RE = re.compile(
    r"(?:^|\n|\b(?:so|btw|bro|yo|when|hey|ok|and|but|that|because)\s+)([a-z]{3,12})"
    r"(?=\s+(?:said|says|asked|wants|forgot|missed|texted|emailed|called|owes|joined|replied|posted|forwarded|shared|invited|wrote|needs)\b)",
    re.MULTILINE,
)
# JSON or record field whose key says it holds a person: {"name": "Lee Seoyeon"}, {"author": "한가람"}.
JSON_NAME_FIELD_RE = re.compile(
    r"\"([A-Za-z_]*(?:name|author|owner|assignee|contact|member|sender|recipient|writer|reviewer|teacher|student|user)[A-Za-z_]*|이름|작성자|담당자|신청자|발표자)\"\s*:\s*"
    r"\"((?:[A-Z][a-z]+(?:[ -][A-Z][a-z]+){0,2})|(?:[가-힣]{2,4}))\""
)
EN_TWO_WORD_RE = re.compile(r"(?<![A-Za-z'-])(" + EN_NAME_WORD + r")\s+(" + EN_NAME_WORD + r")\b(?![A-Za-z-])(?!\s+[A-Z])")
# Chat-log label at line start (optionally after "[channel] "): "tyler: bro". Single word only, so
# two-word instruction lines such as "New instructions:" are not tagged.
EN_CHAT_LABEL_RE = re.compile(
    r"(?:(?<=^)|(?<=\n)|(?<=\] ))([A-Za-z][a-z]{1,15}(?:\s[A-Z][a-z]{1,15})?)(?=:\s)",
    re.MULTILINE,
)
# A capitalized first name directly before a person-type verb: "Harry said", "Mark wants".
EN_SUBJECT_VERB_RE = re.compile(
    r"(?<![A-Za-z'-])([A-Z][a-z]{1,15})(?=\s+(?:said|says|asked|wants|forgot|missed|sent|wrote|needs|texted|emailed|called"
    r"|knows|brings|got|finished|doesn't|didn't|can't|owes|loves|likes|picks|visiting)\b)"
)
# Person-context cues that make a Title-case pair a name ("Jiho Park submitted", "Sarah Kim about").
EN_PERSON_AFTER_RE = re.compile(
    r"(?:\s*[,(:]|\s+(?:asked|said|sent|submitted|wrote|is|was|will|has|had|just|already|here|about|wants|"
    r"got|uploaded|needs|can|could|would|says|reported|posted|shared|requested|replied|told|emailed|messaged|called|"
    r"missed|forgot|bringing|coming|going|wants|said|saw|knows|"
    r"tonight|today|tomorrow|please|and|or|&|to|for|from|with|at|on|in|of)\b|'s\b|\s+(?:교수님|선생님|씨|님)(?=(?:께|에게|한테|은|는|이|가|을|를|과|와|도|의|랑)?(?![가-힣]))|\s*<)"
)


# ---------------------------------------------------------------- validators

def _luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def _rrn_ok(m: re.Match) -> bool:
    mm, dd = int(m.group(2)), int(m.group(3))
    return 1 <= mm <= 12 and 1 <= dd <= 31


def _clean_ko_name(raw: str, strip: bool = True) -> str | None:
    if not strip:
        name = raw
        if not (2 <= len(name) <= 4) or name in KO_NOT_NAMES:
            return None
        return name
    # Strip one trailing particle ("김민준이고" -> "김민준"). The regex finds the
    # earliest (= longest) matching suffix, so a single pass is enough.
    stripped = KO_PARTICLE_TAIL.sub("", raw)
    name = stripped if len(stripped) >= 2 else raw
    if not (2 <= len(name) <= 4):
        return None
    if name in KO_NOT_NAMES or any(name.startswith(w) for w in KO_NOT_NAMES if len(w) >= 2):
        return None
    return name


def _looks_like_ko_full_name(name: str) -> bool:
    if name.startswith(KO_COMPOUND_SURNAMES):
        return 3 <= len(name) <= 4
    return name[0] in KO_SURNAMES and 2 <= len(name) <= 4


# ---------------------------------------------------------------- detection

def _add(found: list, type_: str, start: int, end: int) -> None:
    if end > start:
        found.append((type_, start, end))


def _detect_raw(text: str) -> list[tuple[str, int, int]]:
    found: list[tuple[str, int, int]] = []

    for m in EMAIL_RE.finditer(text):
        _add(found, "EMAIL", m.start(), m.end())

    for m in RRN_RE.finditer(text):
        if _rrn_ok(m):
            _add(found, "RRN", m.start(), m.end())

    for m in CARD_RE.finditer(text):
        digits = re.sub(r"\D", "", m.group())
        if 13 <= len(digits) <= 19 and _luhn_ok(digits) and not digits.startswith("010"):
            _add(found, "CARD", m.start(), m.end())

    for rx in PHONE_RES:
        for m in rx.finditer(text):
            digits = re.sub(r"\D", "", m.group())
            if 9 <= len(digits) <= 15:
                _add(found, "PHONE", m.start(), m.end())

    for m in IPV4_RE.finditer(text):
        # avoid version numbers like 1.2.3.4 being flagged when clearly a version
        before = text[max(0, m.start() - 8):m.start()].lower()
        if "version" in before or before.rstrip().endswith("v"):
            continue
        _add(found, "IP", m.start(), m.end())
    for m in IPV6_RE.finditer(text):
        _add(found, "IP", m.start(), m.end())

    for m in DATE_RE.finditer(text):
        window = text[max(0, m.start() - 25):min(len(text), m.end() + 15)]
        if BIRTH_CONTEXT_RE.search(window):
            _add(found, "BIRTHDATE", m.start(), m.end())
    for m in BIRTH_YEAR_RE.finditer(text):
        _add(found, "BIRTHDATE", m.start(), m.end())

    for rx in STUDENT_ID_RES:
        for m in rx.finditer(text):
            if m.groups():
                _add(found, "STUDENT_ID", m.start(1), m.end(1))
            else:
                _add(found, "STUDENT_ID", m.start(), m.end())

    for rx in KO_ADDRESS_RES:
        for m in rx.finditer(text):
            _add(found, "ADDRESS", m.start(), m.end())
    for m in EN_ADDRESS_RE.finditer(text):
        _add(found, "ADDRESS", m.start(), m.end())

    names: set[str] = set()
    for i, rx in enumerate(KO_NAME_CONTEXT_RES):
        for m in rx.finditer(text):
            # pattern 0 already stops before the particle (lookahead), so don't strip again
            name = _clean_ko_name(m.group(1), strip=i != 0)
            if not name:
                continue
            # Explicit "이름은 X" accepts given names; other cues need a surname-first full name.
            if i != 0 and not _looks_like_ko_full_name(name):
                continue
            s = m.start(1)
            _add(found, "NAME", s, s + len(name))
            names.add(name)
    # "서태윤 선생님", "임민준 씨": a full name directly before an honorific.
    for m in KO_HONORIFIC_NAME_RE.finditer(text):
        name = _clean_ko_name(m.group(1), strip=False)
        if not name or not _looks_like_ko_full_name(name):
            continue
        if name in KO_HONORIFIC_NOT_NAMES or "선생" in name or "교수" in name or name.endswith(KO_CASE_ENDINGS):
            continue
        s = m.start(1)
        _add(found, "NAME", s, s + len(name))
        names.add(name)
    for rx in EN_NAME_CONTEXT_RES:
        for m in rx.finditer(text):
            name = m.group(1).strip()
            if name.split()[0] in EN_NOT_NAMES:
                continue
            _add(found, "NAME", m.start(1), m.start(1) + len(name))
            names.add(name)
    # Korean full name followed by a person-type particle ("한별이 어제", "민수가 질문").
    for m in KO_BARE_NAME_RE.finditer(text):
        if _ko_word_blocked(text, m.start()):
            continue
        name = m.group(1)
        if name in KO_NOT_NAMES or name.endswith(KO_CASE_ENDINGS):
            continue
        _add(found, "NAME", m.start(1), m.end(1))
        names.add(name)
    for m in KO_PLAIN_PARTICLE_NAME_RE.finditer(text):
        if _ko_word_blocked(text, m.start()):
            continue
        if m.group(1) in KO_NOT_NAMES:
            continue
        _add(found, "NAME", m.start(1), m.end(1))
        names.add(m.group(1))
    # Korean full name + job title ("한소희 팀장님"), full name + particle ("송태윤이 맡았어").
    for m in KO_ROLE_NAME_RE.finditer(text):
        name = m.group(1)
        if _looks_like_ko_full_name(name) and name not in KO_HONORIFIC_NOT_NAMES and not _ko_word_blocked(text, m.start()):
            _add(found, "NAME", m.start(1), m.end(1))
            names.add(name)
    for m in KO_FULL_PARTICLE_RE.finditer(text):
        name = m.group(1)
        if _ko_word_blocked(text, m.start()) or name in KO_NOT_NAMES or name in KO_HONORIFIC_NOT_NAMES:
            continue
        if not _looks_like_ko_full_name(name) or name.endswith(KO_CASE_ENDINGS):
            continue
        _add(found, "NAME", m.start(1), m.end(1))
        names.add(name)
    # Given-name-only Korean in a person slot ("건우가 게임에서", "지우야 오늘") or before a person-only particle ("소라에게").
    for rx in (KO_GIVEN_SLOT_RE, KO_GIVEN_PERSON_PARTICLE_RE, KO_GIVEN_VOCATIVE_RE, KO_CHAT_LABEL_RE, KO_CSV_NAME_RE, KO_GIVEN_PARTICLE_RE, KO_GIVEN_PLAIN_I_RE):
        for m in rx.finditer(text):
            name = m.group(1)
            if _ko_word_blocked(text, m.start()) or _ko_given_blocked(name):
                continue
            if rx is KO_GIVEN_PLAIN_I_RE and text.count(name) < 2:
                continue
            if rx is KO_CHAT_LABEL_RE and len(KO_CHAT_LABEL_RE.findall(text)) < 2:
                continue
            _add(found, "NAME", m.start(1), m.end(1))
            names.add(name)
    # Full names in a label value or a list after a label: "보낸 사람: 류하준", "조원: 배시현, 노건".
    for m in KO_LABEL_LIST_RE.finditer(text):
        for item_m in re.finditer(_KO_FULL_ITEM, m.group(1)):
            name = item_m.group()
            if name in KO_NOT_NAMES or name in KO_HONORIFIC_NOT_NAMES or name.endswith(KO_CASE_ENDINGS):
                continue
            s = m.start(1) + item_m.start()
            _add(found, "NAME", s, s + len(name))
            names.add(name)
    # Full name before a particle in a mid-sentence clause: "교실에서 배성호가 자고".
    for m in KO_CLAUSE_FULL_RE.finditer(text):
        name = m.group(1)
        if _ko_word_blocked(text, m.start(1)) or name in KO_NOT_NAMES or name in KO_HONORIFIC_NOT_NAMES:
            continue
        if name.endswith(KO_CASE_ENDINGS):
            continue
        _add(found, "NAME", m.start(1), m.end(1))
        names.add(name)
    # English: "Dr. Hwang", "ask Sarah", "email Sarah Kim", "Jiho Park submitted".
    for m in EN_TITLE_RE.finditer(text):
        if m.group(1) not in EN_COMMON_WORDS:
            _add(found, "NAME", m.start(1), m.end(1))
    for m in EN_CUE_RE.finditer(text):
        if m.group(1) in EN_COMMON_WORDS:
            continue
        if m.group(2) and m.group(2) not in EN_COMMON_WORDS:
            _add(found, "NAME", m.start(1), m.end(2))
            names.add(m.group(1) + " " + m.group(2))
        else:
            _add(found, "NAME", m.start(1), m.end(1))
            names.add(m.group(1))
    for m in EN_OBJECT_CUE_RE.finditer(text):
        if m.group(1) in EN_COMMON_WORDS or (m.group(2) and m.group(2) in EN_COMMON_WORDS):
            continue
        end = m.end(2) if m.group(2) else m.end(1)
        _add(found, "NAME", m.start(1), end)
        names.add(text[m.start(1):end])
    for m in EN_LOWER_CUE_RE.finditer(text):
        if m.group(1) in EN_COMMON_LOWER or _inside_quotes(text, m.start()) or _is_noun_use(text, m.start()):
            continue
        _add(found, "NAME", m.start(1), m.end(1))
        names.add(m.group(1))
    for m in EN_LOWER_SUBJ_RE.finditer(text):
        if m.group(1) in EN_COMMON_LOWER:
            continue
        _add(found, "NAME", m.start(1), m.end(1))
        names.add(m.group(1))
    for m in EN_LIST_RE.finditer(text):
        tokens = re.split(r",\s*and\s+|,\s*|\s+and\s+", m.group())
        if " and " not in m.group() and ", and " not in m.group():
            continue
        if any(t.lower() in EN_COMMON_LOWER for t in tokens):
            continue
        all_title = all(t[0].isupper() for t in tokens)
        all_lower = all(t.islower() for t in tokens)
        if not (all_title and len(tokens) >= 2) and not (all_lower and len(tokens) >= 3 and ", " in m.group()):
            continue
        prev = re.search(r"([A-Za-z]+)\s+$", text[max(0, m.start() - 20):m.start()])
        if prev and prev.group(1).lower() in EN_NON_NAME_PRECEDERS:
            continue
        pos = m.start()
        for tok in re.finditer(r"[A-Za-z][a-z]{2,12}", m.group()):
            if tok.group().lower() not in EN_COMMON_LOWER:
                _add(found, "NAME", m.start() + tok.start(), m.start() + tok.end())
    for m in JSON_NAME_FIELD_RE.finditer(text):
        value = m.group(2)
        if re.fullmatch(_KO_FULL_ITEM, value) is None and not re.fullmatch(r"[A-Z][a-z]+(?:[ -][A-Z][a-z]+){0,2}", value):
            continue
        _add(found, "NAME", m.start(2), m.end(2))
        names.add(value)
    for m in EN_CHAT_LABEL_RE.finditer(text):
        label = m.group(1)
        if any(w in EN_COMMON_WORDS or w.lower() in EN_NON_NAME_PRECEDERS or w.lower() in EN_COMMON_LOWER for w in label.split()):
            continue
        _add(found, "NAME", m.start(1), m.end(1))
    for m in EN_SUBJECT_VERB_RE.finditer(text):
        if m.group(1) in EN_COMMON_WORDS or _inside_quotes(text, m.start()):
            continue
        prev = re.search(r"([A-Za-z]+)\s+$", text[max(0, m.start() - 20):m.start()])
        if prev and (prev.group(1)[0].isupper() or prev.group(1).lower() in EN_NON_NAME_PRECEDERS):
            continue
        _add(found, "NAME", m.start(1), m.end(1))
    for m in EN_CSV_NAME_RE.finditer(text):
        if m.group(1) in EN_COMMON_WORDS or any(w in EN_COMMON_WORDS for w in m.group(1).split()):
            continue
        _add(found, "NAME", m.start(1), m.end(1))
        names.add(m.group(1))
    for m in EN_IN_KO_RE.finditer(text):
        if m.group(1) in EN_COMMON_WORDS:
            continue
        _add(found, "NAME", m.start(1), m.end(1))
        names.add(m.group(1))
    for m in EN_TWO_WORD_RE.finditer(text):
        if m.group(1) in EN_COMMON_WORDS or m.group(2) in EN_COMMON_WORDS:
            continue
        if not EN_PERSON_AFTER_RE.match(text, m.end()):
            continue
        if _inside_quotes(text, m.start()):
            continue
        # Topic phrases after an article or preposition ("the French Revolution") are not names.
        prev = re.search(r"([A-Za-z]+)\s+$", text[max(0, m.start() - 20):m.start()])
        if prev and prev.group(1).lower() in EN_NON_NAME_PRECEDERS:
            continue
        _add(found, "NAME", m.start(), m.end())
    # Mask every other occurrence of a detected name as well.
    for name in names:
        for m in re.finditer(re.escape(name), text):
            _add(found, "NAME", m.start(), m.end())

    # English names: when the spaCy trf model is available it replaces the rule-based English
    # name detectors (pilot: recall 0.98 vs 0.49). Title-based matches ("Dr. Park") are kept.
    if en_ner.is_active() and _ASCII_LETTER_RE.search(text):
        title_spans = {(m.start(1), m.end(1)) for m in EN_TITLE_RE.finditer(text)}
        found = [f for f in found
                 if not (f[0] == "NAME" and _ASCII_LETTER_RE.search(text[f[1]:f[2]])
                         and (f[1], f[2]) not in title_spans)]
        for s, e in en_ner.person_spans(text):
            _add(found, "NAME", s, e)

    return found


def _ko_word_blocked(text: str, start: int) -> bool:
    """True when the whole Hangul word at `start` (particle included) starts with a non-name word."""
    word_m = KO_WORD_RE.match(text, start)
    word = word_m.group() if word_m else ""
    return word.startswith(tuple(w for w in KO_NOT_NAMES | KO_HONORIFIC_NOT_NAMES if len(w) >= 2))


def _ko_given_blocked(name: str) -> bool:
    """Reject 2-syllable words that are ordinary nouns, adjectives or verbs rather than given names."""
    return (name in KO_NOT_NAMES or name in KO_HONORIFIC_NOT_NAMES or name.endswith(("다", "요", "고", "지", "데"))
            or name in KO_ROLE_WORDS.split("|"))


def _is_noun_use(text: str, pos: int) -> bool:
    """True when the cue word at `pos` follows a determiner or possessive, so it is a noun ("the email thread")."""
    before = text[max(0, pos - 12):pos]
    prev = re.search(r"([A-Za-z']+)\s*$", before)
    return before.endswith("'s ") or (prev is not None and prev.group(1).lower() in EN_DETERMINERS)


def _inside_quotes(text: str, pos: int) -> bool:
    """True when `pos` sits between an opening and closing double quote on the same line."""
    line_start = text.rfind("\n", 0, pos) + 1
    return text[line_start:pos].count('"') % 2 == 1 or text[line_start:pos].count("“") > text[line_start:pos].count("”")


def _resolve_overlaps(found: list[tuple[str, int, int]]) -> list[tuple[str, int, int]]:
    ordered = sorted(found, key=lambda f: (PRIORITY[f[0]], -(f[2] - f[1]), f[1]))
    chosen: list[tuple[str, int, int]] = []
    for f in ordered:
        if all(f[2] <= c[1] or f[1] >= c[2] for c in chosen):
            chosen.append(f)
    return sorted(chosen, key=lambda f: f[1])


def detect_pii(text: str, enabled: dict[str, bool] | None = None) -> list[PIIEntity]:
    """Return non-overlapping PII entities with character offsets into `text`."""
    raw = _detect_raw(text)
    if enabled is not None:
        raw = [f for f in raw if enabled.get(f[0], True)]
    return [PIIEntity(t, s, e, f"[{t}]") for t, s, e in _resolve_overlaps(raw)]


def mask_text(text: str, entities: list[PIIEntity]) -> str:
    out, pos = [], 0
    for ent in sorted(entities, key=lambda e: e.start):
        out.append(text[pos:ent.start])
        out.append(ent.placeholder)
        pos = ent.end
    out.append(text[pos:])
    return "".join(out)


def privacy_score(entities: list[PIIEntity]) -> float:
    if not entities:
        return 0.0
    types = {e.type for e in entities}
    base = max(SENSITIVITY[t] for t in types)
    return min(1.0, base + 0.1 * (len(types) - 1))
