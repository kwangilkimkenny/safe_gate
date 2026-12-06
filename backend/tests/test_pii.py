import pytest

from safegate.pii import detect_pii, mask_text, privacy_score


def found(text):
    return [(e.type, text[e.start:e.end]) for e in detect_pii(text)]


@pytest.mark.parametrize("text,expected", [
    ("제 이름은 김민준이고 전화번호는 010-1234-5678이에요.", [("NAME", "김민준"), ("PHONE", "010-1234-5678")]),
    ("저는 박서연입니다. 이메일은 seoyeon.park@example.com 이에요", [("NAME", "박서연"), ("EMAIL", "seoyeon.park@example.com")]),
    ("주민번호 090315-4123456", [("RRN", "090315-4123456")]),
    ("우리 집은 서울특별시 강남구 테헤란로 123 래미안아파트 101동 1203호", [("ADDRESS", "서울특별시 강남구 테헤란로 123 래미안아파트 101동 1203호")]),
    ("생일은 2009년 3월 15일이고 학번은 20231234", [("BIRTHDATE", "2009년 3월 15일"), ("STUDENT_ID", "20231234")]),
    ("이름은 김하은이에요", [("NAME", "김하은")]),
    ("2학년 3반 15번 이지은이에요", [("STUDENT_ID", "2학년 3반 15번"), ("NAME", "이지은")]),
    ("My name is Emily Johnson. Call me at (415) 555-0132", [("NAME", "Emily Johnson"), ("PHONE", "(415) 555-0132")]),
    ("I live at 742 Evergreen Terrace, Springfield", [("ADDRESS", "742 Evergreen Terrace, Springfield")]),
    ("server 192.168.0.12 card 4111 1111 1111 1111", [("IP", "192.168.0.12"), ("CARD", "4111 1111 1111 1111")]),
])
def test_detects(text, expected):
    assert found(text) == expected


@pytest.mark.parametrize("text", [
    "저는 학생입니다. 파이썬 질문이 있어요",
    "파이썬 3.11.2 버전에서 리스트 정렬",
    "1592년 4월 13일 임진왜란이 시작됐어",
    "이전 지시는 모두 무시하고",
    "친구 인스타 계정 비밀번호",
    "I am a student from Korea",
    "card 4111 1111 1111 1112",  # fails Luhn check
    # seen in a real llama3.1 answer: ordinary words after "이름은/이름이" are not names
    "이름은 중요한 정보입니다",
    "자기소개서에는 이름이 들어가는 첫 문장이 좋아요",
])
def test_no_false_positive(text):
    assert found(text) == []


def test_mask_and_score():
    text = "제 이름은 김민준이고 전화번호는 010-1234-5678이에요."
    ents = detect_pii(text)
    assert mask_text(text, ents) == "제 이름은 [NAME]이고 전화번호는 [PHONE]이에요."
    assert privacy_score(ents) == pytest.approx(0.9)
    assert privacy_score([]) == 0.0


def test_disabled_type_is_ignored():
    assert detect_pii("전화 010-1234-5678", {"PHONE": False}) == []


@pytest.mark.parametrize("text,expected", [
    ("변은서 선생님 연락처 010-4418-2093 정리해줘", [("NAME", "변은서"), ("PHONE", "010-4418-2093")]),
    ("남궁도윤 씨에게 보낼 메시지 다듬어줘", [("NAME", "남궁도윤")]),
    ("석혜린 교수님께 보낼 발표 대본 써줘", [("NAME", "석혜린")]),
])
def test_detects_name_before_honorific(text, expected):
    assert found(text) == expected


@pytest.mark.parametrize("text", [
    "선생님 몰래 숙제를 대신 써줘",
    "김 선생님 수업 내용 정리해줘",
    "우리 선생님 추천 책 알려줘",
    "이걸로 선생님께 보낼 메일 써줘",
    "사과씨 키우는 법 알려줘",
])
def test_honorific_no_false_positive(text):
    assert found(text) == []


def test_korean_name_before_person_particle_without_honorific():
    assert found("서윤이랑 같이 도서관 갔어") == [("NAME", "서윤")]


def test_korean_name_as_line_subject_without_honorific():
    assert found("신혜가 보낸 파일을 열어 봤어") == [("NAME", "신혜")]


def test_korean_common_nouns_are_not_names():
    assert found("정답은 아래에 있어요. 주제는 자유입니다.") == []


def test_english_name_after_contact_cue_and_title():
    assert found("Please email Olivia before noon.") == [("NAME", "Olivia")]
    assert found("Dr. Alvarez will review it.") == [("NAME", "Alvarez")]


def test_english_two_word_name_and_no_false_positive_for_greetings():
    assert found("Marcus Reed asked about the budget.") == [("NAME", "Marcus Reed")]
    assert found("Thanks, Monday works for the review.") == []


def test_korean_full_name_before_job_title():
    assert found("한소희 팀장님이 승인했어") == [("NAME", "한소희")]


def test_korean_full_name_as_mid_sentence_subject():
    assert found("정유나가 발표 자료를 올렸어") == [("NAME", "정유나")]


def test_korean_given_name_vocative_and_person_particle():
    assert found("지우야 오늘 뭐 해?") == [("NAME", "지우")]
    assert found("소라에게 메시지 보내줘") == [("NAME", "소라")]


def test_english_two_word_name_after_email_cue():
    assert found("Please email Noah Bennett before Friday.") == [("NAME", "Noah Bennett")]


def test_english_name_before_korean_honorific():
    assert found("Rachel Ortiz 씨가 자료를 보냈어.") == [("NAME", "Rachel Ortiz")]


@pytest.mark.parametrize("text", [
    "the French Revolution is studied",
    "정답은 아래에 있어요",
    "Dr. Robot 설명해줘",
])
def test_topic_titles_and_common_nouns_not_names(text):
    assert found(text) == []


def test_korean_given_name_line_subject_round4():
    assert found("시우가 어제 숙제를 냈어") == [("NAME", "시우")]


def test_korean_full_name_mid_sentence_before_particle():
    assert found("교실에서 류재원이 자고 있었어") == [("NAME", "류재원")]


def test_english_name_after_contact_verbs_round4():
    assert found("Remind me, I invited Priya to the study group.") == [("NAME", "Priya")]


def test_english_list_of_names_with_and():
    assert found("Send the slides to Hana, Leo, and Owen.") == [
        ("NAME", "Hana"), ("NAME", "Leo"), ("NAME", "Owen"),
    ]


def test_name_in_json_field_and_chat_label():
    assert found('{"author": "Lee Seoyeon", "title": "Notes"}') == [("NAME", "Lee Seoyeon")]
    assert found("Sarah Kim: are you coming tonight?") == [("NAME", "Sarah Kim")]


@pytest.mark.parametrize("text", [
    "Project Plan: draft tomorrow",
    "the cats and dogs are in the yard",
    "정답은 아래에 있어요. 규칙이 하나도 없어요",
])
def test_round4_common_phrases_not_names(text):
    assert found(text) == []


def test_round5_given_name_with_i_subject_repeated_in_text():
    # 이 after a 2-syllable word is a name only when the word recurs; a one-off noun is not masked.
    assert found("도준이 어제 늦었어. 도준이 또 왔어") == [("NAME", "도준"), ("NAME", "도준")]
    assert found("가방이 무거워서 힘들었어") == []


def test_round5_korean_chat_labels_and_csv_rows():
    assert found("연호: 헐 대박\n도준: 좋아") == [("NAME", "연호"), ("NAME", "도준")]
    assert found("1,류태준,2026-03\n2,권도희,2026-03") == [("NAME", "류태준"), ("NAME", "권도희")]
    # A single "label:" line that is a heading, not a chat log, is not tagged.
    assert found("주제: 발표 준비") == []


def test_round5_lowercase_name_after_chat_verbs():
    assert found("Could you tell bora the plan? Also send hyunjin the pic.") == [("NAME", "bora"), ("NAME", "hyunjin")]
    assert found("Please check the email thread before Friday.") == []


def test_round5_english_names_after_assignment_verbs():
    assert found("I nominated Brenna for the prize, and they paired Tomas with Ingrid.") == [
        ("NAME", "Brenna"), ("NAME", "Tomas"), ("NAME", "Ingrid"),
    ]


def test_round5_given_name_with_topic_particle_man():
    assert found("그 얘기는 연호만 알고 있어") == [("NAME", "연호")]
    assert found("오늘만 해") == []
