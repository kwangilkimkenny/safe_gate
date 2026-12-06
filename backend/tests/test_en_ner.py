"""English NER path (spaCy trf). Tests that need the model are skipped when it is not installed."""
import pytest

from safegate import en_ner
from safegate.pii import detect_pii

needs_model = pytest.mark.skipif(not en_ner.is_active(), reason="en_core_web_trf not installed")


def _names(text):
    return [text[e.start:e.end] for e in detect_pii(text) if e.type == "NAME"]


@needs_model
def test_trf_detects_english_person_names():
    assert "Sarah Kim" in _names("Sarah Kim said the test moved to Friday.")
    assert "Kevin" in _names("Kevin is late today.")


@needs_model
def test_trf_keeps_title_based_names():
    assert "Park" in _names("Dr. Park reviewed the essay.")


@needs_model
def test_trf_ignores_non_person_proper_nouns():
    assert _names("We flew to Busan in March and saw Samsung phones.") == []


@needs_model
def test_trf_ignores_function_word_spans():
    assert _names("I am a student from Korea") == []


def test_setting_rules_disables_model(monkeypatch):
    monkeypatch.setenv("SAFEGATE_EN_NER", "rules")
    monkeypatch.setattr(en_ner, "_nlp", None)
    monkeypatch.setattr(en_ner, "_load_failed", False)
    assert en_ner._load() is None
    assert en_ner.person_spans("Sarah Kim said hello.") == []
    # restore cached state for other tests
    monkeypatch.setattr(en_ner, "_load_failed", False)
