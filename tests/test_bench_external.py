"""The third-party benchmark harness: label parsing and the three scoring views (no downloads needed)."""
import json

import numpy as np
import pytest

ext = pytest.importorskip("bench.external")


def test_naamapadam_bio_spans(tmp_path, monkeypatch):
    (tmp_path / "naamapadam").mkdir()
    rows = [{"words": ["अहमद", "पटेल", "ने", "दिल्ली", "में", "कांग्रेस"],
             "ner": ["B-PER", "I-PER", "O", "B-LOC", "O", "I-ORG"]}]   # a stray I- starts a new span
    (tmp_path / "naamapadam" / "hi_test.json").write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in rows), encoding="utf-8")
    monkeypatch.setattr(ext, "CACHE", tmp_path)
    (s,) = ext.naamapadam("hi", "test")
    assert [(g.entity_type, g.value) for g in s.gold] == [
        ("PERSON", "अहमद पटेल"), ("LOCATION", "दिल्ली"), ("ORGANIZATION", "कांग्रेस")]
    assert all(s.text[g.start:g.end] == g.value for g in s.gold)


def test_scoring_views():
    gold = [("PERSON", 0, 10, "name"), ("EMAIL", 20, 30, "email"), ("gretel:mrn", 40, 50, "mrn")]
    pred = [("PERSON", 0, 10), ("PHONE", 20, 30), ("DATE", 60, 70)]   # right, mislabelled, spurious
    r = ext.doc_rows(pred, gold, {"PERSON", "EMAIL", "PHONE", "DATE"})
    m = {k: float(v) for k, v in ext._metrics(np.array(r, dtype=float)).items()}
    assert m["coverage_any"] == pytest.approx(2 / 3)       # the mislabelled email still counts as covered
    assert m["precision_any"] == pytest.approx(2 / 3)
    assert m["supported_recall"] == pytest.approx(1 / 2)   # type-strict: only PERSON is right
    assert m["supported_precision"] == pytest.approx(1 / 3)


def test_cutoffs_are_declared_before_results():
    # the mapping and claimed types are fixed in code; Presidio is never credited with types it does not claim
    assert "ORGANIZATION" not in ext.SUPPORTED["presidio"]
    assert ext.SHARED <= ext.SUPPORTED["cipher"] and ext.SHARED <= ext.SUPPORTED["presidio"]
    assert ext.GRETEL_MAP["ssn"] == "US_SSN"


def test_strict_view_needs_exact_span_after_trimming():
    text = "Contact: Jane Roe. Mail jane@example.test now"
    gold = [("PERSON", 9, 17, "name"), ("EMAIL", 24, 41, "email")]
    pred = [("PERSON", 9, 18), ("EMAIL", 24, 36)]            # "Jane Roe." (trailing dot ok), truncated email
    m = {k: float(v) for k, v in ext._metrics(np.array(ext.doc_rows(pred, gold, {"PERSON", "EMAIL"}, text),
                                                        dtype=float)).items()}
    assert m["supported_recall"] == pytest.approx(1.0)       # overlap view: both count
    assert m["strict_recall"] == pytest.approx(0.5)          # strict view: only the name matches exactly


def test_tuned_presidio_shares_cipher_label_vocabulary():
    from bench.presidio_tuned import _context_words
    assert "mrn" in _context_words("MEDICAL_RECORD") and "employee" in _context_words("EMPLOYEE_ID")
    assert ext.SUPPORTED["presidio_tuned"] >= {"MEDICAL_RECORD", "EMPLOYEE_ID", "PERSON", "DATE"}
