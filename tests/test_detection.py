"""Detection ensemble: validators, layers, span resolution. Covers mandatory tests 6, 7, 8, 9."""
from __future__ import annotations

import pytest

from cipher.core.errors import ValidationFailed
from cipher.detection import validators as v
from cipher.detection.base import DetectionContext, make
from cipher.detection.calibration import Calibrator, fit_platt
from cipher.detection.custom import CustomRecognizer
from cipher.detection.ensemble import DetectionEngine, DetectionFailed
from cipher.detection.resolver import resolve_overlaps
from cipher.detection.verifier import LocalLLMVerifier
from cipher.ingest.registry import AdapterRegistry

ENGINE = DetectionEngine()


def det(text: str, **ctx):
    return ENGINE.detect(text, DetectionContext(tenant_id="t", **ctx)).detections


def types(text: str) -> dict[str, str]:
    return {d.text: d.entity_type for d in det(text)}


# ---------------------------------------------------------------- validators
def test_luhn():
    assert v.luhn_valid("4111 1111 1111 1111")
    assert not v.luhn_valid("4111 1111 1111 1112")


def test_verhoeff_aadhaar():
    base = "23456789012"
    num = base + v.verhoeff_check_digit(base)
    assert v.aadhaar_valid(num)
    bad = base + str((int(num[-1]) + 1) % 10)
    assert not v.aadhaar_valid(bad)
    assert not v.aadhaar_valid("123456789012")  # leading 1 not allowed


def test_pan_ssn_iban_ip():
    assert v.pan_valid("ABCPE1234F") and not v.pan_valid("ABCXE1234F")
    assert v.ssn_valid("123-45-6788") and not v.ssn_valid("000-12-3456") and not v.ssn_valid("666-12-3456")
    assert v.iban_valid("GB82 WEST 1234 5698 7654 32") and not v.iban_valid("GB82 WEST 1234 5698 7654 33")
    assert v.ip_valid("10.0.0.1") and not v.ip_valid("999.1.1.1")


# ---------------------------------------------------------------- layer 1 patterns
def test_email_phone_card():
    t = types("Mail asha.k@example.org or call +91 98765 43210. Card 4111 1111 1111 1111.")
    assert t["asha.k@example.org"] == "EMAIL"
    assert t["+91 98765 43210"] == "PHONE"
    assert t["4111 1111 1111 1111"] == "CREDIT_CARD"


def test_invalid_card_without_context_dropped():
    assert "4111 1111 1111 1112" not in types("Reference 4111 1111 1111 1112 in the ledger.")


def test_bare_digit_run_not_phone():
    assert "1234567890123" not in types("Order 1234567890123 shipped.")


def test_government_ids():
    base = "34567890123"
    aad = base + v.verhoeff_check_digit(base)
    aad_fmt = f"{aad[:4]} {aad[4:8]} {aad[8:]}"
    t = types(f"Aadhaar {aad_fmt}, PAN ABCPE1234F, SSN 123-45-6788.")
    assert t[aad_fmt] == "AADHAAR" and t["ABCPE1234F"] == "PAN" and t["123-45-6788"] == "US_SSN"


def test_labelled_ids_failing_checksum_still_detected():
    """Fail closed: a value explicitly labelled as an ID is protected even if its checksum/format is wrong."""
    t = types("my Aadhaar number is 1234 5678 9012, and my PAN number is ABCDE1234F.")
    assert t.get("1234 5678 9012") == "AADHAAR" and t.get("ABCDE1234F") == "PAN"


def test_unlabelled_invalid_ids_not_flagged():
    assert "1234 5678 9012" not in types("Order 1234 5678 9012 shipped.")
    assert "ABCDE1234F" not in types("Our company code ABCDE1234F is listed.")  # "pan" inside "company"


# ---------------------------------------------------------------- TEST 7: secrets
def test_secrets_detected_and_fail_closed():
    text = ("config: api_key=sk-proj-Zx8Qw2Lp9Rt5Yu1Io3Pa7Sd4 password: Tr0ub4dor&3 "
            "Authorization: Bearer abcDEF1234567890ghiJKL token AKIAIOSFODNN7EXAMPLE "
            "db=postgres://svc:S3cr3tPw@db.internal:5432/app jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJlLXZhbHVl")
    found = {d.text: d.entity_type for d in det(text)}
    secrets = {"sk-proj-Zx8Qw2Lp9Rt5Yu1Io3Pa7Sd4", "Tr0ub4dor&3", "abcDEF1234567890ghiJKL", "AKIAIOSFODNN7EXAMPLE",
               "S3cr3tPw", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJlLXZhbHVl"}
    for s in secrets:
        assert any(s in k and t in {"API_KEY", "PASSWORD", "AUTH_TOKEN"} for k, t in found.items()), s


def test_private_key_block():
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\n-----END RSA PRIVATE KEY-----"
    assert [d.entity_type for d in det("key:\n" + pem)] == ["PRIVATE_KEY"]


def test_secret_detector_failure_is_fatal():
    class Broken:
        name = "secret"

        def detect(self, text, ctx):
            raise RuntimeError("boom")

    eng = DetectionEngine(detectors=[Broken()])
    with pytest.raises(DetectionFailed):
        eng.detect("anything", DetectionContext("t"))


# ---------------------------------------------------------------- NER + TEST 6
def test_person_org_location():
    t = types("Dr. Meera Iyer works for Zentrix Labs in Chennai.")
    assert t["Meera Iyer"] == "PERSON" and t["Zentrix Labs"] == "ORGANIZATION" and t["Chennai"] == "LOCATION"


def test_ambiguous_apple():
    found = det("Apple released a new product. I ate an apple.")
    orgs = [d for d in found if d.entity_type == "ORGANIZATION"]
    assert [(d.start, d.text) for d in orgs] == [(0, "Apple")]
    assert all(d.text != "apple" for d in found)


def test_ambiguous_apple_fruit_context():
    found = det("She bought a fresh Apple at the market.")
    assert not [d for d in found if d.entity_type == "ORGANIZATION"]


def test_company_label():
    assert types("Arjun works at Company A.")["Company A"] == "ORGANIZATION"


def test_job_title_not_entity():
    assert "Forward Deployed Engineer" not in types("Arjun works at Veltrix Labs as a Forward Deployed Engineer.")


def test_document_consistency_propagation():
    found = det("Kavya joined Zentrix Labs. Later, the review praised Kavya.")
    assert sum(1 for d in found if d.text == "Kavya" and d.entity_type == "PERSON") == 2


def test_conversation_history_context():
    found = det("Can Zorvath approve it?", conversation_history=["Mr. Zorvath is our new reviewer."])
    assert any(d.text == "Zorvath" and d.entity_type == "PERSON" for d in found)


def test_allowlist_suppresses():
    assert "Chennai" not in {d.text for d in det("Office in Chennai.", allowlist=frozenset({"chennai"}))}


# ---------------------------------------------------------------- TEST 8: multilingual
def test_english_hindi_tamil():
    en = types("Priya lives in Mumbai.")
    assert en["Priya"] == "PERSON" and en["Mumbai"] == "LOCATION"
    hi = det("श्री राजेश वेल्ट्रिक्स में काम करते हैं। उनका ईमेल rajesh@example.com है।")
    hi_t = {d.text: d.entity_type for d in hi}
    assert hi_t["राजेश"] == "PERSON" and hi_t["वेल्ट्रिक्स"] == "ORGANIZATION" and hi_t["rajesh@example.com"] == "EMAIL"
    ta = {d.text: d.entity_type for d in det("திரு. அருண் சென்னை நகரில் வசிக்கிறார். கைபேசி +91 91234 56789")}
    assert ta["அருண்"] == "PERSON" and ta["சென்னை"] == "LOCATION" and ta["+91 91234 56789"] == "PHONE"


def test_mixed_language_language_tag():
    doc = AdapterRegistry().normalize("text", "Arjun ने कहा कि meeting कल है और Arjun आएगा।", tenant_id="t")
    assert doc.language in {"mixed", "hi"}
    assert sum(1 for d in ENGINE.detect_document(doc).detections if d.entity_type == "PERSON") == 2


# ---------------------------------------------------------------- TEST 9: structured data
def test_nested_json_field_context():
    doc = AdapterRegistry().normalize("json", {"customer": {"profile": {"fullName": "Leela Nair", "contact": {
        "email": "leela@example.net", "mobile": "9123456780"}}, "password": "hunter2hunter", "notes": "VIP"}},
        tenant_id="t")
    out = {d.field_path: d.entity_type for d in ENGINE.detect_document(doc).detections}
    assert out["customer.profile.fullName"] == "PERSON"
    assert out["customer.profile.contact.email"] == "EMAIL"
    assert out["customer.profile.contact.mobile"] == "PHONE"
    assert out["customer.password"] == "PASSWORD"
    assert "customer.notes" not in out


def test_csv_and_record():
    csv_doc = AdapterRegistry().normalize("csv", "name,city,employee_id,score\nRavi Kumar,Pune,E-1029,7\n", tenant_id="t")
    out = {d.field_path: (d.entity_type, csv_doc.text[d.start:d.end]) for d in ENGINE.detect_document(csv_doc).detections}
    assert out["row[0].name"] == ("PERSON", "Ravi Kumar")
    assert out["row[0].employee_id"] == ("EMPLOYEE_ID", "E-1029")
    assert "row[0].score" not in out
    rec = AdapterRegistry().normalize("record", [{"id": 1, "ssn": "123-45-6788", "dob": "1990-02-11"}],
                                      tenant_id="t", metadata={"table": "patients"})
    out = {d.field_path: d.entity_type for d in ENGINE.detect_document(rec).detections}
    assert out["patients[0].ssn"] == "US_SSN" and out["patients[0].dob"] == "DATE"


# ---------------------------------------------------------------- custom recognizers
def test_custom_recognizer():
    r = CustomRecognizer(name="emp", entity_type="EMPLOYEE_ID", pattern=r"\bPRD-\d{5}\b", context=["employee"])
    out = ENGINE.detect("Employee PRD-12345 approved.", DetectionContext("t"), custom=[r]).detections
    assert [(d.text, d.entity_type) for d in out] == [("PRD-12345", "EMPLOYEE_ID")]


def test_custom_recognizer_rejects_bad_patterns():
    with pytest.raises(ValidationFailed):
        CustomRecognizer(name="x", entity_type="CUSTOM", pattern="(" * 600)
    with pytest.raises(ValidationFailed):
        CustomRecognizer(name="x", entity_type="CUSTOM", pattern="([a-z]")


def test_custom_recognizer_redos_times_out():
    r = CustomRecognizer(name="evil", entity_type="CUSTOM", pattern=r"(a+)+$")
    out = ENGINE.detect("a" * 40 + "!", DetectionContext("t"), custom=[r]).detections
    assert out == []  # timed out, nothing emitted, engine still returned


# ---------------------------------------------------------------- resolution & calibration
def test_overlap_resolution_prefers_secret_and_merges():
    text = "password=alice@example.com"
    a = make("EMAIL", 9, 26, text, 0.98, "regex")
    b = make("PASSWORD", 9, 26, text, 0.96, "secret")
    out = resolve_overlaps([a, b], Calibrator(), text)
    assert [d.entity_type for d in out] == ["PASSWORD"]
    c1, c2 = make("PERSON", 0, 6, "Arjun Kumar", 0.6, "ner_rules"), make("PERSON", 0, 12, "Arjun Kumar", 0.7, "presidio")
    merged = resolve_overlaps([c1, c2], Calibrator(), "Arjun Kumar")
    assert len(merged) == 1 and (merged[0].start, merged[0].end) == (0, 12)
    assert merged[0].confidence > 0.7 and set(merged[0].methods) == {"ner_rules", "presidio"}


def test_calibration_monotonic_and_fit():
    c = Calibrator()
    assert c.calibrate("regex", "EMAIL", 0.9) > c.calibrate("regex", "EMAIL", 0.5)
    a, b = fit_platt([0.1, 0.2, 0.3, 0.7, 0.8, 0.9], [0, 0, 0, 1, 1, 1])
    assert a > 0


def test_verifier_refuses_non_loopback():
    with pytest.raises(ValidationFailed):
        LocalLLMVerifier("https://api.example.com", "m")
    LocalLLMVerifier("http://127.0.0.1:11434", "m")  # loopback is allowed


def test_detection_output_has_required_schema():
    d = det("Contact arjun@example.com")[0].public()
    for k in ("entity_type", "start", "end", "confidence", "detection_method", "risk_level", "source", "action"):
        assert k in d
    assert "text" not in d
