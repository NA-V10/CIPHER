"""Labelled and prefixed identifiers (invented values)."""
import pytest

from cipher.detection.base import DetectionContext
from cipher.detection.ensemble import DetectionEngine
from cipher.policy.models import DEFAULT_POLICY

E = DetectionEngine()


def dets(text):
    return [(d.entity_type, d.text) for d in E.detect(text, DetectionContext("t")).detections]


@pytest.mark.parametrize("text, expected", [
    ("Medical Record Number: MRN-637898, admitted", ("MEDICAL_RECORD", "MRN-637898")),
    ("**Customer ID:** A-296342-K **Date:**", ("CUSTOMER_ID", "A-296342-K")),
    ("Employee ID O3864198 signed in", ("EMPLOYEE_ID", "O3864198")),
    ("License Plate Number: 81-624128-41 -", ("VEHICLE_ID", "81-624128-41")),
    ("My device identifier is 427321252954408.", ("DEVICE_ID", "427321252954408")),
    ("**National ID**: 349-84-5656", ("NATIONAL_ID", "349-84-5656")),       # label beats the SSN shape
    ("Tax ID: 596-19-7772", ("TAX_ID", "596-19-7772")),
    ("SSN 032 744 385 on file", ("US_SSN", "032 744 385")),
    ("routing number 271256605", ("BANK_ACCOUNT", "271256605")),
    ("Certificate issued with ID Q5200198", ("ID_NUMBER", "Q5200198")),
    ("Parts: MED46041578: Quantity 10", ("MEDICAL_RECORD", "MED46041578")),   # the prefix is the label
    ("Equipment Used: EMP290587", ("EMPLOYEE_ID", "EMP290587")),
    ("user 'ronnie.rush' logged in", ("USERNAME", "ronnie.rush")),
    ("username: meyer1287", ("USERNAME", "meyer1287")),
])
def test_labelled_identifiers(text, expected):
    assert expected in dets(text)


def test_label_introduces_a_list():
    d = dets("Account numbers B73771122830 and ACCT-4893111683 were linked")
    assert ("BANK_ACCOUNT", "B73771122830") in d and ("BANK_ACCOUNT", "ACCT-4893111683") in d


@pytest.mark.parametrize("text", [
    "Order ID: ORD-2023-00451 shipped.",        # business records are not personal identifiers
    "Transaction ID: VXCAGBML018",
    "Customer satisfaction rose 12%.",
    "Employee 5 of 20 left.",
    "Release v2.10.3 is out.",
    "Batch Number 7890 passed QA.",
    "The user experience improved.",
    "Login: admin",
    "ID verification passed.",
])
def test_not_identifiers(text):
    assert not [x for x in dets(text) if x[0] not in ("DATE",)]


def test_new_types_have_policy_defaults():
    ents = DEFAULT_POLICY["entities"]
    assert ents["NATIONAL_ID"]["action"] == "redact" and ents["TAX_ID"]["action"] == "redact"
    for t in ("MEDICAL_RECORD", "VEHICLE_ID", "DEVICE_ID", "ID_NUMBER", "USERNAME"):
        assert ents[t]["action"] == "stable_tokenize"
