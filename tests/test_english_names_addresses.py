"""English names (Census lists, form labels, name grammar) and US/UK numbered street addresses.
All fixtures are invented; none describes a real person."""
import pytest

from cipher.detection.base import DetectionContext
from cipher.detection.ensemble import DetectionEngine

E = DetectionEngine()


def found(text: str, etype: str) -> list[str]:
    return [d.text for d in E.detect(text, DetectionContext("t")).detections if d.entity_type == etype]


@pytest.mark.parametrize("text, name", [
    ("**X-Ray Report**  **Patient:** Cody Thompson-Roberts **Date of Birth:** 1990-01-01", "Cody Thompson-Roberts"),
    ("- **Full Name:** Margaret Marshall-Norton - **Email:** m@example.com", "Margaret Marshall-Norton"),
    ("This referral letter is for Denise Wilson, DOB: 1961-01-02.", "Denise Wilson"),
    ("I, Hunter Freeman, born on 1984-12-01, consent to the use.", "Hunter Freeman"),
    ("The project is overseen by Diane Pai and the ops team.", "Diane Pai"),
    ("Insurance Card for Bryan Robinson-Poole, ID U8578484", "Bryan Robinson-Poole"),
    ("by and between Deanna M. Christensen (the \"Disclosing Party\")", "Deanna M. Christensen"),
    ("Bill To: Kerry Booker Ship To: 12 Elm Street", "Kerry Booker"),
    ("Grace Hopper wrote the first compiler.", "Grace Hopper"),
    ("Contact Jordan Park at the office.", "Jordan Park"),
    ("Patient Grace Hopper, MRN: MRN-4471829, was admitted.", "Grace Hopper"),   # role word, ambiguous name
    ("The tenant Mark Rivers paid rent.", "Mark Rivers"),
])
def test_english_names(text, name):
    assert name in found(text, "PERSON")


@pytest.mark.parametrize("text", [
    "**Date of Birth:** 1990-01-01",
    "Customer Onboarding Form",
    "The Summer Sale starts Monday and Grace Period ends soon.",
    "The Victoria Falls are spectacular.",
    "Click Save Changes to update your Account Settings.",
    "The Golden Gate Bridge is in San Francisco.",
    "Customer Success Team meets Monday.",          # role word before ordinary capitalised words
    "Our customer Grace Period plan expires.",
    "Patient Portal Login failed.",
    "Employee Handbook updated.",
])
def test_capitalised_words_that_are_not_names(text):
    assert found(text, "PERSON") == []


@pytest.mark.parametrize("text, addr", [
    ("residing at 4 Suzanne Track. Contact number follows.", "4 Suzanne Track"),
    ("payments to 508 Dixon Ramp, and receipts by email", "508 Dixon Ramp"),
    ("**Address:** 327 Roberts Gateway **Credit Card Number:** none", "327 Roberts Gateway"),
    ("**Property Address:** 7 Thompson Centre, Georgeview **Price:** 250000", "7 Thompson Centre, Georgeview"),
    ("Address: 72232 Morton Bridge, Apt. 380", "72232 Morton Bridge, Apt. 380"),
    ("Destination: 4347 Stevens Club, Maxwellfort Package Count: 5", "4347 Stevens Club, Maxwellfort"),
    ("to 495 Stuart Dale, E6 2JT, North Staceychester.", "495 Stuart Dale, E6 2JT, North Staceychester"),
])
def test_numbered_street_suffixes(text, addr):
    assert addr in found(text, "ADDRESS")


@pytest.mark.parametrize("text", [
    "We had 3 Golf Club members and 12 Park visitors.",
    "He won 2 Grand Slams at the club.",
    "Call +91 9876543210 now",
])
def test_numbered_suffix_negatives(text):
    assert found(text, "ADDRESS") == []


@pytest.mark.parametrize("text, name", [
    ("The tenant Will Price paid rent.", "Will Price"),
    ("Will Smith said the deal closed.", "Will Smith"),
    ("We will review it. Will Turner approved the plan.", "Will Turner"),
    ("I met May Chen yesterday.", "May Chen"),
    ("Approved by May Chen on June 3.", "May Chen"),
    ("Patient June Carter, MRN: MRN-99812.", "June Carter"),
    ("The report from August Rivera is late.", "August Rivera"),
    ("Contact April Nguyen for access.", "April Nguyen"),
])
def test_given_names_that_are_also_stopwords(text, name):
    """Will / May / June / April / August are modal verbs or months too; kept only with person context."""
    assert name in found(text, "PERSON")


@pytest.mark.parametrize("text", [
    "Will Price increase next year?",
    "Will Customer Support call back?",
    "The launch moved to May Global Summit.",
    "Sales grew in June Quarter results.",
    "Since April Revenue Growth slowed.",
])
def test_stopword_names_without_person_context(text):
    assert not any(n.split()[0] in {"Will", "May", "June", "April"} for n in found(text, "PERSON"))
