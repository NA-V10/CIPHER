"""People mentioned in passing, and nationality / ethnicity / religion mentions (NRP).
Sentences are written for these tests; every person in them is invented."""
import pytest

from cipher.detection.base import DetectionContext
from cipher.detection.ensemble import DetectionEngine
from cipher.policy.models import DEFAULT_POLICY

E = DetectionEngine()


def found(text: str) -> list[tuple[str, str]]:
    return [(d.entity_type, d.text) for d in E.detect(text, DetectionContext("t")).detections]


def labelled(text: str, sub: str, etype: str) -> bool:
    """Every letter of the last occurrence of ``sub`` is inside a detection of ``etype``."""
    s = text.rindex(sub)
    dets = [d for d in E.detect(text, DetectionContext("t")).detections if d.entity_type == etype]
    return all(any(d.start <= s + i < d.end for d in dets) for i, c in enumerate(sub) if c.isalnum())


@pytest.mark.parametrize("text, name", [
    ("His brother, Ahmet Toraman, was also arrested.", "Ahmet Toraman"),           # kin role word
    ("His wife, Selmara, told the police that he had left.", "Selmara"),
    ("The sculptor Anselm Toraine produced a copy for his patron.", "Anselm Toraine"),
    ("The case was heard by Judge Tomas Venkel in the morning.", "Tomas Venkel"),   # rank title
    ("Inspector Brandvik questioned the witness for two hours.", "Brandvik"),
    ("Officer Brennick arrested the applicant.", "Brennick"),
    ("Venkara was born in 1971 and moved to the capital.", "Venkara"),             # person-only grammar
    ("Nooraki died in 1976 and the business closed.", "Nooraki"),
    ("She married Teodor Kalvanic in 1990.", "Teodor Kalvanic"),
    ("The witness H.K. stated that the officers had hit him.", "H.K."),            # initials with context
    ("Christianson coached running back Frank Gorely in 2012 when Gorely was named captain.", "Gorely"),
])
def test_people_mentioned_in_passing(text, name):
    assert labelled(text, name, "PERSON"), found(text)


def test_rank_title_is_not_part_of_the_name():
    assert ("PERSON", "Tomas Venkel") in found("The case was heard by Judge Tomas Venkel in the morning.")


@pytest.mark.parametrize("text, sub", [
    ("General Motors announced new prices.", "General Motors"),
    ("The office is on Queen Street.", "Queen Street"),
    ("The President of the Court decided to give priority to the application.", "President"),
    ("The Minister of Justice replied.", "Minister"),
    ("The Government stated that the measure was lawful.", "Government"),
    ("Prices rose in the U.S. and the U.K. last year.", "U.K."),
    ("The Section Registrar informed the parties.", "Section Registrar"),
])
def test_not_people(text, sub):
    s = text.index(sub)
    e = s + len(sub)
    assert not [d for d in E.detect(text, DetectionContext("t")).detections
                if d.entity_type == "PERSON" and d.start < e and s < d.end], found(text)


@pytest.mark.parametrize("text, group", [
    ("The applicant is a Turkish national who lives in Izmir.", "Turkish"),
    ("The applicants are Russian nationals of Chechen origin.", "Chechen"),
    ("He is of Kurdish origin.", "Kurdish"),
    ("She is a practising Muslim.", "Muslim"),
    ("The victims were Roma.", "Roma"),
    ("Two Moldovans were arrested at the border.", "Moldovans"),
    ("Arvel Dunmore is a Portuguese actor.", "Portuguese"),
    ("He said he was Bulgarian.", "Bulgarian"),
    ("The family are Russian Orthodox.", "Russian Orthodox"),
])
def test_nationality_ethnicity_religion(text, group):
    assert ("NRP", group) in found(text)


@pytest.mark.parametrize("text, word", [
    ("The documents were translated into English.", "English"),
    ("He speaks only Turkish.", "Turkish"),
    ("The English version of the text is authentic.", "English"),
    ("The Turkish Government did not reply.", "Turkish"),           # a state, not a person
    ("The Japanese destroyer appeared off the coast.", "Japanese"),  # a thing, not a person
    ("She ordered French fries.", "French"),
    ("Christian Dunmore signed the lease.", "Christian"),           # a given name
    ("He flew with Turkish Airlines.", "Turkish"),
    ("Polish the surface before painting.", "Polish"),
])
def test_not_nrp(text, word):
    assert not [t for t, s in found(text) if t == "NRP" and word in s], found(text)


def test_nrp_is_redacted_by_default():
    assert DEFAULT_POLICY["entities"]["NRP"]["action"] == "redact"
