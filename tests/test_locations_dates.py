"""Locations from the GeoNames gazetteer and dates written in prose.
Sentences are written for these tests; places are real (public geography), people are invented."""
import pytest

from cipher.detection.base import DetectionContext
from cipher.detection.ensemble import DetectionEngine

E = DetectionEngine()


def found(text: str) -> list[tuple[str, str]]:
    return [(d.entity_type, d.text) for d in E.detect(text, DetectionContext("t")).detections]


@pytest.mark.parametrize("text, place", [
    ("The hearing took place in Strasbourg on Monday.", "Strasbourg"),
    ("He was born in Diyarbakır, Turkey, and later moved to Ankara.", "Diyarbakır"),
    ("He was born in Diyarbakır, Turkey, and later moved to Ankara.", "Turkey"),
    ("He was born in Diyarbakır, Turkey, and later moved to Ankara.", "Ankara"),
    ("The applicant lives in Reading and works remotely.", "Reading"),      # ambiguous: needs "lives in"
    ("She grew up near Florence before settling in Lyon.", "Florence"),
    ("Troops were deployed to Chechnya in the winter.", "Chechnya"),
    ("The company opened an office in Nairobi, Kenya.", "Nairobi"),
    ("Kraków is a city in southern Poland.", "Kraków"),
    ("Officials from the Russian Federation attended.", "Russian Federation"),
    ("The parcel was sent to Victoria, British Columbia.", "Victoria"),
    ("Residents of Gdańsk protested.", "Gdańsk"),
])
def test_places(text, place):
    assert ("LOCATION", place) in found(text)


@pytest.mark.parametrize("text", [
    "Reading the report took an hour.",
    "Florence Nightingale was a nurse.",
    "Victoria Hughes signed the form.",
    "That was a nice gesture.",
    "The Mobile App team shipped today.",
    "Orange juice is on the table.",
    "Independence Day is a holiday.",
    "Will Price joined the board.",
])
def test_place_names_that_are_words_or_people(text):
    assert not any(t == "LOCATION" for t, _ in found(text))


@pytest.mark.parametrize("text, date", [
    ("The applicant was arrested in March 1998.", "March 1998"),
    ("He has lived there since 1994.", "1994"),
    ("The events took place between 1994 and 1997.", "1994 and 1997"),
    ("The hearing was held on 3 June and adjourned.", "3 June"),
    ("On 12-13 March 1998 the police searched the house.", "12-13 March 1998"),
    ("The decision of 3rd of March 1998 was final.", "3rd of March 1998"),
    ("Proceedings lasted from 1998 to 2001.", "1998 to 2001"),
    ("She moved abroad in the 1990s.", "1990s"),
    ("The contract ends in September.", "September"),
    ("The meeting on June 5 was cancelled.", "June 5"),
    ("Hearings took place on March 3-5, 1998.", "March 3-5, 1998"),
    ("In the summer of 1999 the family left.", "1999"),
])
def test_prose_dates(text, date):
    assert ("DATE", date) in found(text)


@pytest.mark.parametrize("text", [
    "The fine was 2000 euros.",
    "In 2000 cases the court found a violation.",
    "Section 1998 of the code applies.",
    "Room 2001 is on the left.",
    "May I come in?",
    "The model scored 1999 points.",
    "Mark the box and march on.",
    "the top 1990 entries",
])
def test_numbers_and_words_that_are_not_dates(text):
    assert not any(t == "DATE" for t, _ in found(text))
