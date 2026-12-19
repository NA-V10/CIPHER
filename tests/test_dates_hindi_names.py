"""Date formats and Hindi names without honorifics (synthetic fixtures; no real people's data)."""
import pytest

from cipher.detection.base import DetectionContext
from cipher.detection.ensemble import DetectionEngine
from cipher.transform.engine import generalize

E = DetectionEngine()


def found(text: str, etype: str) -> list[str]:
    return [d.text for d in E.detect(text, DetectionContext("t")).detections if d.entity_type == etype]


@pytest.mark.parametrize("text, value", [
    ("Enrolled on 25.09.1994 by staff", "25.09.1994"),
    ("Report dated 2016.09.20, final", "2016.09.20"),
    ("Shipped 2012/09/05 to the client", "2012/09/05"),
    ("Logged at 1973-08-16T21:15:53.506712Z by the job", "1973-08-16T21:15:53.506712Z"),
    ("Signed 01/08/2018 01:55 AM in the office", "01/08/2018 01:55 AM"),
    ("Date: 29 Mar 1989 05:01:12", "29 Mar 1989 05:01:12"),
    ("Joined on 1998-09-06.", "1998-09-06"),
])
def test_date_formats(text, value):
    assert value in found(text, "DATE")


@pytest.mark.parametrize("text", [
    "version 1.2.2020 released",          # dotted versions use single digits
    "value 45.19.2020 is out of range",   # no such day/month
    "IP 10.20.2010.5 is internal",
    "the meeting is at 10:30 AM",         # a time alone is not treated as personal data
])
def test_not_dates(text):
    assert found(text, "DATE") == []


def test_dotted_date_generalises_to_year():
    (d,) = [x for x in E.detect("born 25.09.1994", DetectionContext("t")).detections if x.entity_type == "DATE"]
    assert generalize(d) == "1994"


@pytest.mark.parametrize("text, name", [
    ("शाहरुख खान इन दिनों फिल्म की शूटिंग में व्यस्त हैं ।", "शाहरुख खान"),
    ("कांग्रेस नेता अहमद पटेल पर जुर्माना लगा", "अहमद पटेल"),
    ("मेरा नाम राहुल शर्मा है।", "राहुल शर्मा"),
])
def test_hindi_names_without_honorific(text, name):
    assert name in found(text, "PERSON")


@pytest.mark.parametrize("text", [
    "आज बारिश हुई और हम घर पर रहे।",
    "गांव में विकास का काम चल रहा है।",       # "विकास" (development) is a word here, not a name
    "उसने एक कविता लिखी।",                     # "कविता" (poem)
])
def test_hindi_ordinary_words_not_names(text):
    assert found(text, "PERSON") == []
