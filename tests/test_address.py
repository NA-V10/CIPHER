"""Street-address detection: formats, languages, negatives, and resolution against other entity types."""
from __future__ import annotations

import pytest

from cipher.detection.address import AddressDetector
from cipher.detection.base import DetectionContext
from cipher.detection.ensemble import DetectionEngine

ENGINE = DetectionEngine()


def addresses(text: str) -> list[str]:
    return [d.text for d in ENGINE.detect(text, DetectionContext("t")).detections if d.entity_type == "ADDRESS"]


@pytest.mark.parametrize("text, expected", [
    ("I live at 24 MG Road, Bengaluru, my phone number is 9876543210.", "24 MG Road, Bengaluru"),
    ("Ship to: Flat 3B, Sunrise Apartments, 12th Main, Indiranagar, Bengaluru 560038.",
     "Flat 3B, Sunrise Apartments, 12th Main, Indiranagar, Bengaluru 560038"),
    ("Our HQ is 1600 Amphitheatre Parkway, Mountain View, CA 94043.", "1600 Amphitheatre Parkway, Mountain View, CA 94043"),
    ("She lives at 221B Baker Street, London NW1 6XE.", "221B Baker Street, London NW1 6XE"),
    ("Address: No. 12, 4th Cross, HSR Layout, Bengaluru - 560102", "No. 12, 4th Cross, HSR Layout, Bengaluru - 560102"),
    ("Deliver to 45 M.G. Road, Pune 411001", "45 M.G. Road, Pune 411001"),
    ("He stays at Plot 45, Sector 21, Gurugram 122001.", "Plot 45, Sector 21, Gurugram 122001"),
    ("He resides at B-204, Green Park Apartments, Andheri East, Mumbai 400069.",
     "B-204, Green Park Apartments, Andheri East, Mumbai 400069"),
    ("The parcel goes to #45, 1st Main Road, Koramangala, Bengaluru.", "#45, 1st Main Road, Koramangala, Bengaluru"),
    ("Return address\nFlat 9C, Lake View Residency\n2nd Cross, Whitefield\nBengaluru 560066\n\nThanks",
     "Flat 9C, Lake View Residency\n2nd Cross, Whitefield\nBengaluru 560066"),
    ("मेरा पता 12, गांधी मार्ग, नई दिल्ली 110001 है।", "12, गांधी मार्ग, नई दिल्ली 110001"),
    ("என் முகவரி 5, அண்ணா சாலை, சென்னை 600002.", "5, அண்ணா சாலை, சென்னை 600002"),
    ("i live at 24 mg road bangalore", "24 mg road bangalore"),
    ("My pincode is 560038.", "560038"),
    # no street/area/building keyword at all: a unit or house number anchors the chain
    ("Flat 3B, Sunrise, Indiranagar", "Flat 3B, Sunrise, Indiranagar"),
    ("Ship to Flat 3B, Sunrise, Indiranagar, Bengaluru please.", "Flat 3B, Sunrise, Indiranagar, Bengaluru"),
    ("Door No 7, Lakshmi Nilayam, Adyar, Chennai", "Door No 7, Lakshmi Nilayam, Adyar, Chennai"),
    ("H.No 4-5-67, Abids, Hyderabad 500001", "H.No 4-5-67, Abids, Hyderabad 500001"),
    ("#45, Lavelle, Bengaluru 560001", "#45, Lavelle, Bengaluru 560001"),
    ("I live at 12, Lavelle, Bengaluru", "12, Lavelle, Bengaluru"),
    ("Villa 12, Prestige Lakeside, Whitefield", "Villa 12, Prestige Lakeside, Whitefield"),
])
def test_address_formats(text, expected):
    assert expected in addresses(text)


@pytest.mark.parametrize("text", [
    "There was heavy traffic on MG Road this morning.",       # a street mentioned in passing
    "Take the Outer Ring Road to avoid traffic.",
    "Times Square was crowded.",
    "The Red Cross responded quickly.",
    "Google Drive is down again.",
    "Main Street Capital reported earnings.",
    "We took 2 road trips to Goa.",
    "Order 560038 shipped yesterday.",                         # a 6-digit number that is not a PIN
    "The invoice total is 250000 rupees.",
    "Rahul Sharma works at Infosys in Bengaluru.",             # a city alone is a LOCATION, not an address
    "The meeting is at 3 PM in Conference Room B.",
    "Call 9876543210 for help.",
    # keyword-less look-alikes: a number then comma-separated capitalised words
    "Fixed issue #45, Payments, Checkout flows",
    "PR #12, Billing, Reports updated",
    "Ranked No. 1, Chennai, Mumbai",
    "In 2019, Rahul moved to Pune",
    "Chapter 12, Python, Java",
    "Room 5, Building C",
    "Unit 3, Sales, Marketing teams met",
    "the plot 2, Raj, Meera",
    "Flat 3, then we left.",
    "Apt 2, I think.",
])
def test_not_addresses(text):
    assert addresses(text) == []


def test_address_absorbs_city_and_stops_before_prose():
    dets = ENGINE.detect("My name is Rahul Sharma, I live at 24 MG Road, Bengaluru, my email is r@example.com.",
                         DetectionContext("t")).detections
    by_type = {d.entity_type: d.text for d in dets}
    assert by_type["ADDRESS"] == "24 MG Road, Bengaluru"
    assert by_type["PERSON"] == "Rahul Sharma"            # the name before the address stays a separate entity
    assert "LOCATION" not in by_type                         # "Bengaluru" is part of the address, not separate
    assert by_type["EMAIL"] == "r@example.com"


def test_address_is_redacted_by_default_policy(container, tenant_a):
    doc = container.adapters.normalize("text", "Deliver to 45 M.G. Road, Pune 411001 tomorrow.", tenant_id=tenant_a)
    out = container.pipeline.protect(doc, container.policies.active(tenant_a)).transform.text
    assert "M.G. Road" not in out and "411001" not in out and "[ADDRESS]" in out


def test_no_trigger_means_no_tokenisation():
    # text without keywords or postal codes is rejected by the trigger scan alone
    assert AddressDetector._regions("The quarterly report shows strong growth across all teams.") == []
