"""Street-address detection (method ``address``).

Addresses are compositional: a house/unit part, a street or locality, then area, city, state, postal
code and country, in many orders and with inconsistent punctuation ("24 MG Road, Bengaluru",
"Flat 3B, Sunrise Apartments, 12th Main, Indiranagar, Bengaluru 560038", "1600 Amphitheatre
Parkway, Mountain View, CA 94043", "221B Baker Street, London NW1 6XE", "12, गांधी मार्ग, नई दिल्ली
110001"). A single regex either misses most of these or over-matches prose, so this detector:

1. **Bails out early.** One compiled trigger regex (street/locality/building keywords and postal
   codes) is searched first; text without a trigger costs a single scan. Only windows around
   triggers are tokenised.
2. **Anchors** on a street/locality/building keyword preceded by a name ("MG Road", "M.G. Road",
   "12th Main", "Anna Salai"), a keyword followed by a number ("Sector 21"), or a postal code.
3. **Expands** left over house numbers and unit/building components ("No. 12", "#45", "Flat 3B,
   Sunrise Apartments,") and right over comma/newline-separated components that look like address
   parts (localities, landmarks, cities, states, postal codes, countries). Expansion stops at prose:
   a lowercase word, a likely person name followed by a verb, a sentence end. Every loop is bounded.
4. **Scores by evidence.** A bare street name in passing ("traffic on MG Road") stays below the
   threshold; a house number, postal code, city, or an address phrase ("I live at", "Address:",
   "ship to", "पता", "முகவரி") lifts it.

Precision/recall on a dedicated synthetic address set (positives in many formats plus look-alike
negatives) is reported by CIPHER-Bench.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from cipher.core.models import Detection
from cipher.detection.base import DetectionContext, make
from cipher.detection.gazetteer import FIRST_NAMES, INDIC_NAMES, KNOWN_ORGS, LOCATIONS, ORG_SUFFIXES, STOPWORDS

# ------------------------------------------------------------------------------ lexicons
STREET = frozenset("""
road rd street st avenue ave lane ln boulevard blvd drive dr parkway pkwy way place pl court ct terrace
highway hwy marg path salai main cross circle square sq chowk gali crescent close row walk alley expressway
bypass trail broadway mall
मार्ग रोड सड़क गली சாலை தெரு வீதி
""".split())
LOCALITY = frozenset("""
nagar layout colony extension extn sector phase stage block vihar puram halli palya pet peth bagh ganj pura
wadi gaon enclave town township village hills
नगर कॉलोनी विहार நகர் புரம் பேட்டை
""".split())
BUILDING = frozenset("""
apartments apartment apts residency residences towers tower complex heights villas villa building bldg
mansion chambers plaza society manor arcade
nilayam nilaya nivas niwas nivasam bhavan bhawan sadan sadanam kunj krupa kripa illam gruha griha
अपार्टमेंट குடியிருப்பு
""".split())
#: Keywords that come *before* their number: "Sector 21", "Phase 2", "Block C", "Stage 1".
KW_FIRST = frozenset({"sector", "phase", "block", "stage"})
#: Unit words that come before a number: "Flat 3B", "Door No. 7", "Plot 45", "Apt 4", "Suite 200".
UNIT = frozenset("""
flat apt apartment suite ste unit floor fl room rm plot house door no h.no hno shop office quarter qtr
building bldg tower wing villa studio unit lot pmb
""".split())
#: USPS Publication 28 street suffixes (plus common UK thoroughfare types) that are *not* already street
#: keywords. They anchor an address only right after "<house number> <Name>": "508 Dixon Ramp",
#: "327 Roberts Gateway", "7 Thompson Centre". On their own ("the Golf Club") they mean nothing.
NUMBERED_SUFFIX = frozenset("""
alley anex annex arcade bayou beach bend bluff bluffs bottom branch bridge brook brooks burg burgs camp
canyon cape causeway center centers centre circles cliff cliffs club common commons corner corners course
courts cove coves creek crest crossing crossroad curve dale dam divide drives estate estates extensions
fall falls ferry field fields flats ford fords forest forge forges fork forks fort freeway garden gardens
gateway glen glens green greens grove groves harbor harbors haven heights highway hill hills hollow inlet
island islands isle junction junctions keys knoll knolls lake lakes land landing light lights loaf lock
locks lodge loop manor manors meadow meadows mews mill mills mission motorway mount mountain mountains neck
orchard oval overpass park parks parkways pass passage pike pine pines plain plains plaza point points port
ports prairie radial ramp ranch rapid rapids rest ridge ridges river roads route rue run shoal shoals shore
shores skyway spring springs spur spurs squares station stravenue stream streets summit throughway trace
track trafficway tunnel turnpike underpass union unions valley valleys viaduct views village villages ville
vista walks wall ways well wells circus rise wynd croft gate grange green parade quay esplanade
""".split())
#: Unit words reliable enough to start an address with no street keyword ("Flat 3B, Sunrise, Indiranagar")
#: when capitalised. "Room", "Unit", "Office", "Block"... also name things that are not homes.
STRONG_UNIT = frozenset("flat apt apartment door house h.no hno plot villa suite ste".split())
FLOOR_WORDS = frozenset({"floor", "fl"})
LANDMARK = frozenset({"near", "opp", "opposite", "behind", "beside", "next", "nr", "off"})
#: Abbreviations whose trailing period does not end a sentence.
ABBR = frozenset("st rd ave ln blvd dr pkwy pl ct hwy no apt ste fl rm bldg nr opp sq extn qtr hno h.no".split())
CONTEXT = (
    "live at", "lives at", "living at", "live on", "lives on", "reside at", "resides at", "residing at",
    "stay at", "stays at", "staying at", "located at", "address", "addr", "ship to", "shipping to",
    "deliver to", "delivery to", "send it to", "mail it to", "office at", "office is at", "home at",
    "house at", "home address", "pincode", "pin code", "zip", "postal code", "postcode",
    "पता", "निवास", "முகவரி",
)
EXTRA_PLACES = frozenset("""
indiranagar koramangala whitefield jayanagar malleshwaram hebbal yelahanka marathahalli btm hsr
andheri bandra powai thane navi worli dadar borivali goregaon colaba juhu
gachibowli hitech madhapur kondapur kukatpally secunderabad banjara jubilee
adyar velachery tambaram mylapore anna t.nagar guindy porur
noida gurugram gurgaon ghaziabad faridabad dwarka rohini saket
lucknow kanpur nagpur indore bhopal patna surat vadodara rajkot nashik vizag visakhapatnam vijayawada
thiruvananthapuram trivandrum kozhikode mangalore mangaluru hubli belgaum salem tiruchirappalli vellore
chandigarh ludhiana amritsar dehradun shimla ranchi bhubaneswar guwahati raipur goa panaji
maharashtra karnataka telangana andhra kerala gujarat rajasthan punjab haryana bihar odisha assam
bengal uttar pradesh madhya tamil nadu
mountain view palo alto san jose francisco los angeles cupertino sunnyvale redmond austin denver
manchester birmingham leeds glasgow edinburgh
united states america kingdom states usa uk uae
""".split())
US_STATES = frozenset("""AL AK AZ AR CA CO CT DE FL GA HI ID IL IN IA KS KY LA ME MD MA MI MN MS MO MT NE NV NH NJ
NM NY NC ND OH OK OR PA RI SC SD TN TX UT VT VA WA WV WI WY DC""".split())
#: Capitalised words that are not address names.
STOP = frozenset("""
the a an this that i we you he she it they my our your his her its their is are was were and or but if when
then so not yes please hello hi dear thanks regards contact email phone call can could would should will what
who where how which from to at in on by for with of my me mine also call our
""".split())
INDIC_STOP = frozenset("का की के में है हैं मेरा मेरी पता और से को என் எனது மற்றும் உள்ள இல் ஆகும்".split())

PLACES = frozenset(w.replace("-", " ") for w in LOCATIONS) | EXTRA_PLACES
PLACE_FIRST = frozenset(p.split()[0] for p in PLACES)   # cheap pre-check before joining tokens
ALL_KW = STREET | LOCALITY | BUILDING
#: Lowercase words that may follow a city in running text ("…, Bareilly is where…", "…, Erode and…").
CITY_FOLLOWERS = frozenset("is was by and for on in at near from to with will has before after until where today tomorrow".split())
CONTEXT_RE = re.compile(
    "|".join(re.escape(c) for c in CONTEXT) +
    r"|\b(?:send|sent|ship|shipped|deliver|delivered|mail|post|courier|dispatch|forward|return)\b[\w ]{0,30}\bto\s*:?\s*$"
)

_KW_WORDS = sorted({w for w in STREET | LOCALITY | BUILDING if w.isascii()}, key=len, reverse=True)
_KW_INDIC = sorted({w for w in STREET | LOCALITY | BUILDING if not w.isascii()}, key=len, reverse=True)
_UK_POSTCODE = r"[A-Z]{1,2}\d[A-Z\d]?\s?\d[A-Z]{2}"
# Trigger scans (the only work done on text with no address in it). Keywords are matched
# case-sensitively against a lowercased copy: about 5x faster than a case-insensitive alternation.
KW_TRIGGER = re.compile(r"\b(?:" + "|".join(map(re.escape, _KW_WORDS)) + r")\b")
NUM_TRIGGER = re.compile(r"(?<!\d)\d{5,6}(?!\d)")
INDIC_TRIGGER = re.compile("|".join(map(re.escape, _KW_INDIC)))
#: keyword-less addresses start at a unit/house number ("Flat 3B, …", "#45, …") or follow an address phrase
NUMBERED_TRIGGER = re.compile(r"(?<![\w.-])\d{1,6}[a-z]?\s+(?:[a-z][\w'-]*\s+){1,3}(?:"
                              + "|".join(sorted(NUMBERED_SUFFIX, key=len, reverse=True)) + r")\b")
UNIT_TRIGGER = re.compile(r"(?:\b(?:flat|apt|apartment|door|house|h\.?\s?no|hno|plot|villa|suite|ste)\b\.?\s*(?:no\b\.?\s*)?|#\s?)\d")
CONTEXT_TRIGGER = re.compile(r"\b(?:" + "|".join(re.escape(c) for c in CONTEXT if c.isascii()) + r")\b")
_CONTEXT_INDIC = re.compile("|".join(re.escape(c) for c in CONTEXT if not c.isascii()))
TOKEN = re.compile(
    r"(?P<uk>\b" + _UK_POSTCODE + r"\b)"
    r"|(?P<initials>\b(?:[A-Za-z]\.){2,})"
    r"|(?P<num>[A-Z]{1,2}-\d{1,5}[A-Za-z]?\b|#?\d+(?:st|nd|rd|th)?[A-Za-z]?(?:[/-]\d+[A-Za-z]?)*)"
    r"|(?P<word>[A-Za-z][A-Za-z'&]*(?:[.-][A-Za-z]+)*\.?)"
    r"|(?P<indic>[\u0900-\u0963\u0966-\u097F\u0B80-\u0BFF]+)"
    r"|(?P<para>\n[ \t]*\n)"
    r"|(?P<nl>\n)"
    r"|(?P<sep>[,])"
    r"|(?P<dash>[-–—](?=\s))"
    r"|(?P<stop>[.!?;:()\[\]\"।*|+])"   # "**Price:**" / "| col |" (markdown) and "+91" end an address
)
_ORDINAL = re.compile(r"\d+(?:st|nd|rd|th)$", re.I)
_PIN = re.compile(r"[1-9]\d{5}$")
_ZIP = re.compile(r"\d{5}(?:-\d{4})?$")
_HOUSE = re.compile(r"(?:[A-Z]{1,2}-\d{1,5}[A-Za-z]?|#?\d{1,5}[A-Za-z]?(?:[/-]\d{1,5}[A-Za-z]?)*)$")

MAX_NAME = 4          # name tokens before a street keyword
MAX_COMPONENTS = 7    # components on each side
MAX_COMPONENT_TOKENS = 6
WINDOW = 160          # characters tokenised around each trigger


@dataclass(slots=True)
class Tok:
    kind: str     # uk, initials, num, word, indic, para, nl, sep, dash, stop
    start: int
    end: int
    text: str
    low: str      # lowercase, trailing period stripped

    @property
    def is_sep(self) -> bool:
        return self.kind in ("sep", "nl", "dash")

    @property
    def is_hard_stop(self) -> bool:
        return self.kind in ("para", "stop")


def _tokenise(text: str, lo: int, hi: int) -> list[Tok]:
    out: list[Tok] = []
    for m in TOKEN.finditer(text, lo, hi):
        kind = m.lastgroup or "stop"
        s, e, t = m.start(), m.end(), m.group()
        if kind == "word" and t.endswith(".") and t[:-1].lower() not in ABBR:
            # a period that is not part of an abbreviation ends the sentence
            out.append(Tok("word", s, e - 1, t[:-1], t[:-1].lower()))
            out.append(Tok("stop", e - 1, e, ".", "."))
            continue
        out.append(Tok(kind, s, e, t, t.lower().rstrip(".")))
    return out


# ------------------------------------------------------------------------------ token predicates
def _is_kw(t: Tok, kws: frozenset[str]) -> bool:
    return t.kind in ("word", "indic") and t.low in kws


def _nameish(t: Tok) -> bool:
    """A token that can be part of a street/area name."""
    if t.kind == "initials":
        return True
    if t.kind == "num":
        return bool(_ORDINAL.match(t.text))
    if t.kind == "word":
        return t.text[0].isupper() and t.low not in STOP
    if t.kind == "indic":
        return t.text not in INDIC_STOP
    return False


def _lowername(t: Tok) -> bool:
    return t.kind == "word" and t.text.islower() and t.low not in STOP and t.low not in UNIT and \
        t.low not in LANDMARK and t.low not in STREET and len(t.text) <= 12


def _place(toks: list[Tok], i: int) -> int:
    """Length of a known place name starting at ``toks[i]`` (1-3 tokens), else 0."""
    if toks[i].low not in PLACE_FIRST:
        return 0
    for n in (3, 2, 1):
        if i + n <= len(toks):
            parts = toks[i:i + n]
            if all(p.kind in ("word", "indic", "initials") for p in parts) and \
                    " ".join(p.low for p in parts) in PLACES:
                return n
    return 0


def _postal(toks: list[Tok], i: int, in_chain: bool) -> int:
    """Length of a postal code at ``toks[i]`` (PIN, US ZIP after a state code, UK postcode), else 0."""
    t = toks[i]
    if t.kind == "uk":
        return 1
    if t.kind == "num" and _PIN.match(t.text):
        return 1
    if t.kind == "word" and t.text in US_STATES and i + 1 < len(toks) and \
            toks[i + 1].kind == "num" and _ZIP.match(toks[i + 1].text):
        return 2
    if in_chain and t.kind == "num" and _ZIP.match(t.text):
        return 1
    return 0


def _unit(toks: list[Tok], i: int) -> int:
    """Length of a unit phrase at ``toks[i]``: "Flat 3B", "Door No. 7", "#45", "2nd Floor", "No 12"."""
    t = toks[i]
    if t.kind == "num" and t.text.startswith("#"):
        return 1
    if t.kind == "num" and _ORDINAL.match(t.text) and i + 1 < len(toks) and _is_kw(toks[i + 1], FLOOR_WORDS):
        return 2
    j = i
    while j < len(toks) and j - i < 3 and toks[j].kind == "word" and toks[j].low in UNIT:
        j += 1
    if j > i and j < len(toks) and toks[j].kind in ("num", "word") and \
            (toks[j].kind == "num" or (len(toks[j].text) <= 2 and toks[j].text[0].isupper())):
        return j - i + 1
    return 0


# ------------------------------------------------------------------------------ the detector
@dataclass(slots=True)
class _Evidence:
    house: bool = False
    unit: bool = False
    postal: bool = False
    place: bool = False
    localities: int = 0
    lowercase: bool = False
    components: int = 0
    keyword: str | None = None    # street/locality/building kind found anywhere in the address


class AddressDetector:
    name = "address"

    def __init__(self) -> None:
        self._last_kind: str | None = None

    def detect(self, text: str, ctx: DetectionContext) -> list[Detection]:
        regions = self._regions(text)
        out: list[Detection] = []
        for lo, hi in regions:
            out.extend(self._scan(text, _tokenise(text, lo, hi)))
        return out

    # ---- step 1: cheap trigger scan, merged windows
    @staticmethod
    def _regions(text: str) -> list[tuple[int, int]]:
        low = text.lower()
        spans = [m.span() for m in KW_TRIGGER.finditer(low)]
        spans += [m.span() for m in UNIT_TRIGGER.finditer(low)]
        spans += [m.span() for m in NUMBERED_TRIGGER.finditer(low)]
        spans += [m.span() for m in CONTEXT_TRIGGER.finditer(low)]
        spans += [m.span() for m in NUM_TRIGGER.finditer(text)]
        if not text.isascii():
            spans += [m.span() for m in INDIC_TRIGGER.finditer(text)]
            spans += [m.span() for m in _CONTEXT_INDIC.finditer(text)]
        regions: list[list[int]] = []
        for a, b in sorted(spans):
            lo, hi = max(0, a - WINDOW), min(len(text), b + WINDOW)
            if regions and lo <= regions[-1][1]:
                regions[-1][1] = max(regions[-1][1], hi)
            else:
                regions.append([lo, hi])
        # snap to whitespace so no token is cut in half
        snapped = []
        for lo, hi in regions:
            while lo > 0 and not text[lo - 1].isspace():
                lo -= 1
            while hi < len(text) and not text[hi].isspace():
                hi += 1
            snapped.append((lo, hi))
        return snapped

    # ---- steps 2-4
    def _scan(self, text: str, toks: list[Tok]) -> list[Detection]:
        out: list[Detection] = []
        i, n, floor = 0, len(toks), 0
        while i < n:
            core = self._anchor(toks, i)
            if core is None or core[0] < floor:
                i += 1
                continue
            start, end, kind = core
            ev = _Evidence(localities=1 if kind == "locality" else 0, lowercase=kind == "street_lc",
                           unit=kind == "unit", house=kind == "house",
                           keyword=kind if kind in ("street", "locality", "building") else None)
            if toks[start].kind == "num" and _HOUSE.match(toks[start].text) and not _ORDINAL.match(toks[start].text):
                ev.house = True   # the anchor itself starts with the house number ("508 Dixon Ramp")
            start = self._extend_left(toks, start, ev)
            end = self._extend_right(toks, end, ev)
            det = self._score(text, toks, start, end, kind, ev)
            if det is not None:
                out.append(det)
                floor = end + 1
                i = end + 1
            else:
                i += 1   # a rejected anchor must not hide a later one inside its span
        return out

    def _anchor(self, toks: list[Tok], i: int) -> tuple[int, int, str] | None:
        """Return (first, last, kind) token indices of an anchor *ending or starting* at ``toks[i]``."""
        t = toks[i]
        if t.kind in ("word", "indic") and t.low in ALL_KW:
            kind = "street" if t.low in STREET else "locality" if t.low in LOCALITY else \
                "building" if t.low in BUILDING else None
            if kind:
                # keyword before its number: "Sector 21", "Block C"
                if t.low in KW_FIRST and i + 1 < len(toks) and (toks[i + 1].kind == "num" or
                                                               (toks[i + 1].kind == "word" and len(toks[i + 1].text) == 1)):
                    return i, i + 1, kind
                j = i
                while j - 1 >= 0 and i - (j - 1) <= MAX_NAME and _nameish(toks[j - 1]):
                    j -= 1
                if j == i and kind == "street" and t.kind == "word":
                    # all-lowercase input ("24 mg road"): only with a house number right before the name;
                    # scoring additionally requires an address phrase
                    k = i
                    while k - 1 >= 0 and i - (k - 1) <= 3 and _lowername(toks[k - 1]):
                        k -= 1
                    if k < i and k - 1 >= 0 and toks[k - 1].kind == "num" and _HOUSE.match(toks[k - 1].text):
                        return k, i, "street_lc"
                if j < i:
                    last = i
                    # absorb compound keywords and a road number: "Main Road", "Cross Road", "Road No. 12"
                    while last + 1 < len(toks) and _is_kw(toks[last + 1], STREET):
                        last += 1
                    if last + 2 < len(toks) and toks[last + 1].low == "no" and toks[last + 2].kind == "num":
                        last += 2
                    return j, last, kind
        if t.kind == "word" and t.low in NUMBERED_SUFFIX and t.low not in ALL_KW:
            # "<house number> <Name> [<Name>] <suffix>": "508 Dixon Ramp", "4 Suzanne track"
            j = i
            while j - 1 >= 0 and i - (j - 1) <= 3 and toks[j - 1].kind == "word" and toks[j - 1].text[0].isupper() \
                    and toks[j - 1].low not in STOP:
                j -= 1
            nxt = toks[i + 1] if i + 1 < len(toks) else None
            continues = nxt is not None and nxt.kind == "word" and nxt.text[0].islower() and \
                nxt.low not in STOP and nxt.low not in CITY_FOLLOWERS   # "3 Golf Club members": a noun phrase
            if j < i and j - 1 >= 0 and toks[j - 1].kind == "num" and _HOUSE.match(toks[j - 1].text) \
                    and not _ORDINAL.match(toks[j - 1].text) and not continues:
                return j - 1, i, "street"
        if t.kind in ("num", "uk", "word"):
            p = _postal(toks, i, in_chain=False)
            if p and i > 0 and toks[i - 1].text == "+" and toks[i - 1].end == t.start:
                p = 0     # "+917854…" is a phone number, not a PIN code
            if p:
                return i, i + p - 1, "postal"
        # keyword-less addresses: a unit or house number followed by a comma/newline component
        u = _unit(toks, i)
        if u and i + u < len(toks) and toks[i + u].kind in ("sep", "nl"):
            strong = t.kind == "word" and t.low in STRONG_UNIT and t.text[0].isupper()
            return i, i + u - 1, "unit" if strong else "house"
        if t.kind == "num" and _HOUSE.match(t.text) and not _ORDINAL.match(t.text) and \
                i + 1 < len(toks) and toks[i + 1].kind in ("sep", "nl") and \
                (i == 0 or toks[i - 1].kind not in ("num", "initials") and
                 not (toks[i - 1].kind == "word" and toks[i - 1].text[0].isupper())):
            return i, i, "house"
        return None

    def _anchor_from(self, toks: list[Tok], i: int) -> int | None:
        """If a street/locality/building phrase *starts* at ``toks[i]``, return its last index."""
        if not _nameish(toks[i]) and not _is_kw(toks[i], KW_FIRST):
            return None
        for k in range(i, min(len(toks), i + MAX_NAME + 1)):
            if toks[k].kind in ("word", "indic") and toks[k].low in ALL_KW:
                a = self._anchor(toks, k)
                if a and a[0] <= i and a[2] in ("street", "locality", "building"):
                    self._last_kind = a[2]
                    return a[1]
            if not _nameish(toks[k]):
                break
        return None

    def _extend_left(self, toks: list[Tok], start: int, ev: _Evidence) -> int:
        j = start - 1
        # house number directly before the name ("24 MG Road"), possibly with a comma ("12, Gandhi Marg")
        k = j - 1 if j >= 0 and toks[j].kind == "sep" else j
        if k >= 0 and toks[k].kind == "num" and _HOUSE.match(toks[k].text) and not _ORDINAL.match(toks[k].text):
            ev.house = True
            start, j = k, k - 1
            # "No. 12", "Door No 12", "H.No 4", "Plot 45"
            while j >= 0 and toks[j].kind == "word" and toks[j].low in UNIT:
                start, j = j, j - 1
        # earlier comma/newline-separated components: units, buildings, house numbers
        for _ in range(MAX_COMPONENTS):
            if j < 0 or toks[j].kind not in ("sep", "nl"):
                break
            comp_end = j - 1
            comp_start = comp_end
            while comp_start - 1 >= 0 and not toks[comp_start - 1].is_sep and not toks[comp_start - 1].is_hard_stop \
                    and comp_end - comp_start < MAX_COMPONENT_TOKENS:
                comp_start -= 1
            if comp_end < 0:
                break
            s = self._left_component(toks, comp_start, comp_end, ev)
            if s is None:
                break
            start, j = s, s - 1
            if s > comp_start:   # the component began with prose ("I live at Flat 3B"): stop here
                break
        return start

    def _left_component(self, toks: list[Tok], a: int, b: int, ev: _Evidence) -> int | None:
        """Return where the address part of this component starts, or None. Only unit, house-number,
        building and locality parts are accepted, so names and prose stay out of the address."""
        for s in range(a, b + 1):
            u = _unit(toks, s)
            if u and s + u - 1 == b:
                ev.unit = True
                return s
            if s == b and toks[s].kind == "num" and _HOUSE.match(toks[s].text) and not _ORDINAL.match(toks[s].text):
                ev.house = True
                return s
            if s < b and _is_kw(toks[b], BUILDING | LOCALITY) and all(_nameish(x) for x in toks[s:b]):
                ev.unit = ev.unit or _is_kw(toks[b], BUILDING)
                return s
        return None

    def _extend_right(self, toks: list[Tok], end: int, ev: _Evidence) -> int:
        n = len(toks)
        j = end + 1
        for _ in range(MAX_COMPONENTS):
            # a component may follow directly ("Bengaluru 560038", "London NW1 6XE") or after a separator
            k = j
            while k < n and toks[k].is_sep:
                k += 1
            if k >= n or toks[k].is_hard_stop:
                break
            took = self._right_component(toks, k, ev, after_sep=k > j, first=j == end + 1 and _ == 0)
            if not took:
                break
            ev.components += 1
            end, j = took, took + 1
        return end

    def _right_component(self, toks: list[Tok], k: int, ev: _Evidence, after_sep: bool, first: bool = False) -> int | None:
        """Consume one address component starting at ``toks[k]``; return its last index or None."""
        n = len(toks)
        i, last, accepted = k, None, False
        while i < n and i - k < MAX_COMPONENT_TOKENS and not toks[i].is_sep and not toks[i].is_hard_stop:
            p = _postal(toks, i, in_chain=True)
            if p:
                ev.postal = True
                last, i, accepted = i + p - 1, i + p, True
                continue
            pl = _place(toks, i)
            if pl:
                ev.place = True
                last, i, accepted = i + pl - 1, i + pl, True
                continue
            u = _unit(toks, i)
            if u:
                ev.unit = True
                last, i, accepted = i + u - 1, i + u, True
                continue
            anchor = self._anchor_from(toks, i)
            if anchor is not None:
                ev.localities += 1
                ev.keyword = ev.keyword or self._last_kind
                last, i, accepted = anchor, anchor + 1, True
                continue
            if toks[i].kind == "word" and toks[i].low in LANDMARK and after_sep and i == k:
                # "near Sony Signal", "opp. City Mall"
                j = i + 1
                while j < n and j - i <= 4 and _nameish(toks[j]):
                    j += 1
                if j > i + 1:
                    last, i, accepted = j - 1, j, True
                    continue
                return None
            if after_sep and _nameish(toks[i]):
                # an unknown area name ("Indiranagar", "Mountain View"): only when the component ends
                # cleanly and does not look like a person (first name followed by more text)
                j = i
                while j < n and j - i < 3 and _nameish(toks[j]) and not _postal(toks, j, True):
                    j += 1
                label_cut = j - i > 1 and j < n and toks[j].text == ":"
                if label_cut:
                    j = i + 1   # "Maxwellfort Package Count:": the words before ':' are the next field's label
                ends_clean = label_cut or j >= n or toks[j].is_sep or toks[j].is_hard_stop or \
                    bool(_postal(toks, j, True))
                # the city right after the street may be followed by prose: "…Marg, Bareilly is where…"
                city_then_prose = j - i <= 2 and j < n and toks[j].kind == "word" and \
                    toks[j].low in CITY_FOLLOWERS
                looks_person = toks[i].low in FIRST_NAMES or toks[i].text in INDIC_NAMES or toks[i].low in STOPWORDS \
                    or toks[i].low in KNOWN_ORGS or any(toks[x].low.rstrip(".") in ORG_SUFFIXES for x in range(i, j))
                if (ends_clean or city_then_prose) and not looks_person:
                    ev.localities += 1
                    last, i, accepted = j - 1, j, True
                    if city_then_prose or label_cut:
                        break
                    continue
            if after_sep and ev.lowercase and i == k and _lowername(toks[i]) and toks[i].low not in CITY_FOLLOWERS:
                # lowercase input: an unknown lowercase city after a comma ("…road, bareilly")
                j = i + 1
                if j >= n or toks[j].is_sep or toks[j].is_hard_stop or toks[j].low in CITY_FOLLOWERS:
                    last, i, accepted = i, j, True
                    ev.localities += 1
                    break
            break
        return last if accepted else None

    def _score(self, text: str, toks: list[Tok], a: int, b: int, kind: str, ev: _Evidence) -> Detection | None:
        start, end = toks[a].start, toks[b].end
        base = {"street": 0.35, "street_lc": 0.35, "locality": 0.30, "building": 0.30, "postal": 0.30,
                "unit": 0.30, "house": 0.20}
        raw = max(base[kind], base[ev.keyword] if ev.keyword else 0.0)
        signals: list[str] = []
        if ev.house or ev.unit:
            raw += 0.25
            signals.append("house_or_unit")
        if ev.postal:
            raw += 0.20
            signals.append("postal_code")
        if ev.place:
            raw += 0.10
            signals.append("city_or_region")
        if ev.localities > 1:
            raw += min(0.10, 0.05 * (ev.localities - 1))
            signals.append("locality")
        before = text[max(0, start - 48):start].lower()
        m = CONTEXT_RE.search(before)
        hits = [m.group().strip()] if m else []
        if hits:
            raw += 0.25
            signals.append(f"keyword:{hits[0]}")
        if kind == "postal" and not hits and not (ev.house or ev.unit or ev.localities or ev.place):
            return None  # a lone number is not an address
        if kind == "street_lc" and not hits:
            return None  # lowercase prose needs an explicit address phrase
        if kind in ("unit", "house") and not ev.keyword:
            # no street/area/building keyword anywhere: demand corroboration
            if kind == "house" and not (ev.postal or hits):
                return None   # "#45, Payments" / "Chapter 12, Python": too common in prose
            if kind == "unit" and not (ev.postal or ev.place or hits or ev.components >= 2):
                return None   # "Flat 3B, Sunrise" alone is too thin
        d = make("ADDRESS", start, end, text, round(min(raw, 0.98), 3), self.name)
        d.context_signals = signals
        return d
