"""Layer 2 (built-in): rule-and-context NER for PERSON / ORGANIZATION / LOCATION /
MEDICAL / PROJECT, including Devanagari and Tamil script support.

This is the always-available local fallback. It is weaker than transformer NER (see
CIPHER-Bench) and is combined with Presidio/GLiNER when those are installed.
Evidence is additive and explicit, so every decision can be explained through
``context_signals``.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from cipher.core.models import Detection
from cipher.detection import gazetteer as gz
from cipher.detection.base import DetectionContext, make

# Latin letters incl. accented and Latin Extended-A ("Kraków", "Diyarbakır", "Gdańsk", "José", "Müller")
_UP = "A-Z\u00c0-\u00d6\u00d8-\u00de\u0100-\u017f"
_LO = "a-zA-Z\u00df-\u00f6\u00f8-\u00ff\u0100-\u017f"
_CAP_WORD = rf"[{_UP}][{_LO}]*(?:-[{_UP}]?[{_LO}]+)?"
_CAP_RUN = re.compile(
    r"(?<![\w@./])" + _CAP_WORD +
    # a middle initial ("Deanna M. Christensen") may sit between capitalised words
    r"(?:(?:[ \t](?:of|de|da|van|von|bin|&)[ \t]|[ \t](?:[A-Z]\.[ \t])?|[ \t])" + _CAP_WORD + r")*"
)
_INITIAL = re.compile(r"[A-Z]\.")
_TOKEN = re.compile(r"\S+")
_SENT_START = re.compile(r"(?:^|[.!?]\s+|\n\s*|[\"“(]\s*)$")
_PROJECT = re.compile(r"\b(?:Project\s+[A-Z][A-Za-z0-9-]+|(?:PRJ|PROJ)-\d{2,})\b")
_INDIC_TOKEN = re.compile(r"[ऀ-ॿ஀-௿]+")
_HI_ORG_CUE = r"(?:में\s+काम|कंपनी|लिमिटेड)"
_HI_ORG = re.compile(r"(\S+)\s+" + _HI_ORG_CUE)
_HI_ORG_NEXT = re.compile(r"\s+" + _HI_ORG_CUE)
_TA_ORG = re.compile(r"(\S+)\s+நிறுவன")
_CONSONANT = re.compile(r"[क-ह]")
_HI_LEXICON: tuple[dict[str, tuple[float, int]], frozenset[str]] | None = None


def _hi_lexicon() -> tuple[dict[str, tuple[float, int]], frozenset[str]]:
    """Hindi name words (share of occurrences inside a name, count) and common non-name words.
    Built by ``python -m bench.build_hi_names`` from held-in validation data; see that script."""
    global _HI_LEXICON
    if _HI_LEXICON is None:
        try:
            d = json.loads((Path(__file__).parent / "data" / "hi_person_names.json").read_text(encoding="utf-8"))
            _HI_LEXICON = ({w: (p, c) for w, (p, c) in d["names"].items()}, frozenset(d["common"]))
        except (OSError, ValueError, KeyError):
            _HI_LEXICON = ({}, frozenset())
    return _HI_LEXICON


_HI_PERSON_NEXT = frozenset({"ने", "जी"})
_HI_PERSON_VERB = re.compile(r"\s(?:रहता|रहती|रहते|काम\s+करता|काम\s+करती|काम\s+करते)(?![\u0900-\u097f])")   # \b fails after Devanagari vowel signs


def _hi_person_context(text: str, toks: list, i: int) -> bool:
    """Grammar that marks an ambiguous word as a person: "विकास ने कहा", "नाम कविता", "कविता दिल्ली में रहती हैं"."""
    nxt = toks[i + 1].group(0) if i + 1 < len(toks) else ""
    prev = toks[i - 1].group(0) if i > 0 else ""
    return nxt in _HI_PERSON_NEXT or prev == "नाम" or bool(_HI_PERSON_VERB.search(text, toks[i].end(), toks[i].end() + 40))


class _EnNames:
    """Census first names and surnames, names that are also common words, and common words
    (see ``python -m bench.build_en_names``)."""

    def __init__(self) -> None:
        try:
            d = json.loads((Path(__file__).parent / "data" / "en_names.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            d = {}
        self.first = frozenset(d.get("first", ()))
        self.surname = frozenset(d.get("surname", ()))
        self.ambiguous = frozenset(d.get("ambiguous", ()))
        ranked = d.get("common_ranked", ())
        self.common = frozenset(ranked[:d.get("common_rank_cut", 25000)])   # everyday words
        self.wide_common = frozenset(ranked)                                 # incl. rarer words


_EN: _EnNames | None = None


def _en_names() -> _EnNames:
    global _EN
    if _EN is None:
        _EN = _EnNames()
    return _EN


_PLACES: dict | None = None


def _places() -> dict:
    """GeoNames countries, states/provinces and cities >= 15,000 inhabitants: name -> (kind, population)
    (see ``python -m bench.build_locations``)."""
    global _PLACES
    if _PLACES is None:
        try:
            d = json.loads((Path(__file__).parent / "data" / "locations.json").read_text(encoding="utf-8"))
            _PLACES = {k: tuple(v) for k, v in d.get("places", {}).items()}
        except (OSError, ValueError):
            _PLACES = {}
    return _PLACES


def _place_ambiguous(low: str) -> bool:
    """"Reading", "Florence", "Victoria", "Mobile": a place name that is also an everyday word or a
    person's name needs location context."""
    en = _en_names()
    words = low.split()
    return any(w in en.common or w in en.first or w in en.surname or w in gz.FIRST_NAMES or w in gz.STOPWORDS
               for w in words) and not (len(words) > 1 and low in _places() and _places()[low][0] == "country")


#: context that introduces a place: "born in", "lives in", "the city of"
_LOC_BEFORE_STRONG = ("born in", "lives in", "living in", "lived in", "based in", "located in", "resident in",
                      "residing in", "resides in", "moved to", "travelled to", "traveled to", "city of", "town of",
                      "village of", "province of", "region of", "district of", "state of", "near", "outside",
                      "arrived in", "returned to", "detained in", "held in", "born at")

#: Form labels that introduce a person: "Name:", "**Patient:**", "Full Name -", "Bill To:", "Consignee:".
_PERSON_LABEL = re.compile(
    r"(?:^|[\s*_|>(\[])(?:(?:full|first|last|given|legal|middle|maiden|patient|customer|client|student|employee|"
    r"account|contact|member|holder|applicant|beneficiary|insured|guardian|sender|recipient|owner)\s+)?"
    r"(?:name|patient|customer|client|recipient|consignee|consignor|applicant|co-applicant|author|employee|student|"
    r"insured|policyholder|policy holder|beneficiary|account holder|cardholder|card holder|signed|signature|"
    r"signatory|contact|contact person|attn|attention|bill to|ship to|sold to|prepared by|reviewed by|approved by|"
    r"issued to|surname|guardian|spouse|witness|landlord|tenant|buyer|seller|borrower|lender|owner|driver|"
    r"physician|doctor|provider|referred by|requested by|submitted by|agent|sender|from|to|cc|parent|nominee|"
    r"claimant|patient name|holder name|traveller|traveler|passenger|employee name)"
    r"\s*\**\s*[:\-–—=]\s*\**\s*$")
#: Grammar right after a name: "Hunter Freeman, born on", "Denise Wilson, DOB:", "Gail Jennings (the "Employee")".
_PERSON_AFTER_RE = re.compile(r"^\s*(?:,|\()\s*(?:born|dob\b|d\.o\.b|date of birth|aged?\b|ssn\b|mrn\b|the\s+[\"“])", re.I)
_PLACE_HEADS = frozenset("""
falls lake lakes river valley mountain mountains park bridge hills hill island islands bay beach creek canyon
forest springs street road avenue lane square gardens garden station airport harbour harbor coast point
""".split())
_DOC_NOUNS = frozenset("""
form report request card letter agreement notice policy statement record records certificate application
summary invoice receipt information details number date plan order section review update checklist
schedule log list table sheet note notes memo contract license licence permit claim slip voucher
""".split())
_I_COMMA = re.compile(r"(?:^|[\s.*])i,\s*$")


MEDICAL_CTX = ("diagnosed", "suffers", "suffering", "treatment", "patient", "history of", "medication", "tested positive")


#: Role words that directly precede a person's name: "patient Grace Hopper", "his brother, Ahmet",
#: "the sculptor Anselm Toraine", "running back Frank Gore".
_ROLE_NOUNS = frozenset("""
patient customer client employee member tenant applicant student resident guest passenger candidate beneficiary
claimant policyholder subscriber caller visitor nurse doctor physician colleague manager supervisor contractor
driver user lawyer attorney solicitor barrister advocate prosecutor defendant plaintiff accused suspect victim
witness detainee prisoner journalist reporter interpreter brother sister son daughter father mother husband wife
widow widower uncle aunt cousin nephew niece grandson granddaughter grandfather grandmother fiancé fiancée
boyfriend girlfriend friend neighbour neighbor teammate sculptor painter artist author writer poet novelist
composer singer songwriter musician guitarist drummer vocalist actor actress director producer photographer
architect designer engineer scientist physicist chemist biologist historian philosopher economist
mathematician professor lecturer teacher priest pastor businessman businesswoman entrepreneur politician
diplomat soldier pilot footballer striker goalkeeper midfielder boxer wrestler cyclist jockey coach champion
player quarterback chairman chairwoman founder co-founder spokesman spokeswoman spokesperson
""".split())
_ROLE_BEFORE = re.compile(r"(?:^|[^\w])(?:" + "|".join(sorted(_ROLE_NOUNS)) + r"|running back),?\s+$")
#: Ranks and offices written before a name: "Judge Tomas Venkel", "Inspector Brandvik", "King Aldric".
_RANK_TITLES = frozenset("""
judge justice inspector detective sergeant constable officer captain colonel general lieutenant commander
admiral marshal president minister senator governor mayor ambassador chancellor commissioner councillor
prosecutor king queen prince princess emperor empress tsar czar sultan duke duchess archduke baron baroness
pope bishop archbishop cardinal rabbi imam sheikh professor
""".split())
#: Grammar right after a word that only people do: "Venkara was born", "Nooraki died", "X testified that".
_PERSON_AFTER_STRONG = ("was born", "died", "married", "testified", "stated that", "alleged that", "complained that",
                        "claimed that", "was arrested", "was detained", "was killed", "was sentenced", "was elected",
                        "was appointed", "graduated", "retired", "resigned", "and his wife", "and her husband",
                        "'s wife", "'s husband", "'s son", "'s daughter", "'s father", "'s mother", "'s brother",
                        "'s sister", "'s lawyer", "'s death", "'s widow", "’s wife", "’s husband", "’s son",
                        "’s daughter", "’s father", "’s mother", "’s brother", "’s sister", "’s lawyer",
                        "’s death", "’s widow")
#: Words before a name that only lead to a person: "married Teodor Kalvanic", "the son of Aldric".
_PERSON_BEFORE_KIN = ("married", "son of", "daughter of", "wife of", "husband of", "widow of", "brother of",
                      "sister of", "father of", "mother of", "child of", "children of", "parents of", "heir of")
#: Initials standing for a person ("the witness H.K. stated") and abbreviations that are not people.
_INITIALS_RE = re.compile(r"(?<![\w.])(?:[A-Z]\.){2,3}(?![\w.])")
_NOT_INITIALS = frozenset("U.S. U.K. E.U. U.N. D.C. A.D. B.C. P.M. A.M. U.S.A. U.A.E. S.A. N.V. B.V. P.O. "
                          "R.I.P. A.G. Q.C. K.C. M.P. M.D. B.A. M.A. B.S. M.S. J.D. I.D. T.V.".split())
#: Stopwords that are also given names (Census list): kept only with person context, see _stopword_name.
_NAME_STOPWORDS = frozenset({"will", "may", "april", "june", "august", "january", "september", "sunday"})
_DATE_PREP = re.compile(r"(?:^|\W)(?:in|on|since|until|till|during|through|early|late|mid|next|last|this|every|"
                        r"each)\s+$")
#: Capitalised prepositions that open a sentence ("In May Johnson joined …") are never part of a name.
_LEAD_PREPS = frozenset("in on at since during until till through after before from".split())
_LABEL_WORDS = frozenset("to from by of no id name date email phone tel mobile address dob ref".split())


def _ends_with_phrase(before: str, phrases: tuple[str, ...]) -> str | None:
    b = " " + re.sub(r"\s+", " ", before).rstrip(" ,:;\"'(“")
    for p in phrases:
        if b.endswith(" " + p):
            return p
    return None


def _starts_with_phrase(after: str, phrases: tuple[str, ...]) -> str | None:
    a = re.sub(r"\s+", " ", after)
    stripped = a.lstrip(" ,")
    for p in phrases:
        if p.startswith("'") or p.startswith("’"):
            if a.startswith(p):
                return p
        elif stripped.startswith(p + " ") or stripped == p or stripped.startswith(p + ".") or stripped.startswith(p + ","):
            return p
    return None


class RuleNERDetector:
    name = "ner_rules"

    def detect(self, text: str, ctx: DetectionContext) -> list[Detection]:
        out: list[Detection] = []
        out.extend(self._latin(text, ctx))
        out.extend(self._indic(text, ctx))
        out.extend(self._medical(text))
        for m in _PROJECT.finditer(text):
            out.append(make("PROJECT", m.start(), m.end(), text, 0.8, self.name))
        return out

    # ---- Latin script -------------------------------------------------------------
    @staticmethod
    def _stopword_name(text: str, tokens: list, run_end: int) -> bool:
        """Keep a leading stopword that is also a first name ("Will Price", "May Chen", "June Carter") when a
        surname-like word follows and the context reads as a person, not a modal verb or a month:
        mid-sentence and not after a date preposition ("in May Johnson …" stays a month), or at a
        sentence start only with person grammar around it ("Will Smith said", "Patient Will Price")."""
        if len(tokens) < 2:
            return False
        w, nxt = tokens[0][2].lower(), tokens[1][2].lower()
        en = _en_names()
        if w not in _NAME_STOPWORDS or not (nxt in en.surname or nxt not in en.wide_common) \
                or nxt in gz.STOPWORDS or nxt in gz.ORG_SUFFIXES:
            return False
        start = tokens[0][0]
        before = text[max(0, start - 40):start].lower()
        after = text[run_end:run_end + 40].lower()
        if _DATE_PREP.search(before):                      # "in May Johnson …", "on June Carter's …": a date
            return False
        if _ROLE_BEFORE.search(before) or _ends_with_phrase(before, gz.PERSON_BEFORE_STRONG) \
                or _PERSON_LABEL.search(before) or _starts_with_phrase(after, gz.PERSON_AFTER) \
                or _PERSON_AFTER_RE.match(text, run_end):
            return True
        return not (_SENT_START.search(text[max(0, start - 3):start]) or start == 0)

    @staticmethod
    def _namelike_after_rank(tokens: list) -> bool:
        en = _en_names()
        rest = [t[2].lower() for t in tokens[1:]]
        nxt = rest[0]
        if nxt in gz.STOPWORDS or rest[-1] in gz.ORG_SUFFIXES or rest[-1] in _PLACE_HEADS or rest[-1] in _DOC_NOUNS:
            return False
        if " ".join(rest) in _places() or " ".join(rest) in gz.LOCATIONS:
            return False                                  # "Captain Cook" stays, "General Santos" (a city) not
        return nxt in en.first or nxt in gz.FIRST_NAMES or nxt in en.surname or nxt not in en.wide_common

    def _initials(self, text: str) -> list[Detection]:
        """"the witness H.K. stated", "Mr A.B.": initials used in place of a name, with person context."""
        out = []
        for m in _INITIALS_RE.finditer(text):
            if m.group(0) in _NOT_INITIALS:
                continue
            before = text[max(0, m.start() - 40):m.start()].lower()
            after = text[m.end():m.end() + 40].lower()
            sig = None
            if _ends_with_phrase(before, tuple(gz.TITLES) + tuple(t + "." for t in gz.TITLES) + tuple(_RANK_TITLES)):
                sig = "title"
            elif _ROLE_BEFORE.search(before):
                sig = "role_noun"
            elif _starts_with_phrase(after, _PERSON_AFTER_STRONG):
                sig = "after:strong"
            if sig:
                out.append(self._make(text, m.start(), m.end(), "PERSON", 0.7, ["initials", sig]))
        return out

    def _latin(self, text: str, ctx: DetectionContext) -> list[Detection]:
        out: list[Detection] = self._initials(text)
        for m in _CAP_RUN.finditer(text):
            tokens = [(t.start() + m.start(), t.end() + m.start(), t.group(0)) for t in _TOKEN.finditer(m.group(0))]
            before_colon = bool(re.match(r"\s*\**\s*:", text[m.end():m.end() + 4]))
            # trim stopwords at the edges (but keep org suffixes at the end)
            # keep "Company A" / "Bank B": a generic org head noun naming a short label
            labelled = len(tokens) == 2 and len(tokens[1][2]) <= 2 and tokens[0][2].lower() in gz.ORG_SUFFIXES
            if len(tokens) > 1 and tokens[0][2].lower() in _LEAD_PREPS and tokens[1][2].lower() in _NAME_STOPWORDS:
                tokens.pop(0)                                # "In May Johnson joined": "In" opens the sentence
            while not labelled and tokens and tokens[0][2].lower().rstrip(".") in gz.STOPWORDS | gz.TITLES \
                    and not self._stopword_name(text, tokens, m.end()):
                tokens.pop(0)
            while not labelled and tokens and tokens[-1][2].lower().rstrip(".") in gz.STOPWORDS \
                    and tokens[-1][2].lower() not in gz.ORG_SUFFIXES:
                tokens.pop()
            while tokens and tokens[-1][2].lower() in {"of", "de", "da", "van", "von", "bin", "&"}:
                tokens.pop()
            # "Patient Grace Hopper": a capitalised role word at the start is context, not part of the name
            if len(tokens) > 1 and tokens[0][2].lower() in _ROLE_NOUNS:
                en = _en_names()
                nxt = tokens[1][2].lower()
                if nxt in en.first or nxt in gz.FIRST_NAMES or nxt not in en.wide_common:
                    tokens.pop(0)
            # "Judge Tomas Venkel", "King Aldric": a rank before a name is context ("General Motors",
            # "Queen Street", "President Hotel" keep theirs: an everyday word or a place follows)
            if len(tokens) > 1 and tokens[0][2].lower() in _RANK_TITLES and self._namelike_after_rank(tokens):
                tokens.pop(0)
            # "Residents of Gdańsk": everyday words before "of" are not part of the place name
            low_toks = [t[2].lower() for t in tokens]
            if "of" in low_toks[1:-1]:
                k = len(low_toks) - 1 - low_toks[::-1].index("of")
                tail = " ".join(low_toks[k + 1:])
                en = _en_names()
                if tail in _places() and all(w in en.common for w in low_toks[:k]):
                    tokens = tokens[k + 1:]
            if not tokens:
                continue
            # "Kerry Booker Ship To: …": the words right before ':' are the next field's label
            # (only label-like words go: everyday words that are not names; "… by Tharun Brightwater:" keeps both)
            if len(tokens) > 1 and before_colon:
                en = _en_names()
                for _ in range(2):
                    w = tokens[-1][2].lower()
                    if len(tokens) > 1 and (w in _LABEL_WORDS or (w in en.common and w not in en.surname
                                                                   and w not in en.first)):
                        tokens.pop()
                    else:
                        break
            start, end = tokens[0][0], tokens[-1][1]
            surface = text[start:end]
            if len(surface) < 2 or surface.lower() in ctx.allowlist:
                continue
            det = self._classify(text, start, end, surface, ctx)
            if det:
                out.append(det)
        return out

    def _classify(self, text: str, start: int, end: int, surface: str, ctx: DetectionContext) -> Detection | None:
        words = surface.split()
        low = surface.lower()
        first, last = words[0].lower(), words[-1].lower().rstrip(".")
        before = text[max(0, start - 40):start].lower()
        after = text[end:end + 40].lower()
        at_sentence_start = bool(_SENT_START.search(text[max(0, start - 3):start])) or start == 0
        signals: list[str] = []
        person = org = loc = 0.0

        known = ctx.known_entities.get(low)
        if known:
            signals.append("tenant_gazetteer")
            return self._make(text, start, end, known, 0.9, signals)

        if first in gz.FIRST_NAMES:
            # "Grace", "Will", "Mark" are also everyday words: half weight without other evidence
            person += 0.25 if first in _en_names().ambiguous else 0.55; signals.append("gazetteer:first_name")
        title = _ends_with_phrase(before, tuple(gz.TITLES) + tuple(t + "." for t in gz.TITLES))
        if not title and (rank := _ends_with_phrase(before, tuple(_RANK_TITLES))) \
                and self._namelike_after_rank([None] + [(0, 0, w) for w in words]):
            title = rank                                   # "Judge Venkel", "the inspector Brandvik"
        if title:
            person += 0.5; signals.append("title")
        if (p := _ends_with_phrase(before, gz.PERSON_BEFORE_STRONG + _PERSON_BEFORE_KIN)):
            person += 0.35; signals.append(f"before:{p}")
        elif (p := _ends_with_phrase(before, gz.PERSON_BEFORE)):
            person += 0.2; signals.append(f"before:{p}")
        strong_after = _starts_with_phrase(after, _PERSON_AFTER_STRONG)
        if strong_after and all(w.lower() in _en_names().common and w.lower() not in _en_names().first
                                and w.lower() not in _en_names().surname for w in words):
            strong_after = None                            # "The Government stated that", "Police resigned"
        if strong_after:
            # an unknown word ("Venkara was born") is a name; an everyday one ("The Government stated
            # that") gets no more than the grammar
            unknown = all(w.lower() not in _en_names().wide_common for w in words) and low not in _places()
            person += 0.6 if unknown else 0.45; signals.append(f"after:{strong_after}")
        elif (p := _starts_with_phrase(after, gz.PERSON_AFTER)):
            person += 0.25; signals.append(f"after:{p}")
        namelike = 2 <= len(words) <= 3 and last not in gz.ORG_SUFFIXES and \
            all(w.replace("-", "").replace("'", "").isalpha() for w in words)
        if namelike:
            person += 0.1
        # Census names, form labels and name grammar (English)
        en = _en_names()
        parts = [w.lower() for w in words if not _INITIAL.fullmatch(w)]
        # person grammar already found ("… wrote", "met with …") protects ordinary-looking names
        name_evidence = any(x.startswith("after:") for x in signals) or \
            _ends_with_phrase(before, gz.PERSON_BEFORE_STRONG + _PERSON_BEFORE_KIN) is not None
        # "Patient Grace Hopper", "the tenant Mark Rivers": a role word right before a two-part name whose
        # last word is a surname (or not an English word); "customer Grace Period" and "Customer Success" stay out
        # A single word counts only when it is no English word ("his wife, Selmara"; "the patient Grace").
        if _ROLE_BEFORE.search(before) and parts and low not in _places() and low not in gz.LOCATIONS and \
                ((len(parts) > 1 and (parts[-1] in en.surname or parts[-1] not in en.wide_common)) or
                 (len(parts) == 1 and (parts[0] not in en.wide_common or parts[0] in en.first))):
            person += 0.45 if len(parts) == 1 else 0.3; signals.append("role_noun")
            name_evidence = True
        if en.first and parts and last not in gz.ORG_SUFFIXES and len(parts) <= 4 and \
                all(w.replace("-", "").replace("'", "").isalpha() for w in parts):
            f = parts[0]
            f_hit = f in en.first or f in gz.FIRST_NAMES
            f_strong = f_hit and f not in en.ambiguous
            sur = parts[-1].split("-") if len(parts) > 1 else []
            l_hit = any(x in en.surname for x in sur)
            l_strong = any(x in en.surname and x not in en.ambiguous for x in sur)
            place_head = len(parts) > 1 and parts[-1] in _PLACE_HEADS        # "Victoria Falls", "Jordan River"
            if place_head:
                f_hit = l_hit = f_strong = l_strong = False
            if len(parts) > 1 and f_hit and l_hit and (f_strong or l_strong):
                person += 0.45; signals.append("census:full_name")
                name_evidence = True
            elif len(parts) > 1 and (f_strong or l_strong):
                person += 0.2; signals.append("census:partial_name")
                name_evidence = True
            if _PERSON_LABEL.search(before):
                person += 0.45; signals.append("form_label")
                name_evidence = True
            if _PERSON_AFTER_RE.match(text, end) or _I_COMMA.search(before):
                person += 0.3; signals.append("name_grammar")
                name_evidence = True
            # "Date of Birth", "Onboarding Form": capitalised ordinary words, not a name
            pieces = [x for w in parts for x in w.split("-") if x]
            in_lists = any(x in en.first or x in en.surname or x in gz.FIRST_NAMES for x in pieces)
            everyday = len(pieces) > 1 and all(x in en.common for x in pieces)          # "Grace Period"
            wordlike = not in_lists and all(x in en.wide_common for x in pieces)        # "Onboarding Form"
            if not name_evidence and not title and pieces and (everyday or wordlike):
                person -= 0.45 if everyday else 0.3; signals.append("negative:common_words")
            if not title and len(parts) > 1 and parts[-1] in _DOC_NOUNS:
                person -= 0.5; signals.append("negative:document_noun")   # "Onboarding Form", "Claim Report"

        if len(words) > 1 and (last in gz.ORG_SUFFIXES or first in gz.ORG_SUFFIXES):
            org += 0.6; signals.append("org_suffix")
        if low in gz.KNOWN_ORGS:
            org += 0.6; signals.append("gazetteer:org")
        ambiguous = low in gz.AMBIGUOUS_ORGS
        if ambiguous:
            org += 0.25; signals.append("gazetteer:ambiguous_org")
        if (p := _ends_with_phrase(before, gz.ORG_BEFORE_STRONG)):
            org += 0.45; signals.append(f"before:{p}")
        elif (p := _ends_with_phrase(before, gz.ORG_BEFORE)):
            org += 0.2; signals.append(f"before:{p}")
        if (p := _starts_with_phrase(after, gz.ORG_AFTER)):
            org += 0.35; signals.append(f"after:{p}")
        # "an apple", "ate the apple": common-noun context only counts against names that are
        # also common nouns; "the Zentrix Labs renewal" is still an organisation.
        if ambiguous and _ends_with_phrase(before, gz.NOT_ORG_CONTEXT):
            org -= 0.5; signals.append("negative:common_noun_context")

        place = None if (low in gz.LOCATIONS or low.replace(" ", "-") in gz.LOCATIONS) else _places().get(low)
        if low in gz.LOCATIONS or low.replace(" ", "-") in gz.LOCATIONS:
            loc += 0.65; signals.append("gazetteer:location")
            if org < 0.6:
                org *= 0.5  # "at Chennai" is a location, not an employer
        elif place:
            kind, pop = place
            big = kind in ("country", "admin1") or pop >= 100_000
            amb = _place_ambiguous(low)
            loc += (0.35 if big else 0.2) if amb else (0.65 if big else 0.5)
            signals.append("gazetteer:place" + (":ambiguous" if amb else ""))
            if not amb and org < 0.6:
                org *= 0.5
        if loc > 0:
            if (p := _ends_with_phrase(before, _LOC_BEFORE_STRONG)):
                loc += 0.3; signals.append(f"before:{p}")
            elif (p := _ends_with_phrase(before, gz.LOC_BEFORE)):
                loc += 0.15; signals.append(f"before:{p}")
            # "Diyarbakır, Turkey" / "Lyon (France)": a place next to a country or region
            nxt = re.match(r"\s*[,(]\s*([A-Z][\w'’-]+(?:\s+[A-Z][\w'’-]+){0,2})", text[end:end + 40])
            prv = re.search(r"([A-Z][\w'’-]+(?:\s+[A-Z][\w'’-]+){0,2})\s*,\s*$", text[max(0, start - 40):start])
            q_next = _places().get(nxt.group(1).lower()) if nxt else None
            q_prev = _places().get(prv.group(1).lower()) if prv else None
            if (q_next and q_next[0] in ("country", "admin1")) or \
                    (q_prev and (place or ("",))[0] in ("country", "admin1")):
                loc += 0.3; signals.append("near_place")   # "Lyon, France" / the "France" in it

        # Structural prior: in Latin-script text a capitalised run that is not at a sentence start
        # (or a multi-token run anywhere) is a proper noun. Unknown names get their prior from this.
        if ambiguous:
            prior = 0.0  # ambiguous gazetteer words must earn the label from context
        elif not at_sentence_start:
            prior = 0.3 if len(words) > 1 else 0.15
        else:
            prior = 0.2 if namelike else 0.0
        if prior:
            signals.append("proper_noun_prior")
            strong = {k: v for k, v in (("ORGANIZATION", org), ("LOCATION", loc)) if v >= 0.4}
            if strong:
                k = max(strong, key=strong.get)
                if k == "ORGANIZATION":
                    org += prior
                else:
                    loc += prior
            else:
                person += prior
        if at_sentence_start and not any(s.startswith(("gazetteer", "title", "org_suffix")) for s in signals) \
                and not namelike and not strong_after:
            person *= 0.8; org *= 0.8

        scores = {"PERSON": person, "ORGANIZATION": org, "LOCATION": loc}
        etype, score = max(scores.items(), key=lambda kv: kv[1])
        if score < 0.3:
            return None
        ranked = sorted(scores.values(), reverse=True)
        det = self._make(text, start, end, etype, min(score, 0.95), signals)
        det.attributes["ambiguous"] = ambiguous or (ranked[0] - ranked[1] < 0.15)
        det.attributes["alternatives"] = {k: round(v, 3) for k, v in scores.items() if v > 0 and k != etype}
        return det

    def _make(self, text: str, start: int, end: int, etype: str, score: float, signals: list[str]) -> Detection:
        d = make(etype, start, end, text, score, self.name)
        d.context_signals = list(signals)
        return d

    # ---- Devanagari / Tamil -----------------------------------------------------
    def _indic(self, text: str, ctx: DetectionContext) -> list[Detection]:
        out: list[Detection] = []
        toks = list(_INDIC_TOKEN.finditer(text))
        for i, t in enumerate(toks):
            w = t.group(0)
            prev = toks[i - 1].group(0) if i > 0 else ""
            gap = text[toks[i - 1].end():t.start()] if i > 0 else ""
            if (prev in gz.INDIC_HONORIFICS or (prev + ".") in gz.INDIC_HONORIFICS and gap.strip() in {"", "."}) \
                    and w not in gz.INDIC_STOPWORDS:
                d = make("PERSON", t.start(), t.end(), text, 0.85, self.name)
                d.context_signals = ["honorific"]
                out.append(d)
                continue
            # skip given names that are also everyday words ("विकास" development, "कविता" poem) when the
            # Hindi lexicon has seen them used mostly as ordinary words
            name = next((n for n in gz.INDIC_NAMES if w.startswith(n) and len(w) - len(n) <= 3), None)
            if name and w in _hi_lexicon()[1] and not _hi_person_context(text, toks, i):
                name = None
            if name:
                d = make("PERSON", t.start(), t.start() + len(name), text, 0.75, self.name)
                d.context_signals = ["gazetteer:indic_name"]
                out.append(d)
                continue
            if w in gz.LOCATIONS:
                d = make("LOCATION", t.start(), t.end(), text, 0.75, self.name)
                d.context_signals = ["gazetteer:location"]
                out.append(d)
        out.extend(self._hindi_names(text, toks))
        for rx in (_HI_ORG, _TA_ORG):
            for m in rx.finditer(text):
                s, e = m.span(1)
                tok = text[s:e]
                if tok.lower() in gz.STOPWORDS or tok in gz.INDIC_NAMES:
                    continue
                d = make("ORGANIZATION", s, e, text, 0.6, self.name)
                d.context_signals = ["indic_org_context"]
                out.append(d)
        return out

    def _hindi_names(self, text: str, toks: list) -> list[Detection]:
        """Runs of adjacent Hindi name words ("शाहरुख खान", "अहमद पटेल"), no honorific needed.
        A run touching a strong name word may take in one unseen neighbour (an unlisted given name or
        surname); a lone name word counts only if it is nearly always a name and seen more than once."""
        names, common = _hi_lexicon()
        if not names:
            return []

        def adjacent(a: int, b: int) -> bool:
            return text[toks[a].end():toks[b].start()].isspace()

        def unseen(k: int) -> bool:
            w = toks[k].group(0)
            if w.endswith(("।", "॥")):      # a word carrying the full stop ends the sentence, not a name
                return False
            return w not in names and w not in common and bool(_CONSONANT.search(w)) \
                and w not in gz.INDIC_HONORIFICS and w not in gz.INDIC_STOPWORDS

        out: list[Detection] = []
        i, n = 0, len(toks)
        while i < n:
            w = toks[i].group(0)
            if w not in names:
                i += 1
                continue
            j = i
            while j + 1 < n and toks[j + 1].group(0) in names and adjacent(j, j + 1):
                j += 1
            s, e = i, j
            best = max(names[toks[k].group(0)][0] for k in range(i, j + 1))
            if best >= 0.9:
                if e + 1 < n and adjacent(e, e + 1) and unseen(e + 1) \
                        and not _HI_ORG_NEXT.match(text, toks[e + 1].end()):   # "राजेश वेल्ट्रिक्स में काम": a company
                    e += 1
                if s > 0 and adjacent(s - 1, s) and unseen(s - 1):
                    s -= 1
            p, c = names[w]
            if e > s or (p >= 0.8 and c >= 2):
                d = make("PERSON", toks[s].start(), toks[e].end(), text, 0.8 if e > s else 0.7, self.name)
                d.context_signals = ["lexicon:hi_names"]
                out.append(d)
            i = j + 1
        return out

    # ---- Medical ----------------------------------------------------------------
    def _medical(self, text: str) -> list[Detection]:
        out: list[Detection] = []
        for m in re.finditer(r"[A-Za-z][A-Za-z'’-]+", text):
            w = m.group(0).lower()
            if w in gz.MEDICAL_TERMS:
                before = text[max(0, m.start() - 40):m.start()].lower()
                score = 0.85 if any(c in before for c in MEDICAL_CTX) else 0.55
                d = make("MEDICAL", m.start(), m.end(), text, score, self.name)
                d.context_signals = ["gazetteer:medical"] + (["medical_context"] if score > 0.6 else [])
                out.append(d)
        return out
