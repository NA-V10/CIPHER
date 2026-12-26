"""Relationship extraction, semantic descriptors and the two retrieval views.

All extraction runs on *protected* text (tokens such as ``PERSON:p_ab12cd34``), so no
extractor ever handles raw PII. Pronouns are replaced by their coreferent token in an
internal working copy only. Descriptors come only from words explicitly present in the
document (e.g. a stated job title); nothing is inferred, and descriptors are re-scanned
for PII before use.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from cipher.core.models import Relationship

TOK = r"(?:PERSON|ORG|LOCATION|PROJECT|EMAIL|PHONE|EMPLOYEE_ID|CUSTOMER_ID|IP_ADDRESS):[a-z]+_[0-9a-f]{8,32}"
_TOKEN_RX = re.compile(TOK)
TITLE_WORDS = ("engineer", "developer", "manager", "director", "analyst", "scientist", "architect", "consultant",
               "designer", "lead", "officer", "intern", "administrator", "specialist", "researcher", "doctor",
               "nurse", "teacher", "professor", "accountant", "lawyer", "founder", "executive", "head")
_ROLE = re.compile(r"\bas\s+(?:an?|the)\s+((?:[A-Za-z][A-Za-z-]*\s){0,4}(?:" + "|".join(TITLE_WORDS) + r"))\b", re.I)
_IS_ROLE = re.compile(r"^\s*(?:is|was)\s+(?:an?|the)\s+((?:[A-Za-z][A-Za-z-]*\s){0,4}(?:" + "|".join(TITLE_WORDS) + r"))\b", re.I)

RELATION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("works_at", re.compile(rf"({TOK})\s+(?:works|worked|is working|has worked)\s+(?:at|for|with)\s+({TOK})")),
    ("works_at", re.compile(rf"({TOK})\s+(?:joined|is employed by|was hired by|is an employee of)\s+({TOK})")),
    ("located_in", re.compile(rf"({TOK})\s+(?:lives|is based|is located|resides|was born)\s+in\s+({TOK})")),
    ("reports_to", re.compile(rf"({TOK})\s+reports\s+to\s+({TOK})")),
    ("manages", re.compile(rf"({TOK})\s+(?:manages|leads)\s+({TOK})")),
    ("member_of", re.compile(rf"({TOK})\s+(?:is on|is part of|works on)\s+({TOK})")),
    ("acquired", re.compile(rf"(ORG:[a-z]+_[0-9a-f]+)\s+acquired\s+(ORG:[a-z]+_[0-9a-f]+)")),
    ("contact", re.compile(rf"({TOK})['’]s\s+(?:e-?mail|phone|mobile|number)(?:\s+(?:address|number))?\s+is\s+({TOK})")),
]
_BUILDS = re.compile(rf"({TOK})\s+(?:is building|is developing|builds|develops|built|developed|is creating|created)\s+"
                     r"((?:an?|the)\s+[^.,;\n]{3,80}?)(?=\s+(?:with|for|at|using|in)\b|[.,;\n]|$)")


@dataclass
class EntityProfile:
    entity_id: str
    entity_type: str
    descriptor: str | None = None
    relationships: list[dict] = field(default_factory=list)


def resolve_pronouns(protected: str, coref_tokens: list[tuple[int, int, str]]) -> str:
    """Substitute coreferent pronouns (protected-text offsets) with their entity tokens."""
    out, cur = [], 0
    for s, e, tok in sorted(coref_tokens):
        if s < cur:
            continue
        out.append(protected[cur:s])
        word = protected[s:e].lower()
        out.append(f"{tok}'s" if word in {"his", "her", "their", "उसका", "उसकी", "उसके", "அவருடைய"} else tok)
        cur = e
    out.append(protected[cur:])
    return "".join(out)


def extract_relationships(resolved: str) -> list[Relationship]:
    rels: list[Relationship] = []
    seen: set[tuple[str, str, str]] = set()

    def add(src: str, rel: str, tgt: str, is_ent: bool, start: int | None = None, end: int | None = None) -> None:
        key = (src, rel, tgt)
        if key not in seen:
            seen.add(key)
            rels.append(Relationship(src.split(":", 1)[1], rel, tgt.split(":", 1)[1] if is_ent else tgt, is_ent,
                                     start, end))

    for rel, rx in RELATION_PATTERNS:
        for m in rx.finditer(resolved):
            add(m.group(1), rel, m.group(2), True, m.start(), m.end())
    for m in _BUILDS.finditer(resolved):
        obj = m.group(2).strip()
        if not _TOKEN_RX.search(obj) and "[" not in obj:
            add(m.group(1), "builds", re.sub(r"^(?:an?|the)\s+", "", obj), False, m.start(), m.end())
    # roles: "<TOK> ... as a <title>" within the same sentence, or "<TOK> is a <title>"
    for sent in re.split(r"(?<=[.!?])\s+", resolved):
        toks = [t for t in _TOKEN_RX.finditer(sent) if t.group(0).startswith("PERSON:")]
        if not toks:
            continue
        subj = toks[0]
        role = _ROLE.search(sent, subj.end()) or _IS_ROLE.match(sent[subj.end():])
        if role:
            title = role.group(1).strip()
            add(subj.group(0), "role", title, False)
    return rels


def build_profiles(entity_types: dict[str, str], rels: list[Relationship], preserve: dict[str, bool],
                   is_safe) -> dict[str, EntityProfile]:
    """Semantic descriptor per entity, taken only from explicit role statements."""
    profiles = {eid: EntityProfile(eid, et) for eid, et in entity_types.items()}
    for r in rels:
        p = profiles.get(r.source_entity)
        if p is None:
            continue
        p.relationships.append({"relation": r.relation, "target": r.target, "target_is_entity": r.target_is_entity})
        if r.relation == "role" and preserve.get(r.source_entity) and p.descriptor is None and is_safe(r.target):
            p.descriptor = r.target.lower()
    return profiles


GENERIC = {"PERSON": "a person", "ORGANIZATION": "an organization", "LOCATION": "a location", "PROJECT": "a project",
           "EMAIL": "an email address", "PHONE": "a phone number", "IP_ADDRESS": "an IP address", "ADDRESS": "an address",
           "EMPLOYEE_ID": "an employee identifier", "CUSTOMER_ID": "a customer identifier",
           "MEDICAL_RECORD": "a medical record number", "VEHICLE_ID": "a vehicle identifier",
           "DEVICE_ID": "a device identifier", "ID_NUMBER": "an identifier",
           "USERNAME": "a username", "NRP": "a nationality or group"}
LABEL_TO_TYPE = {"ORG": "ORGANIZATION"}


def semantic_view(resolved: str, profiles: dict[str, EntityProfile]) -> str:
    """View A: natural language with tokens replaced by safe descriptors (no identifiers)."""

    def sub(m: re.Match[str]) -> str:
        label, eid = m.group(0).split(":", 1)
        etype = LABEL_TO_TYPE.get(label, label)
        p = profiles.get(eid)
        if p and p.descriptor:
            d = p.descriptor
            return ("an " if d[0] in "aeiou" else "a ") + d
        return GENERIC.get(etype, "an entity")

    text = _TOKEN_RX.sub(sub, resolved)
    text = re.sub(r"\[(?:REMOVED|[A-Z_]+)\]", lambda m: "" if m.group(0) == "[REMOVED]" else m.group(0), text)
    text = re.sub(r"\b(a|an) (a|an) ", r"\2 ", text)
    text = re.sub(r"[ \t]{2,}", " ", text)
    # capitalise sentence starts
    return re.sub(r"(^|[.!?]\s+)([a-z])", lambda m: m.group(1) + m.group(2).upper(), text.strip())


def entity_view(profiles: dict[str, EntityProfile], label_of) -> str:
    """View B: line-oriented entity/relationship facts for exact and graph retrieval."""
    lines: list[str] = []
    for eid, p in sorted(profiles.items()):
        head = f"{label_of(p.entity_type)}:{eid}"
        lines.append(head + (f" descriptor \"{p.descriptor}\"" if p.descriptor else ""))
        for r in p.relationships:
            tgt = r["target"]
            if r["target_is_entity"]:
                tt = profiles.get(tgt)
                tgt = f"{label_of(tt.entity_type)}:{tgt}" if tt else tgt
            else:
                tgt = f"\"{tgt}\""
            lines.append(f"{head} {r['relation']} {tgt}")
    return "\n".join(lines)
