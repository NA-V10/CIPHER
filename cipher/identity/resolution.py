"""Entity resolution.

Two layers, kept deliberately separate:

1. **Surface tokens** — deterministic: the same normalised value of the same type in the
   same tenant always maps to the same token (``p_8f21a9c3``). Tokens are what appear in
   protected text and what queries resolve to.
2. **Identity links** — evidential: two tokens are linked only with explicit evidence
   (a name attached to an e-mail address; a short name that is an unambiguous alias of a
   full name in the same document). Shared names alone never merge identities; when
   evidence is ambiguous the mention stays unresolved.

Coreference is rule-based: a pronoun links to the most recent PERSON only if exactly one
distinct PERSON entity appears in the preceding two sentences. Gender is never inferred.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from cipher.core.models import Detection, EntityMention
from cipher.core.types import RESOLVABLE_TYPES
from cipher.identity.normalize import normalize_value
from cipher.identity.vault import TokenIndex

PRONOUNS = re.compile(
    r"\b(?:he|him|his|she|her|hers|they|them|their)\b|(?:उसका|उसकी|उसके|उसने|वह|அவர்|அவருடைய|அவள்|அவன்)",
    re.I)
IDENTIFIER_TYPES = {"EMAIL", "PHONE", "EMPLOYEE_ID", "CUSTOMER_ID", "PAN", "AADHAAR", "US_SSN", "PASSPORT"}
STRONG_ATTACH = re.compile(r"(?:email|e-mail|mail|phone|mobile|number|id|reach|contact|at|:|\()", re.I)
_SPLIT = re.compile(r"(?<=[.!?।])\s+|\n+")


@dataclass
class CorefLink:
    start: int
    end: int
    entity_id: str


@dataclass
class LinkEvidence:
    entity_a: str
    entity_b: str
    link_type: str        # has_identifier | alias
    confidence: float
    status: str           # confirmed | candidate


@dataclass
class ResolutionResult:
    mentions: list[EntityMention] = field(default_factory=list)
    links: list[LinkEvidence] = field(default_factory=list)
    coreferences: list[CorefLink] = field(default_factory=list)
    new_entities: list[tuple[str, str]] = field(default_factory=list)   # (entity_id, type)
    unresolved: int = 0


def sentences(text: str) -> list[tuple[int, int]]:
    """Sentence spans. Splits only at terminal punctuation followed by whitespace (so e-mail
    addresses and decimals do not split) or at newlines."""
    spans, start = [], 0
    for m in _SPLIT.finditer(text):
        if text[start:m.start()].strip():
            spans.append((start, m.start()))
        start = m.end()
    if text[start:].strip():
        spans.append((start, len(text)))
    return spans


class EntityResolver:
    def __init__(self, index: TokenIndex) -> None:
        self.index = index

    def resolve(self, tenant_id: str, text: str, detections: list[Detection]) -> ResolutionResult:
        res = ResolutionResult()
        tokenized = [d for d in detections if d.action == "stable_tokenize" and d.entity_type in RESOLVABLE_TYPES]
        # 1. surface tokens
        for d in tokenized:
            eid, created = self.index.get_or_create(tenant_id, d.entity_type, d.text)
            d.entity_id = eid
            if created:
                res.new_entities.append((eid, d.entity_type))
            res.mentions.append(EntityMention(eid, d.entity_type, d.start, d.end, "exact", d.confidence))
        # 2. in-document aliases (short name -> unique full name)
        self._aliases(tokenized, res)
        # 3. coreference
        sents = sentences(text)
        # (position, entity_id) of person mentions, extended with resolved pronouns so chains carry forward
        person_mentions = [(d.start, d.entity_id) for d in tokenized if d.entity_type == "PERSON"]
        for m in PRONOUNS.finditer(text):
            sidx = next((i for i, (s, e) in enumerate(sents) if s <= m.start() < e), None)
            if sidx is None:
                continue
            win_start = sents[max(0, sidx - 1)][0]
            cands = {eid for pos, eid in person_mentions if win_start <= pos < m.start()}
            cands = self._collapse_aliases(cands, res)
            if len(cands) == 1:
                eid = next(iter(cands))
                person_mentions.append((m.start(), eid))
                res.coreferences.append(CorefLink(m.start(), m.end(), eid))
                res.mentions.append(EntityMention(eid, "PERSON", m.start(), m.end(), "coreference", 0.7))
            elif len(cands) > 1:
                res.unresolved += 1
        # 4. identifier attachment
        self._attach_identifiers(text, sents, tokenized, res)
        return res

    def _aliases(self, dets: list[Detection], res: ResolutionResult) -> None:
        for etype in ("PERSON", "ORGANIZATION"):
            group = [d for d in dets if d.entity_type == etype]
            full = {d.entity_id: normalize_value(etype, d.text).split() for d in group if len(d.text.split()) > 1}
            for d in group:
                toks = normalize_value(etype, d.text).split()
                if len(toks) != 1:
                    continue
                cands = {eid for eid, parts in full.items() if toks[0] in (parts[0], parts[-1]) and eid != d.entity_id}
                if len(cands) == 1:
                    res.links.append(LinkEvidence(d.entity_id, next(iter(cands)), "alias", 0.75, "candidate"))
                elif len(cands) > 1:
                    res.unresolved += 1  # "Arjun" with "Arjun Kumar" and "Arjun Raj": leave unresolved

    @staticmethod
    def _collapse_aliases(cands: set[str], res: ResolutionResult) -> set[str]:
        alias = {l.entity_a: l.entity_b for l in res.links if l.link_type == "alias"}
        return {alias.get(c, c) for c in cands}

    def _attach_identifiers(self, text: str, sents: list[tuple[int, int]], dets: list[Detection],
                            res: ResolutionResult) -> None:
        coref_by_sent: dict[int, set[str]] = {}
        for c in res.coreferences:
            for i, (s, e) in enumerate(sents):
                if s <= c.start < e:
                    coref_by_sent.setdefault(i, set()).add(c.entity_id)
        seen: set[tuple[str, str]] = set()
        for i, (s, e) in enumerate(sents):
            in_sent = [d for d in dets if s <= d.start < e]
            people = {d.entity_id for d in in_sent if d.entity_type == "PERSON"} | coref_by_sent.get(i, set())
            people = self._collapse_aliases(people, res)
            if len(people) != 1:
                continue
            person = next(iter(people))
            for d in in_sent:
                if d.entity_type not in IDENTIFIER_TYPES or (person, d.entity_id) in seen:
                    continue
                seen.add((person, d.entity_id))
                before = text[max(s, d.start - 25):d.start]
                strong = bool(STRONG_ATTACH.search(before))
                res.links.append(LinkEvidence(person, d.entity_id, "has_identifier",
                                              0.9 if strong else 0.6, "confirmed" if strong else "candidate"))
        # Identifiers attached to the same person *within this document* belong together.
        # This is the only way identifiers join each other; a shared name across documents never does.
        per_person: dict[str, list[str]] = {}
        for l in res.links:
            if l.link_type == "has_identifier" and l.status == "confirmed":
                per_person.setdefault(l.entity_a, []).append(l.entity_b)
        for ids in per_person.values():
            ids = sorted(set(ids))
            for a, b in zip(ids, ids[1:]):
                res.links.append(LinkEvidence(a, b, "co_identifier", 0.85, "confirmed"))
