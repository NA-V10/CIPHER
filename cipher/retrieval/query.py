"""Query-aware PII resolution.

A user may ask "What is Arjun's role at Veltrix Labs?" while the index only holds
``PERSON:p_…`` and ``ORG:o_…``. The resolver:

1. detects sensitive entities in the query with the same engine and tenant policy;
2. looks each one up in the tenant's token index (**lookup only** — a query never
   creates vault entries, so it cannot be used to plant identities);
3. rewrites the query into a protected form and a semantic form;
4. expands entities through identity links (aliases, shared identifiers).

Unresolvable entities become typed placeholders; secrets in queries are removed.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from sqlalchemy import or_, select

from cipher.core.types import RESOLVABLE_TYPES, token_label
from cipher.detection.base import DetectionContext
from cipher.detection.ensemble import DetectionEngine
from cipher.identity.vault import TokenIndex
from cipher.policy.engine import ActivePolicy
from cipher.storage.db import Database
from cipher.storage.orm import EntityRegistry, IdentityLink
from cipher.transform.engine import apply_transformations
from cipher.transform.semantics import EntityProfile, semantic_view

EXPANSION_WEIGHTS = {"exact": 1.0, "identity": 0.8, "alias": 0.6}

#: Query predicate cues -> relation names used in the entity view (View B).
RELATION_CUES: dict[str, tuple[str, ...]] = {
    "reports_to": ("report to", "reports to", "reporting to", "manager of", "boss of"),
    "works_at": ("work at", "works at", "work for", "works for", "employer", "employed", "company does"),
    "role": ("role", "title", "position", "job", "designation"),
    "builds": ("building", "build", "builds", "developing", "working on", "creating"),
    "located_in": ("live", "lives", "based", "located", "reside"),
    "contact": ("email", "e-mail", "phone", "contact", "reach"),
    "manages": ("manages", "leads", "manage"),
}


def query_relations(text: str) -> list[str]:
    low = " " + text.lower() + " "
    return [rel for rel, cues in RELATION_CUES.items() if any(f" {c}" in low for c in cues)]


# Queries are short and lack the context ("works at", "Mr.") that lifts names in documents, so
# they are screened at a lower threshold: a false positive only generalises one word of the
# question, while a miss would carry a raw name into the semantic query and the context.
QUERY_DETECTION_THRESHOLD = 0.35


@dataclass
class ResolvedQuery:
    protected: str
    semantic: str
    entities: dict[str, str] = field(default_factory=dict)            # entity_id -> type (directly mentioned)
    weighted_entities: dict[str, float] = field(default_factory=dict)  # including expansions
    unresolved_types: list[str] = field(default_factory=list)
    detections: int = 0
    relations: list[str] = field(default_factory=list)              # predicates the query asks about

    def public(self) -> dict:
        return {"protected_query": self.protected, "semantic_query": self.semantic,
                "entities": [{"entity_id": k, "entity_type": v} for k, v in self.entities.items()],
                "expanded_entities": self.weighted_entities, "unresolved_types": self.unresolved_types,
                "relations": self.relations}


class QueryResolver:
    def __init__(self, engine: DetectionEngine, index: TokenIndex, db: Database) -> None:
        self.engine, self.index, self.db = engine, index, db

    def resolve(self, tenant_id: str, query: str, policy: ActivePolicy,
                conversation_history: list[str] | None = None) -> ResolvedQuery:
        ctx = DetectionContext(tenant_id=tenant_id, conversation_history=conversation_history or [],
                               allowlist=frozenset(a.lower() for a in policy.document.allowlist),
                               threshold=QUERY_DETECTION_THRESHOLD)
        dets = self.engine.detect(query, ctx, policy.custom_recognizers()).detections
        policy.apply(dets, min_confidence=QUERY_DETECTION_THRESHOLD)
        entities: dict[str, str] = {}
        unresolved: list[str] = []
        for d in dets:
            if d.action == "stable_tokenize" and d.entity_type in RESOLVABLE_TYPES:
                eid = self.index.resolve(tenant_id, d.entity_type, d.text)
                if eid:
                    d.entity_id = eid
                    entities[eid] = d.entity_type
                else:
                    unresolved.append(d.entity_type)
        protected = apply_transformations(query, dets).text
        weighted = {e: EXPANSION_WEIGHTS["exact"] for e in entities}
        profiles: dict[str, EntityProfile] = {}
        if entities:
            weighted.update(self._expand(tenant_id, set(entities)))
            with self.db.session() as s:
                for row in s.scalars(select(EntityRegistry).where(EntityRegistry.tenant_id == tenant_id,
                                                                  EntityRegistry.entity_id.in_(list(entities)))).all():
                    profiles[row.entity_id] = EntityProfile(row.entity_id, row.entity_type, row.semantic_descriptor)
        for eid, et in entities.items():
            profiles.setdefault(eid, EntityProfile(eid, et))
        # The semantic query carries the *intent* with generic type phrases ("who does a person report
        # to?"). Substituting entity descriptors here would turn a question about one person into a
        # question about a class ("a security architect") and swamp dense retrieval; *which* entity is
        # meant is carried by the entity signal instead. Descriptors stay available in ``profiles``.
        generic = semantic_view(protected, {e: EntityProfile(e, p.entity_type) for e, p in profiles.items()})
        return ResolvedQuery(protected, generic, entities, weighted, unresolved, len(dets), query_relations(query))

    def _expand(self, tenant_id: str, seeds: set[str]) -> dict[str, float]:
        out: dict[str, float] = {}
        with self.db.session() as s:
            links = s.scalars(select(IdentityLink).where(
                IdentityLink.tenant_id == tenant_id,
                or_(IdentityLink.entity_a.in_(list(seeds)), IdentityLink.entity_b.in_(list(seeds))))).all()
            for l in links:
                other = l.entity_b if l.entity_a in seeds else l.entity_a
                if other in seeds:
                    continue
                w = EXPANSION_WEIGHTS["alias" if l.link_type == "alias" else "identity"]
                if l.status != "confirmed":
                    w *= 0.75
                out[other] = max(out.get(other, 0.0), w)
            # identity clusters: every token in the same confirmed identity
            idents = [r for r in s.scalars(select(EntityRegistry.identity_id).where(
                EntityRegistry.tenant_id == tenant_id, EntityRegistry.entity_id.in_(list(seeds)))).all() if r]
            if idents:
                for row in s.scalars(select(EntityRegistry).where(EntityRegistry.tenant_id == tenant_id,
                                                                  EntityRegistry.identity_id.in_(idents))).all():
                    if row.entity_id not in seeds:
                        out[row.entity_id] = max(out.get(row.entity_id, 0.0), EXPANSION_WEIGHTS["identity"])
        return out


def token_string(entity_type: str, entity_id: str) -> str:
    return f"{token_label(entity_type)}:{entity_id}"
