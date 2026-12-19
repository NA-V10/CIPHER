"""Policies and semantic-preserving transformation. Covers mandatory test 5."""
from __future__ import annotations

import pytest

from cipher.core.errors import ValidationFailed
from cipher.core.models import Detection
from cipher.policy.engine import parse_policy
from cipher.policy.models import DEFAULT_POLICY
from cipher.transform.engine import apply_transformations

SPEC = ("Arjun works at Veltrix Labs as a Forward Deployed Engineer. His email is arjun@example.com. "
        "He is building an AI context retrieval platform with his team.")


def protect(c, tenant, text, **kw):
    doc = c.adapters.normalize("text", text, tenant_id=tenant)
    return c.pipeline.protect(doc, c.policies.active(tenant), **kw)


# TEST 5
def test_semantic_preservation(container, tenant_a):
    r = protect(container, tenant_a, SPEC)
    p = r.transform.text
    for raw in ("Arjun", "Veltrix Labs", "arjun@example.com"):
        assert raw not in p
    for fact in ("works at", "Forward Deployed Engineer", "AI context retrieval platform"):
        assert fact in p  # non-sensitive facts survive
    person = next(d.entity_id for d in r.detections if d.entity_type == "PERSON")
    org = next(d.entity_id for d in r.detections if d.entity_type == "ORGANIZATION")
    rels = {(x.source_entity, x.relation, x.target) for x in r.relationships}
    assert (person, "works_at", org) in rels
    assert (person, "role", "Forward Deployed Engineer") in rels
    assert (person, "builds", "AI context retrieval platform") in rels  # pronoun resolved to the person
    view = r.chunks[0]
    assert f"PERSON:{person} works_at ORG:{org}" in view.entity
    assert "forward deployed engineer" in view.semantic.lower()
    assert "Arjun" not in view.semantic and person not in view.semantic  # semantic view carries no identifiers
    assert r.profiles[person].descriptor == "forward deployed engineer"


def test_descriptor_never_contains_pii(container, tenant_a):
    r = protect(container, tenant_a, "Ravi works at Zentrix Labs as a Senior Engineer.")
    for p in r.profiles.values():
        assert p.descriptor is None or ("ravi" not in p.descriptor and "zentrix" not in p.descriptor)


def test_preserve_semantics_false_drops_descriptor(container, tenant_a):
    r = protect(container, tenant_a, SPEC, sensitivity="restricted")
    person = next(d.entity_id for d in r.detections if d.entity_type == "PERSON")
    assert r.profiles[person].descriptor is None


def test_policy_actions_and_offset_map(container, tenant_a):
    text = "Aadhaar 2345 6789 0124 belongs to Asha. Born 12/03/1990. Key sk-proj-Zx8Qw2Lp9Rt5Yu1Io3Pa7Sd4 end."
    r = protect(container, tenant_a, text)
    acts = {d.entity_type: d.action for d in r.detections}
    assert acts["AADHAAR"] == "redact" and acts["DATE"] == "generalize" and acts["API_KEY"] == "remove"
    out = r.transform.text
    assert "[AADHAAR]" in out and "Born 1990." in out and "sk-proj" not in out and "[REMOVED]" in out
    # unchanged text maps exactly
    o = text.index("belongs")
    assert out[r.transform.to_protected(o):].startswith("belongs")
    o = text.index(" end.")
    assert out[r.transform.to_protected(o):] == " end."


def test_every_decision_is_recorded(container, tenant_a):
    r = protect(container, tenant_a, SPEC)
    assert all(d["rule"] for d in r.transform.decisions)
    assert {d["rule"] for d in r.transform.decisions} >= {"entities.PERSON", "entities.EMAIL"}


def test_policy_invariants():
    bad = dict(DEFAULT_POLICY)
    bad["entities"] = {**DEFAULT_POLICY["entities"], "API_KEY": {"action": "stable_tokenize"}}
    with pytest.raises(ValidationFailed):
        parse_policy(bad)
    bad["entities"] = {**DEFAULT_POLICY["entities"], "AADHAAR": {"action": "keep"}}
    with pytest.raises(ValidationFailed):
        parse_policy(bad)
    with pytest.raises(ValidationFailed):
        parse_policy({"entities": {}, "unknown_key": 1})


def test_policy_yaml_and_versioning(container, tenant_a):
    v1 = container.policies.active(tenant_a).version
    ap = container.policies.create(tenant_a, "name: strict\nentities:\n  ORGANIZATION:\n    action: redact\n", "test")
    assert ap.version == v1 + 1
    r = protect(container, tenant_a, "Asha works at Zentrix Labs.")
    assert any(d.entity_type == "ORGANIZATION" and d.action == "redact" for d in r.detections)
    container.policies.activate(tenant_a, v1)
    r = protect(container, tenant_a, "Asha works at Zentrix Labs.")
    assert any(d.entity_type == "ORGANIZATION" and d.action == "stable_tokenize" for d in r.detections)


def test_role_override(container, tenant_a):
    container.policies.create(tenant_a, {**DEFAULT_POLICY, "role_overrides": {"external": {"PERSON": {"action": "redact"}}}}, "t")
    r = protect(container, tenant_a, "Asha works at Zentrix Labs.", role="external")
    assert next(d for d in r.detections if d.entity_type == "PERSON").action == "redact"


def test_low_confidence_high_risk_still_protected(container, tenant_a):
    pol = container.policies.active(tenant_a)
    d = Detection("EMAIL", 0, 5, "a@b.c", 0.1, "regex", "high")
    assert pol.decide(d).action == "stable_tokenize"
    d2 = Detection("LOCATION", 0, 5, "Paris", 0.1, "ner_rules", "low")
    assert pol.decide(d2).action == "keep"


def test_generalizations():
    text = "See https://portal.example.com/u/8812 from 10.1.2.3 on 2021-07-04"
    dets = [Detection("URL", 4, 37, text[4:37], 0.9, "regex", "low", action="generalize"),
            Detection("IP_ADDRESS", 43, 51, text[43:51], 0.9, "regex", "medium", action="generalize"),
            Detection("DATE", 55, 65, text[55:65], 0.9, "regex", "low", action="generalize")]
    out = apply_transformations(text, dets).text
    assert out == "See [URL:example.com] from [IP 10.1.2.0/24] on 2021"
