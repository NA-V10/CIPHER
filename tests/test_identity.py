"""Tokenisation, vault and entity resolution. Covers mandatory tests 1, 2, 3."""
from __future__ import annotations

import time

import pytest
from sqlalchemy import select

from cipher.core.errors import AccessDenied, KeyManagementError
from cipher.identity.vault import Grant
from cipher.storage.orm import EncryptionKeyVersion, ProtectedEntityMapping


def protect(c, tenant, text):
    doc = c.adapters.normalize("text", text, tenant_id=tenant)
    return c.pipeline.protect(doc, c.policies.active(tenant))


def ids_of(r, etype):
    return [d.entity_id for d in r.detections if d.entity_type == etype]


# TEST 1
def test_repeated_person_same_entity(container, tenant_a):
    r = protect(container, tenant_a, "Arjun works at Company A. Arjun is building an AI system.")
    persons = ids_of(r, "PERSON")
    assert len(persons) == 2 and persons[0] == persons[1] and persons[0].startswith("p_")
    assert r.transform.text.count(f"PERSON:{persons[0]}") == 2


# TEST 2
def test_email_consistency(container, tenant_a):
    r = protect(container, tenant_a, "Contact arjun@example.com. His email is arjun@example.com.")
    emails = ids_of(r, "EMAIL")
    assert len(emails) == 2 and emails[0] == emails[1]
    # and across documents in the same tenant, with case/whitespace variants
    r2 = protect(container, tenant_a, "Write to ARJUN@Example.com please.")
    assert ids_of(r2, "EMAIL") == [emails[0]]


# TEST 3
def test_cross_tenant_isolation(container, tenant_a, tenant_b):
    ra = protect(container, tenant_a, "Contact arjun@example.com today.")
    rb = protect(container, tenant_b, "Contact arjun@example.com today.")
    ea, eb = ids_of(ra, "EMAIL")[0], ids_of(rb, "EMAIL")[0]
    assert ea != eb
    with container.vault_db.session() as s:
        rows = s.scalars(select(ProtectedEntityMapping)).all()
        ha = {r.lookup_hash for r in rows if r.tenant_id == tenant_a}
        hb = {r.lookup_hash for r in rows if r.tenant_id == tenant_b}
    assert not ha & hb  # no shared lookup hashes -> no correlation through the vault either
    # tenant B's token index cannot resolve tenant A's value to tenant A's token
    assert container.vault.token_index().resolve(tenant_b, "EMAIL", "arjun@example.com") == eb


def test_phone_normalisation(container, tenant_a):
    r = protect(container, tenant_a, "Call +91 98765 43210 or 098765-43210 or 9876543210.")
    phones = ids_of(r, "PHONE")
    assert len(phones) == 3 and len(set(phones)) == 1


def test_vault_stores_only_ciphertext(container, tenant_a):
    protect(container, tenant_a, "Leela Nair can be reached at leela.nair@example.net.")
    with container.vault_db.session() as s:
        for row in s.scalars(select(ProtectedEntityMapping)).all():
            assert b"leela" not in row.ciphertext.lower() and b"nair" not in row.ciphertext.lower()
            assert "leela" not in row.lookup_hash
        for k in s.scalars(select(EncryptionKeyVersion)).all():
            assert len(k.wrapped_key) == 12 + 32 + 16  # nonce + DEK + GCM tag: wrapped, never raw


def test_tamper_detection(container, tenant_a):
    protect(container, tenant_a, "Write to tamper@example.com.")
    eid = container.vault.token_index().resolve(tenant_a, "EMAIL", "tamper@example.com")
    with container.vault_db.session() as s:
        row = s.scalar(select(ProtectedEntityMapping).where(ProtectedEntityMapping.entity_id == eid))
        row.ciphertext = bytes([row.ciphertext[0] ^ 1]) + row.ciphertext[1:]
    issuer = container.reid._issuer
    with pytest.raises(KeyManagementError):
        container.vault.reveal(issuer.issue(tenant_a, "test", "x", [eid]), [eid])


def test_key_rotation_keeps_entity_ids(container, tenant_a):
    r1 = protect(container, tenant_a, "Asha Rao emailed asha@example.org.")
    before = {d.entity_type: d.entity_id for d in r1.detections}
    container.vault.rotate_tokenization_key(tenant_a)
    container.vault.rotate_vault_key(tenant_a)
    r2 = protect(container, tenant_a, "Asha Rao emailed asha@example.org.")
    assert {d.entity_type: d.entity_id for d in r2.detections} == before
    issuer = container.reid._issuer
    eid = before["EMAIL"]
    assert container.vault.reveal(issuer.issue(tenant_a, "t", "p", [eid]), [eid]) == {eid: "asha@example.org"}


def test_forged_and_expired_grants_rejected(container, tenant_a):
    protect(container, tenant_a, "Mail forge@example.com.")
    eid = container.vault.token_index().resolve(tenant_a, "EMAIL", "forge@example.com")
    with pytest.raises(AccessDenied):
        container.vault.reveal(Grant(tenant_a, "attacker", "x", (eid,), time.time() + 60, "00" * 32), [eid])
    issuer = container.reid._issuer
    expired = issuer.issue(tenant_a, "t", "p", [eid], ttl_s=-1)
    with pytest.raises(AccessDenied):
        container.vault.reveal(expired, [eid])
    other = issuer.issue(tenant_a, "t", "p", ["e_00000000"])
    with pytest.raises(AccessDenied):
        container.vault.reveal(other, [eid])  # grant does not cover this entity


def test_grant_issuer_single_use(container):
    with pytest.raises(AccessDenied):
        container.vault.take_grant_issuer()


def test_cross_tenant_grant_cannot_read_other_tenant(container, tenant_a, tenant_b):
    protect(container, tenant_a, "Mail isolate@example.com.")
    eid = container.vault.token_index().resolve(tenant_a, "EMAIL", "isolate@example.com")
    g = container.reid._issuer.issue(tenant_b, "t", "p", [eid])
    assert container.vault.reveal(g, [eid]) == {}


def test_same_name_different_people_not_merged(container, tenant_a):
    container.ingestion.ingest(tenant_a, "text", "Arjun Kumar's email is nk1@example.com.")
    container.ingestion.ingest(tenant_a, "text", "Arjun Kumar's email is nk2@example.com.")
    from cipher.storage.orm import EntityRegistry
    with container.db.session() as s:
        emails = s.scalars(select(EntityRegistry).where(EntityRegistry.entity_type == "EMAIL")).all()
        name = s.scalar(select(EntityRegistry).where(EntityRegistry.entity_type == "PERSON"))
    # Same surface name -> same surface token (stable tokenisation) ...
    assert name.mention_count == 2
    # ... but the two identities are NOT merged through it, and the shared name stays unresolved.
    assert len(emails) == 2 and emails[0].identity_id != emails[1].identity_id
    assert name.identity_id is None


def test_ambiguous_short_name_left_unresolved(container, tenant_a):
    r = protect(container, tenant_a, "Arjun Kumar and Arjun Raj met. Arjun spoke first.")
    assert r.resolution.unresolved >= 1
    assert not [l for l in r.resolution.links if l.link_type == "alias"]


def test_unique_alias_linked(container, tenant_a):
    r = protect(container, tenant_a, "Arjun Kumar joined Veltrix Labs. Arjun leads the platform team.")
    aliases = [l for l in r.resolution.links if l.link_type == "alias"]
    assert len(aliases) == 1 and aliases[0].status == "candidate"


def test_coreference_attaches_identifier(container, tenant_a):
    r = protect(container, tenant_a, "Asha Rao joined Zentrix Labs. Her email is asha.r@example.com.")
    person = ids_of(r, "PERSON")[0]
    email = ids_of(r, "EMAIL")[0]
    assert any(l.entity_a == person and l.entity_b == email and l.status == "confirmed" for l in r.resolution.links)


def test_coreference_ambiguous_two_people(container, tenant_a):
    r = protect(container, tenant_a, "Asha Rao met Ravi Kumar. He presented the roadmap.")
    assert not r.resolution.coreferences and r.resolution.unresolved >= 1


def test_identity_cluster_via_shared_identifier(container, tenant_a):
    from cipher.storage.orm import EntityRegistry
    container.ingestion.ingest(tenant_a, "text", "Arjun Kumar's email is arjun@example.com.")
    container.ingestion.ingest(tenant_a, "text", "N. Kumar can be reached by email at arjun@example.com.")
    with container.db.session() as s:
        email = s.scalar(select(EntityRegistry).where(EntityRegistry.entity_type == "EMAIL"))
        persons = s.scalars(select(EntityRegistry).where(EntityRegistry.entity_type == "PERSON")).all()
        linked = [p for p in persons if p.identity_id and p.identity_id == email.identity_id]
        assert linked  # name tokens joined to the identity through the shared e-mail only
