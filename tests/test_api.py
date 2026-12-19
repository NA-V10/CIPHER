"""HTTP API: authentication, authorisation, validation, schemas."""
from __future__ import annotations

import base64

import pytest

from tests.conftest import client_for, h

TEXT = "Arjun works at Veltrix Labs as a Forward Deployed Engineer. His email is arjun@example.com."
ENDPOINTS = [("post", "/api/v1/detect", {"text": "x"}), ("post", "/api/v1/transform", {"text": "x"}),
             ("post", "/api/v1/ingest", {"text": "x"}), ("post", "/api/v1/query", {"query": "x"}),
             ("post", "/api/v1/resolve", {"query": "x"}),
             ("post", "/api/v1/reidentify", {"entity_ids": ["p_00000000"], "purpose": "legal_obligation"}),
             ("get", "/api/v1/entities/p_00000000", None), ("get", "/api/v1/policies", None),
             ("post", "/api/v1/policies", {"policy": {}}), ("get", "/api/v1/metrics", None)]


@pytest.mark.parametrize("method,path,body", ENDPOINTS)
def test_authentication_required(client, method, path, body):
    r = getattr(client, method)(path, json=body) if body is not None else getattr(client, method)(path)
    assert r.status_code == 401
    r = getattr(client, method)(path, json=body, headers={"X-API-Key": "ck_wrong"}) if body is not None \
        else getattr(client, method)(path, headers={"X-API-Key": "ck_wrong"})
    assert r.status_code == 401


@pytest.mark.parametrize("role,path,body,expected", [
    ("viewer", "/api/v1/ingest", {"text": "x"}, 403),
    ("viewer", "/api/v1/transform", {"text": "x"}, 403),
    ("viewer", "/api/v1/policies", {"policy": {}}, 403),
    ("analyst", "/api/v1/reidentify", {"entity_ids": ["p_00000000"], "purpose": "legal_obligation"}, 403),
    ("admin", "/api/v1/reidentify", {"entity_ids": ["p_00000000"], "purpose": "legal_obligation"}, 403),
    ("ingestor", "/api/v1/query", {"query": "x"}, 403),
])
def test_rbac(client, role, path, body, expected):
    assert client.post(path, json=body, headers=h(role)).status_code == expected


def test_reidentify_stricter_than_detect(client):
    assert client.post("/api/v1/detect", json={"text": TEXT}, headers=h("viewer")).status_code == 200
    r = client.post("/api/v1/reidentify", json={"entity_ids": ["p_00000000"], "purpose": "legal_obligation"},
                    headers=h("officer"))
    assert r.status_code == 403 and r.json()["error"] == "feature_disabled"


def test_detect_response_schema_no_text(client):
    r = client.post("/api/v1/detect", json={"text": TEXT}, headers=h("analyst"))
    assert r.status_code == 200
    body = r.json()
    assert "arjun@example.com" not in r.text and "Veltrix Labs" not in r.text
    d = next(x for x in body["detections"] if x["entity_type"] == "EMAIL")
    assert TEXT[d["start"]:d["end"]] == "arjun@example.com"
    assert d["action"] == "stable_tokenize" and d["risk_level"] == "high" and d["detection_method"] == "regex"
    assert r.headers["x-correlation-id"]


def test_transform_endpoint(client):
    r = client.post("/api/v1/transform", json={"text": TEXT}, headers=h("analyst"))
    assert r.status_code == 200
    b = r.json()
    assert "Arjun" not in b["protected_text"] and "PERSON:p_" in b["protected_text"]
    assert b["chunks"][0]["entity_view"] and b["relationships"]
    assert any(e["semantic_descriptor"] == "forward deployed engineer" for e in b["entities"])


def test_ingest_query_flow(client):
    r = client.post("/api/v1/ingest", json={"text": TEXT, "metadata": {"title": "profile"}}, headers=h("admin"))
    assert r.status_code == 200 and r.json()["chunks"] == 1
    r = client.post("/api/v1/query", json={"query": "What is Arjun's role at Veltrix Labs?"}, headers=h("analyst"))
    assert r.status_code == 200
    b = r.json()
    assert b["results"] and "Arjun" not in r.text and "Veltrix Labs" not in r.text
    assert b["resolved_query"]["entities"] and b["authorization"]["clearance"] == 2
    assert "Forward Deployed Engineer" in b["answer"]["text"]


def test_structured_and_binary_ingest(client):
    r = client.post("/api/v1/ingest", json={"source_type": "json", "payload": {"name": "Leela Nair", "pin": "4321"}},
                    headers=h("admin"))
    assert r.status_code == 200 and r.json()["summary"]["actions"].get("remove") == 1
    r = client.post("/api/v1/ingest", json={"source_type": "docx", "payload": base64.b64encode(b"not a docx").decode(),
                                            "encoding": "base64"}, headers=h("admin"))
    assert r.status_code == 422


def test_validation_errors_do_not_echo_input(client):
    r = client.post("/api/v1/query", json={"query": "arjun@example.com", "k": 999}, headers=h("analyst"))
    assert r.status_code == 422 and "arjun@example.com" not in r.text
    r = client.post("/api/v1/reidentify", json={"entity_ids": ["Arjun Kumar"], "purpose": "x"}, headers=h("officer"))
    assert r.status_code == 422 and "Arjun" not in r.text


def test_resolve_endpoint(client):
    client.post("/api/v1/ingest", json={"text": TEXT}, headers=h("admin"))
    r = client.post("/api/v1/resolve", json={"query": "Where does Arjun work?"}, headers=h("viewer"))
    assert r.status_code == 200 and r.json()["protected_query"].startswith("Where does PERSON:p_")


def test_entities_endpoints(client):
    client.post("/api/v1/ingest", json={"text": TEXT}, headers=h("admin"))
    ents = client.get("/api/v1/entities", headers=h("viewer")).json()
    person = next(e for e in ents if e["entity_type"] == "PERSON")
    r = client.get(f"/api/v1/entities/{person['entity_id']}", headers=h("viewer"))
    assert r.status_code == 200 and r.json()["relationships"] and "Arjun" not in r.text


def test_policies_endpoints(client):
    r = client.get("/api/v1/policies", headers=h("viewer"))
    assert r.status_code == 200 and r.json()[0]["is_active"]
    r = client.post("/api/v1/policies", json={"policy_yaml": "entities:\n  API_KEY:\n    action: keep\n"}, headers=h("admin"))
    assert r.status_code == 422
    r = client.post("/api/v1/policies", json={"policy": {"name": "v2", "entities": {"ORGANIZATION": {"action": "redact"}}}},
                    headers=h("admin"))
    assert r.status_code == 200 and r.json()["version"] == 2
    assert client.post("/api/v1/policies/1/activate", headers=h("admin")).status_code == 200


def test_health_metrics_stats(client):
    r = client.get("/api/v1/health")
    assert r.status_code == 200 and r.json()["status"] == "ok"
    client.post("/api/v1/ingest", json={"text": TEXT}, headers=h("admin"))
    m = client.get("/api/v1/metrics", headers=h("admin"))
    assert m.status_code == 200 and "arjun" not in m.text.lower()
    p = client.get("/api/v1/metrics?format=prometheus", headers=h("admin"))
    assert "cipher_documents_processed_total" in p.text
    s = client.get("/api/v1/stats", headers=h("admin")).json()
    assert s["documents_processed"] == 1 and s["pii_detected"] >= 3


def test_guard_endpoint(client):
    client.post("/api/v1/ingest", json={"text": TEXT}, headers=h("admin"))
    r = client.post("/api/v1/guard/output", json={"text": "Arjun at Veltrix Labs"}, headers=h("analyst"))
    assert r.status_code == 200 and r.json()["leak_detected"] and "Arjun" not in r.json()["text"]


def test_delete_and_rotate(client):
    doc = client.post("/api/v1/ingest", json={"text": TEXT}, headers=h("admin")).json()["document_id"]
    assert client.delete(f"/api/v1/documents/{doc}", headers=h("analyst")).status_code == 403
    assert client.delete(f"/api/v1/documents/{doc}", headers=h("admin")).status_code == 200
    assert client.delete(f"/api/v1/documents/{doc}", headers=h("admin_b")).status_code == 404
    assert client.post("/api/v1/keys/rotate", json={"purpose": "vault"}, headers=h("admin")).json()["active_version"] == 2


def test_audit_endpoints(container):
    c = client_for(container)
    c.post("/api/v1/reidentify", json={"entity_ids": ["p_00000000"], "purpose": "legal_obligation"}, headers=h("officer"))
    r = c.get("/api/v1/audit/reidentification", headers=h("officer"))
    assert r.status_code == 200 and r.json()[0]["decision"] == "denied"
    assert c.get("/api/v1/audit/security-events", headers=h("viewer")).status_code == 403


def test_dashboard_served(client):
    r = client.get("/dashboard/")
    assert r.status_code in (200, 404)  # 404 only if the dashboard folder is absent


def test_dashboard_served_with_strict_csp(client):
    r = client.get("/dashboard/")
    assert r.status_code == 200
    csp = r.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "unsafe-inline" not in csp and "frame-ancestors 'none'" in csp
    assert "<script>" not in r.text  # no inline script: the CSP would block it
    assert client.get("/api/v1/health").headers.get("content-security-policy") is None  # /docs needs its CDN assets
