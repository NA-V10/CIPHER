"""Shared fixtures. All data in tests is fictional."""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cipher.config import Settings  # noqa: E402
from cipher.identity.keys import LocalKEK  # noqa: E402
from cipher.services.container import build_container  # noqa: E402

KEYS = {
    "admin": "ck_test_admin_key_tenant_a_000000000001",
    "analyst": "ck_test_analyst_key_tenant_a_0000000002",
    "viewer": "ck_test_viewer_key_tenant_a_00000000003",
    "officer": "ck_test_officer_key_tenant_a_0000000004",
    "ingestor": "ck_test_ingestor_key_tenant_a_000000005",
    "admin_b": "ck_test_admin_key_tenant_b_000000000006",
}


def make_settings(**over) -> Settings:
    s = Settings(environment="test", database_url="sqlite://", vault_database_url="sqlite://",
                 enable_presidio=False, enable_gliner=False,
                 bootstrap_api_keys=",".join([
                     f"{KEYS['admin']}:tenant-a:admin|ingestor", f"{KEYS['analyst']}:tenant-a:analyst",
                     f"{KEYS['viewer']}:tenant-a:viewer", f"{KEYS['officer']}:tenant-a:privacy_officer",
                     f"{KEYS['ingestor']}:tenant-a:ingestor", f"{KEYS['admin_b']}:tenant-b:admin|ingestor"]))
    for k, v in over.items():
        setattr(s, k, v)
    return s


@pytest.fixture
def container():
    return build_container(make_settings(), kek=LocalKEK(os.urandom(32)))


@pytest.fixture
def reid_container():
    return build_container(make_settings(reidentification_enabled=True), kek=LocalKEK(os.urandom(32)))


@pytest.fixture
def tenant_a(container):
    return container.create_tenant("tenant-a")


@pytest.fixture
def tenant_b(container):
    return container.create_tenant("tenant-b")


def client_for(container):
    from fastapi.testclient import TestClient
    from cipher.api.app import create_app
    return TestClient(create_app(container))


@pytest.fixture
def client(container):
    return client_for(container)


def h(role: str) -> dict:
    return {"X-API-Key": KEYS[role]}
