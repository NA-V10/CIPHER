"""Audit trail. Records identifiers, decisions and keyed hashes — never raw values."""
from __future__ import annotations

import logging
from typing import Any

from cipher.observability.context import correlation_id
from cipher.storage.db import Database
from cipher.storage.orm import ReidentificationAuditLog, RetrievalAuditLog, SecurityEvent

log = logging.getLogger("cipher.audit")


class AuditLogger:
    def __init__(self, db: Database, metrics=None) -> None:
        self.db = db
        self.metrics = metrics

    def security_event(self, event_type: str, severity: str, tenant_id: str | None = None,
                       principal: str | None = None, **details: Any) -> None:
        with self.db.session() as s:
            s.add(SecurityEvent(tenant_id=tenant_id, principal=principal, event_type=event_type, severity=severity,
                                details=details, correlation_id=correlation_id()))
        log.warning("security_event", extra={"event_type": event_type, "severity": severity, "tenant_id": tenant_id})
        if self.metrics:
            self.metrics.inc("cipher_security_events_total", event_type=event_type, severity=severity)

    def retrieval(self, tenant_id: str, principal: str, query_hmac: str, entities: list[str], results: list[str],
                  filtered: int, latency_ms: float) -> None:
        with self.db.session() as s:
            s.add(RetrievalAuditLog(tenant_id=tenant_id, principal=principal, correlation_id=correlation_id(),
                                    query_hmac=query_hmac, resolved_entities=entities, result_ids=results,
                                    filtered_unauthorized=filtered, latency_ms=latency_ms))

    def reidentification(self, tenant_id: str, principal: str, entity_ids: list[str], purpose: str, decision: str,
                         reason: str, emergency: bool = False) -> None:
        with self.db.session() as s:
            s.add(ReidentificationAuditLog(tenant_id=tenant_id, principal=principal, correlation_id=correlation_id(),
                                           entity_ids=entity_ids[:100], purpose=purpose[:60], decision=decision,
                                           reason=reason[:200], emergency=emergency))
        if self.metrics:
            self.metrics.inc("cipher_reidentification_attempts_total", decision=decision)
