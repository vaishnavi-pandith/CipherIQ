"""Transactional outbox event helper."""

from typing import Any
from uuid import UUID, uuid4

from sqlalchemy.orm import Session

from app.models.tables import OutboxEvent


def emit_outbox_event(
    db: Session,
    *,
    tenant_id: UUID,
    event_type: str,
    aggregate_id: UUID,
    revision: int,
    actor_id: str,
    correlation_id: str,
    payload: dict[str, Any],
    schema_version: str = "1.0",
) -> OutboxEvent:
    """Append an outbox event within the active database transaction."""
    event = OutboxEvent(
        tenant_id=tenant_id,
        event_id=uuid4(),
        schema_version=schema_version,
        event_type=event_type,
        aggregate_id=aggregate_id,
        revision=revision,
        actor_id=actor_id,
        correlation_id=correlation_id,
        payload=payload,
        publish_state="pending",
    )
    db.add(event)
    return event
