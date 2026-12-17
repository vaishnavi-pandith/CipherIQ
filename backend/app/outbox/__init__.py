"""Transactional outbox package."""

from app.outbox.helper import emit_outbox_event

__all__ = ["emit_outbox_event"]
