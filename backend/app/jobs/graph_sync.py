"""Transactional outbox -> Neo4j graph projection sync tasks (Dev 2)."""

from __future__ import annotations

import argparse
import logging
import time

from sqlalchemy.orm import Session

from app.core.database import get_session_factory
from app.graph_projector.projector import (
    GraphProjector,
    ProjectionStats,
    compute_outbox_lag_seconds,
)
from app.integrations.neo4j_client import get_neo4j_client
from app.knowledge.store import GraphStore, Neo4jGraphStore
from app.models.tables import OutboxEvent

logger = logging.getLogger(__name__)


def sync_pending_outbox(
    db: Session,
    *,
    store: GraphStore | None = None,
    batch_size: int = 100,
) -> ProjectionStats:
    """Project up to batch_size pending OutboxEvent rows idempotently into the graph."""
    pending = (
        db.query(OutboxEvent)
        .filter(OutboxEvent.publish_state == "pending")
        .order_by(OutboxEvent.created_at.asc(), OutboxEvent.id.asc())
        .limit(batch_size)
        .all()
    )
    stats = ProjectionStats(lag_seconds=compute_outbox_lag_seconds(pending))
    if not pending:
        return stats

    if store is None:
        client = get_neo4j_client()
        if not client.verify_connectivity():
            stats.failed = len(pending)
            return stats
        target_store: GraphStore = Neo4jGraphStore(client)
    else:
        target_store = store

    projector = GraphProjector(target_store)
    for event in pending:
        try:
            outcome = projector.project_event(event)
            event.publish_state = outcome
            if outcome == "published":
                stats.processed += 1
            elif outcome == "skipped_stale":
                stats.skipped_stale += 1
            else:
                stats.quarantined += 1
        except Exception:
            logger.exception("Failed projecting outbox event %s", event.event_id)
            event.publish_state = "failed"
            stats.failed += 1

    db.commit()
    return stats


def run_graph_sync_background(batch_size: int = 100) -> None:
    """FastAPI BackgroundTasks entrypoint syncing pending outbox events."""
    session_factory = get_session_factory()
    with session_factory() as db:
        try:
            sync_pending_outbox(db, batch_size=batch_size)
        except Exception:
            logger.exception("Background graph sync failed")


def main() -> None:
    parser = argparse.ArgumentParser(description="Sync PostgreSQL outbox events to Neo4j.")
    parser.add_argument("--loop", action="store_true", help="Continuously poll pending events.")
    parser.add_argument("--interval", type=float, default=2.0, help="Poll interval seconds.")
    parser.add_argument("--batch-size", type=int, default=100)
    args = parser.parse_args()

    session_factory = get_session_factory()
    while True:
        with session_factory() as db:
            stats = sync_pending_outbox(db, batch_size=args.batch_size)
            print(
                f"processed={stats.processed} stale={stats.skipped_stale} "
                f"quarantined={stats.quarantined} failed={stats.failed} "
                f"lag_s={stats.lag_seconds:.2f}"
            )
        if not args.loop:
            break
        time.sleep(args.interval)


if __name__ == "__main__":
    main()
