"""Lazy Neo4j Python driver wrapper with explicit connectivity error handling."""

from __future__ import annotations

from functools import lru_cache
from typing import Any

from app.core.config import get_settings


class Neo4jClient:
    """Thin wrapper around the official Neo4j driver with lazy initialization."""

    def __init__(self, uri: str, user: str, password: str) -> None:
        self._uri = uri
        self._user = user
        self._password = password
        self._driver: Any = None

    def _get_driver(self) -> Any:
        if self._driver is None:
            from neo4j import GraphDatabase

            self._driver = GraphDatabase.driver(
                self._uri,
                auth=(self._user, self._password),
                connection_timeout=5.0,
            )
        return self._driver

    def verify_connectivity(self) -> bool:
        """Return True if Neo4j responds to a connectivity check."""
        try:
            self._get_driver().verify_connectivity()
            return True
        except Exception:
            return False

    def execute_read(
        self,
        cypher: str,
        params: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Execute a parameterized read query and return record dictionaries."""
        driver = self._get_driver()
        with driver.session() as session:
            result = session.run(cypher, params or {})
            return [dict(record) for record in result]

    def execute_write(
        self,
        cypher: str,
        params: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Execute a parameterized write query inside an explicit write transaction."""
        driver = self._get_driver()
        with driver.session() as session:
            return session.execute_write(
                lambda tx: [dict(record) for record in tx.run(cypher, params or {})]
            )

    def close(self) -> None:
        """Close the underlying driver if initialized."""
        if self._driver is not None:
            self._driver.close()
            self._driver = None


@lru_cache(maxsize=1)
def get_neo4j_client() -> Neo4jClient:
    """Return a cached lazy Neo4jClient configured from application settings."""
    settings = get_settings()
    password = settings.neo4j_password or "cipheriqneo4j"
    return Neo4jClient(
        uri=settings.neo4j_uri,
        user=settings.neo4j_user,
        password=password,
    )
