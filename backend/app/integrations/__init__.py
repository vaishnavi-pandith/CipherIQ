"""External service client integrations (Dev 2)."""

from app.integrations.neo4j_client import Neo4jClient, get_neo4j_client

__all__ = ["Neo4jClient", "get_neo4j_client"]
