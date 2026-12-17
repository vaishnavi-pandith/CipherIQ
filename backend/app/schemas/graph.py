"""GraphRAG template query and knowledge search schemas (Dev 2)."""

from typing import Any, Literal

from pydantic import BaseModel, Field

# Allowlisted, parameterized, tenant-scoped Cypher templates (no free-form Cypher in R1).
# Adding a template is a contract change: extend this Literal and GRAPH_TEMPLATE_CATALOGUE
# in app/api/routes/graph.py, then re-export contracts/openapi.json.
GraphTemplateId = Literal[
    "asset_exposure_paths",
    "session_crypto_profile",
    "algorithm_standards",
    "affected_assets_by_algorithm",
    "finding_evidence",
]


class GraphTemplateDescriptor(BaseModel):
    template_id: GraphTemplateId
    title: str
    description: str
    required_params: list[str] = Field(default_factory=list)
    path_pattern: str
    default_max_depth: int = Field(default=3, ge=1, le=3)


class GraphQueryRequest(BaseModel):
    template_id: GraphTemplateId
    params: dict[str, Any] = Field(default_factory=dict)
    max_depth: int = Field(default=3, ge=1, le=3)


class GraphNode(BaseModel):
    id: str
    labels: list[str] = Field(default_factory=list)
    properties: dict[str, Any] = Field(default_factory=dict)


class GraphEdge(BaseModel):
    source: str
    target: str
    relationship: str
    properties: dict[str, Any] = Field(default_factory=dict)


class GraphQueryResponse(BaseModel):
    nodes: list[GraphNode] = Field(default_factory=list)
    edges: list[GraphEdge] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)


class KnowledgeSearchRequest(BaseModel):
    query: str = Field(min_length=2, max_length=500)
    filters: dict[str, Any] = Field(default_factory=dict)
    top_k: int = Field(default=5, ge=1, le=20)


class KnowledgeCitation(BaseModel):
    doc_id: str
    title: str
    section: str | None = None
    score: float
    excerpt: str


class KnowledgeSearchResponse(BaseModel):
    citations: list[KnowledgeCitation] = Field(default_factory=list)
    subgraph: GraphQueryResponse = Field(default_factory=GraphQueryResponse)
