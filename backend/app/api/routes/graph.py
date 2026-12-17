"""GraphRAG template query and hybrid knowledge search routes (Dev 2)."""

from fastapi import APIRouter, Depends

from app.auth.rbac import AuthContext, require_roles
from app.schemas.graph import (
    GraphQueryRequest,
    GraphQueryResponse,
    KnowledgeSearchRequest,
    KnowledgeSearchResponse,
)

router = APIRouter(tags=["graph"])


@router.post("/graph/query", response_model=GraphQueryResponse)
def query_graph(
    body: GraphQueryRequest,
    _auth: AuthContext = Depends(require_roles("analyst")),
) -> GraphQueryResponse:
    _ = body
    return GraphQueryResponse(nodes=[], edges=[], evidence_refs=[])


@router.post("/knowledge/search", response_model=KnowledgeSearchResponse)
def search_knowledge(
    body: KnowledgeSearchRequest,
    _auth: AuthContext = Depends(require_roles("analyst")),
) -> KnowledgeSearchResponse:
    _ = body
    return KnowledgeSearchResponse(
        citations=[],
        subgraph=GraphQueryResponse(nodes=[], edges=[], evidence_refs=[]),
    )
