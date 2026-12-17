"""GraphRAG template query and hybrid knowledge search routes (Dev 2)."""

from fastapi import APIRouter, Depends
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from app.auth.rbac import AuthContext, require_roles
from app.core.config import get_settings
from app.core.database import get_db
from app.core.errors import AppError
from app.jobs.graph_sync import sync_pending_outbox
from app.knowledge.retrieval import HybridGraphRAGService
from app.knowledge.store import GraphStore, get_graph_store
from app.schemas.graph import (
    GraphQueryRequest,
    GraphQueryResponse,
    GraphTemplateDescriptor,
    KnowledgeSearchRequest,
    KnowledgeSearchResponse,
)

router = APIRouter(tags=["graph"])

# Frozen Sprint 1 template catalogue shared by the React /graph explorer and agent tools.
# Every template is tenant-scoped ($tenant_id injected server-side from the JWT, never from params).
GRAPH_TEMPLATE_CATALOGUE: list[GraphTemplateDescriptor] = [
    GraphTemplateDescriptor(
        template_id="asset_exposure_paths",
        title="Asset exposure paths",
        description="Sessions an asset handled, the algorithms negotiated, and linked vulnerabilities/standards.",
        required_params=["asset_id"],
        path_pattern="Asset-[:HANDLES]->NetworkSession-[:NEGOTIATES]->CryptoAlgorithm-[:AFFECTED_BY|MIGRATES_TO]->Vulnerability|Standard",
    ),
    GraphTemplateDescriptor(
        template_id="session_crypto_profile",
        title="Session crypto profile",
        description="Protocol, TLS version, key exchange, cipher and findings observed for one session.",
        required_params=["session_id"],
        path_pattern="NetworkSession-[:NEGOTIATES]->CryptoAlgorithm; NetworkSession<-[:OBSERVED_IN]-Finding",
        default_max_depth=2,
    ),
    GraphTemplateDescriptor(
        template_id="algorithm_standards",
        title="Algorithm standards & vulnerabilities",
        description="Standards (e.g. FIPS 203/204, RFC 8446) and CVEs linked to a canonical algorithm ID.",
        required_params=["algorithm_id"],
        path_pattern="CryptoAlgorithm-[:DEFINED_BY|MIGRATES_TO|AFFECTED_BY]->Standard|Vulnerability",
        default_max_depth=2,
    ),
    GraphTemplateDescriptor(
        template_id="affected_assets_by_algorithm",
        title="Assets affected by algorithm",
        description="Assets whose observed sessions negotiated a given canonical algorithm.",
        required_params=["algorithm_id"],
        path_pattern="CryptoAlgorithm<-[:NEGOTIATES]-NetworkSession<-[:HANDLES]-Asset",
        default_max_depth=2,
    ),
    GraphTemplateDescriptor(
        template_id="finding_evidence",
        title="Finding evidence subgraph",
        description="A finding with its session, asset, algorithm, and cited standards/recommendations.",
        required_params=["finding_id"],
        path_pattern="Finding-[:OBSERVED_IN]->NetworkSession<-[:HANDLES]-Asset; Finding-[:CITES]->Standard",
    ),
]

_TEMPLATES_BY_ID = {t.template_id: t for t in GRAPH_TEMPLATE_CATALOGUE}


def _sync_outbox_safe(db: Session, store: GraphStore) -> None:
    try:
        sync_pending_outbox(db, store=store, batch_size=100)
    except OperationalError:
        if not get_settings().lab_mode:
            raise


@router.get("/graph/templates", response_model=list[GraphTemplateDescriptor])
def list_graph_templates(
    _auth: AuthContext = Depends(require_roles("viewer", "analyst", "operator", "auditor", "admin")),
) -> list[GraphTemplateDescriptor]:
    return GRAPH_TEMPLATE_CATALOGUE


@router.post("/graph/query", response_model=GraphQueryResponse)
def query_graph(
    body: GraphQueryRequest,
    auth: AuthContext = Depends(require_roles("analyst", "admin")),
    store: GraphStore = Depends(get_graph_store),
    db: Session = Depends(get_db),
) -> GraphQueryResponse:
    template = _TEMPLATES_BY_ID[body.template_id]
    missing = [p for p in template.required_params if p not in body.params]
    if missing:
        raise AppError(
            status_code=422,
            code="GRAPH_TEMPLATE_PARAMS_MISSING",
            message=f"Template '{body.template_id}' requires params: {', '.join(missing)}",
        )
    if "tenant_id" in body.params:
        raise AppError(
            status_code=422,
            code="GRAPH_TEMPLATE_PARAM_FORBIDDEN",
            message="tenant_id is derived from the authenticated token and cannot be supplied",
        )
    _sync_outbox_safe(db, store)
    service = HybridGraphRAGService(store)
    result = service.run_template_query(
        tenant_id=auth.tenant_id,
        template_id=body.template_id,
        params=body.params,
        max_depth=body.max_depth,
    )
    return GraphQueryResponse.model_validate(result)


@router.post("/knowledge/search", response_model=KnowledgeSearchResponse)
def search_knowledge(
    body: KnowledgeSearchRequest,
    auth: AuthContext = Depends(require_roles("analyst", "admin")),
    store: GraphStore = Depends(get_graph_store),
    db: Session = Depends(get_db),
) -> KnowledgeSearchResponse:
    _sync_outbox_safe(db, store)
    service = HybridGraphRAGService(store)
    result = service.search_knowledge(
        tenant_id=auth.tenant_id,
        query=body.query,
        filters=body.filters,
        top_k=body.top_k,
    )
    return KnowledgeSearchResponse.model_validate(result)
