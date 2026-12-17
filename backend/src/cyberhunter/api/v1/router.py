from fastapi import APIRouter

from cyberhunter.api.v1.endpoints import (
    assistant,
    auth,
    cases,
    detection,
    enterprise,
    evidence,
    graph,
    health,
    ingestion,
    insights,
    intelligence,
    ports,
    search,
    soc,
    stream,
    users,
)

api_router = APIRouter(prefix="/api/v1")
api_router.include_router(health.router, prefix="/health", tags=["health"])
api_router.include_router(auth.router, prefix="/auth", tags=["auth"])
api_router.include_router(users.router, prefix="/users", tags=["users"])
api_router.include_router(cases.router, prefix="/cases", tags=["cases"])
api_router.include_router(evidence.router, prefix="/evidence", tags=["evidence"])
api_router.include_router(ingestion.router, prefix="/ingestion", tags=["ingestion"])
api_router.include_router(detection.router, prefix="/detection", tags=["detection"])
api_router.include_router(insights.router, prefix="/insights", tags=["insights"])
api_router.include_router(graph.router, prefix="/graph", tags=["graph"])
api_router.include_router(intelligence.router, prefix="/intelligence", tags=["intelligence"])
api_router.include_router(assistant.router, prefix="/assistant", tags=["assistant"])
api_router.include_router(search.router, prefix="/search", tags=["search"])
api_router.include_router(enterprise.router, prefix="/enterprise", tags=["enterprise"])
api_router.include_router(ports.router, prefix="/ports", tags=["ports"])
api_router.include_router(soc.router, prefix="/soc", tags=["soc"])
api_router.include_router(stream.router, prefix="/stream", tags=["stream"])

