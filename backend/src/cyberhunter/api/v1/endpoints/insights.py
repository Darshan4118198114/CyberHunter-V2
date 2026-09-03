from uuid import UUID

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from cyberhunter.api.deps import current_user, db_dependency
from cyberhunter.infrastructure.models import User
from cyberhunter.schemas.insights import CaseInsightsRead
from cyberhunter.services.insight_service import InsightService

router = APIRouter()


@router.get(
    "/cases/{case_id}",
    response_model=CaseInsightsRead,
    summary="Build case investigation insights",
    description=(
        "Returns deterministic confidence and threat scores, ten-module consensus, "
        "named MITRE ATT&CK mappings, attack timeline, evidence provenance, a high-level "
        "evidence chain, and an alert-to-indicator knowledge graph for one case."
    ),
)
def case_insights(
    case_id: UUID,
    db: Session = Depends(db_dependency),
    _: User = Depends(current_user),
) -> CaseInsightsRead:
    return InsightService(db).build_case_insights(case_id)
