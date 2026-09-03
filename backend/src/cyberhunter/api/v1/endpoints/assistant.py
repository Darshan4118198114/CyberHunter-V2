from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from cyberhunter.api.deps import current_user, db_dependency
from cyberhunter.infrastructure.models import Evidence, Observation, User
from cyberhunter.schemas.assistant import (
    AttackDnaMatch,
    DefensiveRecommendation,
    InvestigationPathSuggestion,
    InvestigationSummary,
    NextStepPrediction,
    SuspiciousActivityExplanation,
)
from cyberhunter.services.assistant_service import AssistantService
from cyberhunter.services.audit_service import AuditService
from cyberhunter.services.detection_service import DetectionService
from cyberhunter.services.report_service import ReportService, report_filename

router = APIRouter()


@router.get(
    "/cases/{case_id}/summary",
    response_model=InvestigationSummary,
    summary="Summarize an investigation",
    description=(
        "Creates an evidence-cited investigation summary. The assistant does not execute "
        "actions against systems."
    ),
)
def summarize_case(
    case_id: UUID,
    investigation_id: UUID | None = None,
    db: Session = Depends(db_dependency),
    _: User = Depends(current_user),
) -> InvestigationSummary:
    return AssistantService(db).summarize_investigation(case_id, investigation_id)


@router.get(
    "/cases/{case_id}/explain",
    response_model=SuspiciousActivityExplanation,
    summary="Explain suspicious activity",
    description="Explains suspicious behavior using only stored observations and evidence.",
)
def explain_case(
    case_id: UUID,
    db: Session = Depends(db_dependency),
    _: User = Depends(current_user),
) -> SuspiciousActivityExplanation:
    return AssistantService(db).explain_suspicious_activity(case_id)


@router.get(
    "/cases/{case_id}/paths",
    response_model=list[InvestigationPathSuggestion],
    summary="Suggest investigation paths",
    description="Suggests analyst review paths with supporting evidence references.",
)
def suggest_paths(
    case_id: UUID,
    db: Session = Depends(db_dependency),
    _: User = Depends(current_user),
) -> list[InvestigationPathSuggestion]:
    return AssistantService(db).suggest_paths(case_id)


@router.get(
    "/cases/{case_id}/next-step",
    response_model=NextStepPrediction,
    summary="Predict likely next attacker step",
    description="Predicts likely next behavior from observed evidence and known attack patterns.",
)
def predict_next_step(
    case_id: UUID,
    db: Session = Depends(db_dependency),
    _: User = Depends(current_user),
) -> NextStepPrediction:
    return AssistantService(db).predict_next_step(case_id)


@router.get(
    "/cases/{case_id}/recommendations",
    response_model=list[DefensiveRecommendation],
    summary="Recommend defensive actions",
    description=(
        "Returns defensive, approval-required recommendations. It never performs offensive "
        "actions, hack-back, or direct containment."
    ),
)
def recommendations(
    case_id: UUID,
    db: Session = Depends(db_dependency),
    _: User = Depends(current_user),
) -> list[DefensiveRecommendation]:
    return AssistantService(db).recommend_defensive_actions(case_id)


@router.get(
    "/cases/{case_id}/attack-dna",
    response_model=list[AttackDnaMatch],
    summary="Compare Attack DNA",
    description="Compares current evidence patterns with historical cases for campaign similarity.",
)
def attack_dna(
    case_id: UUID,
    db: Session = Depends(db_dependency),
    _: User = Depends(current_user),
) -> list[AttackDnaMatch]:
    return AssistantService(db).attack_dna(case_id)


@router.get(
    "/cases/{case_id}/report",
    response_model=None,
    summary="Generate investigation report",
    description="Generates evidence-cited case reports in JSON, HTML, or PDF format.",
)
def generate_report(
    case_id: UUID,
    request: Request,
    fmt: str = Query(default="json", pattern="^(json|html|pdf)$"),
    db: Session = Depends(db_dependency),
    actor: User = Depends(current_user),
) -> Response | dict:
    assistant = AssistantService(db)
    case = assistant._case(case_id)
    evidence = list(db.scalars(select(Evidence).where(Evidence.case_id == case_id)))
    observations = list(db.scalars(select(Observation).where(Observation.case_id == case_id)))
    risk = DetectionService(db).score_case(case_id).model_dump(mode="json")
    recommendations_payload = [
        item.model_dump(mode="json") for item in assistant.recommend_defensive_actions(case_id)
    ]
    attack_dna_payload = [item.model_dump(mode="json") for item in assistant.attack_dna(case_id)]
    reports = ReportService()
    payload = reports.build_case_payload(
        case=case,
        evidence=evidence,
        observations=observations,
        risk=risk,
        recommendations=recommendations_payload,
        attack_dna=attack_dna_payload,
    )
    AuditService(db).record(
        actor_id=actor.id,
        action="assistant.report_generated",
        resource_type="case",
        resource_id=str(case_id),
        request_id=getattr(request.state, "request_id", None),
        ip_address=request.client.host if request.client else None,
        metadata={"format": fmt},
    )
    db.commit()
    if fmt == "json":
        return payload
    if fmt == "html":
        filename = report_filename(case_id, "html")
        return Response(
            content=reports.to_html(payload),
            media_type="text/html",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )
    filename = report_filename(case_id, "pdf")
    return Response(
        content=reports.to_pdf(payload),
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
