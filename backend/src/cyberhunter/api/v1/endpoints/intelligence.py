from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from cyberhunter.api.deps import current_user, db_dependency, require_roles
from cyberhunter.domain.enums import IOCType, UserRole
from cyberhunter.infrastructure.models import IOC, User
from cyberhunter.intelligence.plugins import threat_intel_registry
from cyberhunter.schemas.intelligence import (
    AffectedAssetRead,
    IntelEnrichmentRead,
    IOCExtractionResult,
    IOCRead,
    MitreMatrixCell,
    MitreTechniqueRead,
    ThreatIntelPluginRead,
)
from cyberhunter.services.audit_service import AuditService
from cyberhunter.services.intelligence_service import IntelligenceService

router = APIRouter()
WRITE_ROLES = (UserRole.admin, UserRole.analyst, UserRole.threat_hunter)


@router.post(
    "/extract/cases/{case_id}",
    response_model=IOCExtractionResult,
    summary="Extract IOCs from a case",
    description="Extracts IPs, hashes, URLs, emails, registry paths, services, and domains.",
)
def extract_iocs(
    case_id: UUID,
    request: Request,
    db: Session = Depends(db_dependency),
    actor: User = Depends(require_roles(*WRITE_ROLES)),
) -> IOCExtractionResult:
    iocs = IntelligenceService(db).extract_case_iocs(case_id)
    AuditService(db).record(
        actor_id=actor.id,
        action="intelligence.iocs_extracted",
        resource_type="case",
        resource_id=str(case_id),
        request_id=getattr(request.state, "request_id", None),
        ip_address=request.client.host if request.client else None,
        metadata={"count": len(iocs)},
    )
    db.commit()
    return IOCExtractionResult(
        case_id=case_id,
        extracted_iocs=[IOCRead.model_validate(ioc) for ioc in iocs],
    )


@router.get(
    "/iocs",
    response_model=list[IOCRead],
    summary="Explore IOC database",
    description="Searches the persisted IOC database by type and natural text query.",
)
def list_iocs(
    ioc_type: IOCType | None = None,
    query: str | None = Query(default=None, min_length=1, max_length=300),
    db: Session = Depends(db_dependency),
    _: User = Depends(current_user),
) -> list[IOC]:
    return IntelligenceService(db).list_iocs(ioc_type=ioc_type, query=query)


@router.get(
    "/iocs/{ioc_id}/enrich",
    response_model=list[IntelEnrichmentRead],
    summary="Enrich an IOC",
    description="Runs configured threat-intelligence plugins against a stored IOC.",
)
def enrich_ioc(
    ioc_id: UUID,
    db: Session = Depends(db_dependency),
    _: User = Depends(current_user),
) -> list:
    ioc = db.get(IOC, ioc_id)
    if ioc is None:
        return []
    return IntelligenceService(db).enrich_ioc(ioc)


@router.post(
    "/mitre/map",
    summary="Map observations to MITRE ATT&CK",
    description="Maps observations to ATT&CK techniques when behavior text matches known patterns.",
)
def map_mitre(
    case_id: UUID | None = None,
    db: Session = Depends(db_dependency),
    _: User = Depends(require_roles(*WRITE_ROLES)),
) -> dict[str, int]:
    mappings = IntelligenceService(db).map_observations_to_mitre(case_id)
    db.commit()
    return {"mapped_observations": len(mappings)}


@router.get(
    "/mitre/matrix",
    response_model=list[MitreMatrixCell],
    summary="Read MITRE matrix",
    description="Returns ATT&CK techniques grouped by tactic for matrix display.",
)
def mitre_matrix(
    db: Session = Depends(db_dependency),
    _: User = Depends(current_user),
) -> list[MitreMatrixCell]:
    matrix = IntelligenceService(db).mitre_matrix()
    return [
        MitreMatrixCell(
            tactic=tactic,
            techniques=[MitreTechniqueRead.model_validate(technique) for technique in techniques],
        )
        for tactic, techniques in matrix.items()
    ]


@router.get(
    "/assets",
    response_model=list[AffectedAssetRead],
    summary="List affected assets",
    description="Builds affected asset summaries from extracted IOCs and case references.",
)
def affected_assets(
    db: Session = Depends(db_dependency),
    _: User = Depends(current_user),
) -> list[AffectedAssetRead]:
    return IntelligenceService(db).affected_assets()


@router.get(
    "/plugins",
    response_model=list[ThreatIntelPluginRead],
    summary="List threat intelligence plugins",
    description="Lists enabled enrichment plugins, including future STIX/TAXII providers.",
)
def list_intel_plugins(_: User = Depends(current_user)) -> list[ThreatIntelPluginRead]:
    return [
        ThreatIntelPluginRead(
            name=plugin.name,
            provider_type=plugin.provider_type,
            description=plugin.description,
        )
        for plugin in threat_intel_registry.list()
    ]
