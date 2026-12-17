from datetime import UTC, datetime
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from cyberhunter.api.deps import current_user, db_dependency, require_roles, settings_dependency
from cyberhunter.core.config import Settings
from cyberhunter.domain.enums import IOCType, UserRole
from cyberhunter.infrastructure.models import IOC, ThreatIntelRecord, User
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
from cyberhunter.schemas.soc import (
    MitreCoverageReport,
    ThreatIntelEnrichmentResult,
    ThreatIntelLookupRequest,
    ThreatIntelPluginStatus,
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


@router.get(
    "/plugins/status",
    response_model=list[ThreatIntelPluginStatus],
    summary="List threat intelligence adapter status",
    description="Reports configuration status and source reliability for AbuseIPDB, VirusTotal, OTX, MISP, OpenCTI, and local heuristics.",
)
def list_intel_plugin_status(
    settings: Settings = Depends(settings_dependency),
    _: User = Depends(current_user),
) -> list[ThreatIntelPluginStatus]:
    return [
        ThreatIntelPluginStatus(
            name=plugin.name,
            provider_type=plugin.provider_type.value,
            description=plugin.description,
            configured=plugin.is_configured(settings),
            source_reliability=plugin.source_reliability,
        )
        for plugin in threat_intel_registry.list()
    ]


@router.post(
    "/lookup",
    response_model=ThreatIntelEnrichmentResult,
    summary="Check indicator reputation across threat intelligence providers",
    description="Enriches an IP, domain, URL, file hash, or email using configured threat intelligence sources with caching and freshness metadata.",
)
def lookup_indicator(
    payload: ThreatIntelLookupRequest,
    request: Request,
    db: Session = Depends(db_dependency),
    actor: User = Depends(current_user),
) -> ThreatIntelEnrichmentResult:
    result = IntelligenceService(db).check_reputation(
        payload.ioc_type,
        payload.value,
        force_refresh=payload.force_refresh,
    )
    AuditService(db).record(
        actor_id=actor.id,
        action="intelligence.indicator_looked_up",
        resource_type="ioc",
        resource_id=result.normalized_value,
        request_id=getattr(request.state, "request_id", None),
        ip_address=request.client.host if request.client else None,
        metadata={"ioc_type": payload.ioc_type.value, "verdict": result.aggregated_verdict.value},
    )
    db.commit()
    return result


@router.get(
    "/records",
    summary="List cached threat intelligence enrichment records",
    description="Returns persisted threat intelligence lookups with expiration and freshness status.",
)
def list_intel_records(
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(db_dependency),
    _: User = Depends(current_user),
) -> list[dict]:
    now = datetime.now(UTC)
    records = list(
        db.scalars(
            select(ThreatIntelRecord)
            .order_by(ThreatIntelRecord.fetched_at.desc())
            .limit(limit)
        )
    )
    return [
        {
            "id": str(rec.id),
            "ioc_type": rec.ioc_type.value,
            "normalized_value": rec.normalized_value,
            "provider": rec.provider,
            "verdict": rec.verdict.value,
            "confidence": rec.confidence,
            "source_reliability": rec.source_reliability,
            "attributes": rec.attributes,
            "fetched_at": rec.fetched_at.isoformat(),
            "expires_at": rec.expires_at.isoformat(),
            "is_fresh": (rec.expires_at.replace(tzinfo=UTC) if rec.expires_at.tzinfo is None else rec.expires_at) > now,
        }
        for rec in records
    ]


@router.get(
    "/mitre/coverage",
    response_model=MitreCoverageReport,
    summary="Analyze MITRE ATT&CK coverage and detection gaps",
    description="Computes technique coverage from active detection rules, mapped observations, and live security events.",
)
def mitre_coverage(
    db: Session = Depends(db_dependency),
    _: User = Depends(current_user),
) -> MitreCoverageReport:
    return IntelligenceService(db).mitre_coverage_report()
