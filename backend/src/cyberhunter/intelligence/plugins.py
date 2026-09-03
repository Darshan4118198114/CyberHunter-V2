from __future__ import annotations

import builtins
from abc import ABC, abstractmethod
from dataclasses import dataclass

from cyberhunter.domain.enums import IOCType, ThreatIntelProviderType


@dataclass(frozen=True)
class IntelEnrichment:
    provider: str
    provider_type: ThreatIntelProviderType
    risk: str
    confidence: int
    attributes: dict[str, str]


class ThreatIntelPlugin(ABC):
    name: str
    provider_type: ThreatIntelProviderType
    description: str

    @abstractmethod
    def supports(self, ioc_type: IOCType) -> bool:
        raise NotImplementedError

    @abstractmethod
    def enrich(self, ioc_type: IOCType, value: str) -> IntelEnrichment:
        raise NotImplementedError


class LocalHeuristicsIntelPlugin(ThreatIntelPlugin):
    name = "local-heuristics"
    provider_type = ThreatIntelProviderType.local
    description = (
        "Local deterministic IOC enrichment. Ready to be replaced or augmented by STIX/TAXII."
    )

    def supports(self, ioc_type: IOCType) -> bool:
        return ioc_type in {IOCType.ip, IOCType.domain, IOCType.url, IOCType.hash}

    def enrich(self, ioc_type: IOCType, value: str) -> IntelEnrichment:
        lowered = value.lower()
        risk = "unknown"
        confidence = 30
        if any(token in lowered for token in ("malware", "c2", "command", "pastebin")):
            risk = "suspicious"
            confidence = 60
        if ioc_type == IOCType.hash and len(value) in {32, 40, 64}:
            confidence = max(confidence, 40)
        return IntelEnrichment(
            provider=self.name,
            provider_type=self.provider_type,
            risk=risk,
            confidence=confidence,
            attributes={
                "source": "local",
                "assessment": "heuristic_unverified",
                "stix_taxii_ready": "true",
            },
        )


class ThreatIntelRegistry:
    def __init__(self) -> None:
        self._plugins: builtins.list[ThreatIntelPlugin] = [LocalHeuristicsIntelPlugin()]

    def list(self) -> builtins.list[ThreatIntelPlugin]:
        return self._plugins

    def enrich(self, ioc_type: IOCType, value: str) -> builtins.list[IntelEnrichment]:
        return [
            plugin.enrich(ioc_type, value)
            for plugin in self._plugins
            if plugin.supports(ioc_type)
        ]


threat_intel_registry = ThreatIntelRegistry()
