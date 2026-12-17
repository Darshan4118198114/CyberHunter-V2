"""Threat intelligence plugin framework with real external adapters and graceful fallback."""

from __future__ import annotations

import base64
import builtins
import json
import math
import urllib.error
import urllib.parse
import urllib.request
from abc import ABC, abstractmethod
from collections import Counter
from dataclasses import dataclass, field
from ipaddress import ip_address
from typing import Any

from cyberhunter.core.config import Settings, get_settings
from cyberhunter.domain.enums import IOCType, ThreatIntelProviderType


@dataclass(frozen=True)
class IntelEnrichment:
    provider: str
    provider_type: ThreatIntelProviderType
    risk: str
    confidence: int
    attributes: dict[str, str]
    source_reliability: int = 50
    status: str = "ok"
    ttl_seconds: int = 3600
    raw_summary: dict[str, Any] = field(default_factory=dict)


class ThreatIntelPlugin(ABC):
    name: str
    provider_type: ThreatIntelProviderType
    description: str
    source_reliability: int = 50

    def is_configured(self, settings: Settings) -> bool:
        return True

    @abstractmethod
    def supports(self, ioc_type: IOCType) -> bool:
        raise NotImplementedError

    @abstractmethod
    def enrich(
        self, ioc_type: IOCType, value: str, settings: Settings | None = None
    ) -> IntelEnrichment:
        raise NotImplementedError


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _http_json(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    timeout: float = 5.0,
) -> tuple[int, dict[str, Any]]:
    parsed_url = urllib.parse.urlsplit(url)
    if parsed_url.scheme not in {"http", "https"} or not parsed_url.netloc:
        raise ValueError("Only HTTP(S) URLs are permitted for threat intelligence lookups.")
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req_headers = {"Accept": "application/json", **(headers or {})}
    if data is not None:
        req_headers.setdefault("Content-Type", "application/json")
    request = urllib.request.Request(url, data=data, headers=req_headers, method=method)  # noqa: S310
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            raw = response.read().decode("utf-8", errors="replace")
            return response.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            payload = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            payload = {"error": raw[:300]}
        return exc.code, payload


class LocalHeuristicsIntelPlugin(ThreatIntelPlugin):
    name = "local-heuristics"
    provider_type = ThreatIntelProviderType.local
    description = (
        "Deterministic local structural analysis for IPs (RFC1918/documentation/public), "
        "domain entropy, URLs, and cryptographic hashes. Never claims external confirmation."
    )
    source_reliability = 45

    SUSPICIOUS_TLDS = {".tk", ".top", ".xyz", ".click", ".gq", ".ml", ".cf", ".pw", ".onion"}

    def supports(self, ioc_type: IOCType) -> bool:
        return ioc_type in {
            IOCType.ip,
            IOCType.domain,
            IOCType.url,
            IOCType.hash,
            IOCType.email,
        }

    def enrich(
        self, ioc_type: IOCType, value: str, settings: Settings | None = None
    ) -> IntelEnrichment:
        lowered = value.strip().lower()
        risk = "unknown"
        confidence = 30
        attrs: dict[str, str] = {
            "source": "local",
            "assessment": "heuristic_unverified",
            "stix_taxii_ready": "true",
        }

        if ioc_type == IOCType.ip:
            try:
                parsed = ip_address(lowered)
                attrs["ip_version"] = f"IPv{parsed.version}"
                attrs["is_private"] = str(parsed.is_private).lower()
                attrs["is_loopback"] = str(parsed.is_loopback).lower()
                attrs["is_reserved"] = str(parsed.is_reserved).lower()
                if parsed.is_private or parsed.is_loopback:
                    risk = "benign"
                    confidence = 55
                    attrs["scope"] = "internal_or_loopback"
                elif parsed.is_global:
                    attrs["scope"] = "public_routable"
            except ValueError:
                attrs["parse_error"] = "invalid_ip"

        elif ioc_type in {IOCType.domain, IOCType.url}:
            host = lowered
            if ioc_type == IOCType.url:
                parsed_url = urllib.parse.urlsplit(lowered)
                host = parsed_url.hostname or lowered
                attrs["scheme"] = parsed_url.scheme
            labels = [lbl for lbl in host.split(".") if lbl]
            first_label = labels[0] if labels else host
            entropy = round(_shannon_entropy(first_label), 2)
            attrs["label_entropy"] = str(entropy)
            if any(host.endswith(tld) for tld in self.SUSPICIOUS_TLDS):
                risk = "suspicious"
                confidence = 55
                attrs["signal"] = "high_risk_tld"
            if len(first_label) > 24 or entropy >= 3.8:
                risk = "suspicious"
                confidence = max(confidence, 60)
                attrs["signal"] = "elevated_subdomain_entropy"
            if any(token in lowered for token in ("malware", "c2", "command", "pastebin")):
                risk = "suspicious"
                confidence = max(confidence, 60)

        elif ioc_type == IOCType.hash:
            hash_types = {32: "MD5", 40: "SHA1", 64: "SHA256"}
            algo = hash_types.get(len(lowered), "unknown")
            attrs["hash_algorithm"] = algo
            if algo != "unknown":
                confidence = 40

        return IntelEnrichment(
            provider=self.name,
            provider_type=self.provider_type,
            risk=risk,
            confidence=confidence,
            attributes=attrs,
            source_reliability=self.source_reliability,
            status="ok",
            ttl_seconds=3600,
        )


class AbuseIPDBPlugin(ThreatIntelPlugin):
    name = "abuseipdb"
    provider_type = ThreatIntelProviderType.custom
    description = "AbuseIPDB IPv4/IPv6 reputation check (requires CH_ABUSEIPDB_API_KEY)."
    source_reliability = 82

    def is_configured(self, settings: Settings) -> bool:
        return settings.abuseipdb_api_key is not None

    def supports(self, ioc_type: IOCType) -> bool:
        return ioc_type == IOCType.ip

    def enrich(
        self, ioc_type: IOCType, value: str, settings: Settings | None = None
    ) -> IntelEnrichment:
        cfg = settings or get_settings()
        if cfg.abuseipdb_api_key is None:
            return _unconfigured_result(self, "CH_ABUSEIPDB_API_KEY not configured")
        try:
            parsed = ip_address(value.strip())
            if parsed.is_private or parsed.is_loopback:
                return IntelEnrichment(
                    provider=self.name,
                    provider_type=self.provider_type,
                    risk="benign",
                    confidence=75,
                    attributes={"reason": "private_ip_skipped"},
                    source_reliability=self.source_reliability,
                    status="ok",
                )
        except ValueError:
            return _error_result(self, "Invalid IP address")

        url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={urllib.parse.quote(value)}&maxAgeInDays=90"
        try:
            status_code, payload = _http_json(
                url,
                headers={"Key": cfg.abuseipdb_api_key.get_secret_value()},
                timeout=cfg.ti_request_timeout_seconds,
            )
            if status_code == 429:
                return _rate_limited_result(self)
            if status_code >= 400:
                return _error_result(self, f"HTTP {status_code}")
            data = payload.get("data", {}) if isinstance(payload, dict) else {}
            abuse_score = int(data.get("abuseConfidenceScore", 0))
            reports = int(data.get("totalReports", 0))
            risk = "malicious" if abuse_score >= 70 else ("suspicious" if abuse_score >= 25 else "benign")
            return IntelEnrichment(
                provider=self.name,
                provider_type=self.provider_type,
                risk=risk,
                confidence=max(30, min(95, abuse_score if abuse_score > 0 else 65)),
                attributes={
                    "abuse_confidence_score": str(abuse_score),
                    "total_reports": str(reports),
                    "country_code": str(data.get("countryCode") or "unknown"),
                    "isp": str(data.get("isp") or "unknown"),
                },
                source_reliability=self.source_reliability,
                status="ok",
                ttl_seconds=cfg.ti_cache_ttl_seconds,
                raw_summary=data if isinstance(data, dict) else {},
            )
        except Exception as exc:
            return _error_result(self, str(exc))


class VirusTotalPlugin(ThreatIntelPlugin):
    name = "virustotal"
    provider_type = ThreatIntelProviderType.custom
    description = "VirusTotal v3 IP, domain, URL, and file hash reputation (requires CH_VIRUSTOTAL_API_KEY)."
    source_reliability = 88

    def is_configured(self, settings: Settings) -> bool:
        return settings.virustotal_api_key is not None

    def supports(self, ioc_type: IOCType) -> bool:
        return ioc_type in {IOCType.ip, IOCType.domain, IOCType.url, IOCType.hash}

    def enrich(
        self, ioc_type: IOCType, value: str, settings: Settings | None = None
    ) -> IntelEnrichment:
        cfg = settings or get_settings()
        if cfg.virustotal_api_key is None:
            return _unconfigured_result(self, "CH_VIRUSTOTAL_API_KEY not configured")
        if ioc_type == IOCType.ip:
            path = f"ip_addresses/{urllib.parse.quote(value)}"
        elif ioc_type == IOCType.domain:
            path = f"domains/{urllib.parse.quote(value)}"
        elif ioc_type == IOCType.hash:
            path = f"files/{urllib.parse.quote(value)}"
        else:
            url_id = base64.urlsafe_b64encode(value.encode("utf-8")).decode("ascii").rstrip("=")
            path = f"urls/{url_id}"

        try:
            status_code, payload = _http_json(
                f"https://www.virustotal.com/api/v3/{path}",
                headers={"x-apikey": cfg.virustotal_api_key.get_secret_value()},
                timeout=cfg.ti_request_timeout_seconds,
            )
            if status_code == 429:
                return _rate_limited_result(self)
            if status_code == 404:
                return IntelEnrichment(
                    provider=self.name,
                    provider_type=self.provider_type,
                    risk="unknown",
                    confidence=40,
                    attributes={"status": "not_found_in_virustotal"},
                    source_reliability=self.source_reliability,
                    status="ok",
                    ttl_seconds=cfg.ti_cache_ttl_seconds,
                )
            if status_code >= 400:
                return _error_result(self, f"HTTP {status_code}")
            attrs = payload.get("data", {}).get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            malicious = int(stats.get("malicious", 0))
            suspicious = int(stats.get("suspicious", 0))
            harmless = int(stats.get("harmless", 0))
            if malicious >= 3:
                risk = "malicious"
                conf = min(98, 65 + malicious * 3)
            elif malicious >= 1 or suspicious >= 2:
                risk = "suspicious"
                conf = 65
            else:
                risk = "benign" if harmless > 5 else "unknown"
                conf = 75 if harmless > 5 else 45
            return IntelEnrichment(
                provider=self.name,
                provider_type=self.provider_type,
                risk=risk,
                confidence=conf,
                attributes={
                    "malicious_engines": str(malicious),
                    "suspicious_engines": str(suspicious),
                    "harmless_engines": str(harmless),
                    "reputation": str(attrs.get("reputation", 0)),
                },
                source_reliability=self.source_reliability,
                status="ok",
                ttl_seconds=cfg.ti_cache_ttl_seconds,
                raw_summary=stats if isinstance(stats, dict) else {},
            )
        except Exception as exc:
            return _error_result(self, str(exc))


class AlienVaultOTXPlugin(ThreatIntelPlugin):
    name = "alienvault-otx"
    provider_type = ThreatIntelProviderType.stix_taxii
    description = "AlienVault OTX threat pulse & indicator lookup (requires CH_OTX_API_KEY)."
    source_reliability = 78

    def is_configured(self, settings: Settings) -> bool:
        return settings.otx_api_key is not None

    def supports(self, ioc_type: IOCType) -> bool:
        return ioc_type in {IOCType.ip, IOCType.domain, IOCType.url, IOCType.hash}

    def enrich(
        self, ioc_type: IOCType, value: str, settings: Settings | None = None
    ) -> IntelEnrichment:
        cfg = settings or get_settings()
        if cfg.otx_api_key is None:
            return _unconfigured_result(self, "CH_OTX_API_KEY not configured")
        otx_type = {
            IOCType.ip: "IPv4",
            IOCType.domain: "domain",
            IOCType.url: "url",
            IOCType.hash: "file",
        }[ioc_type]
        url = f"https://otx.alienvault.com/api/v1/indicators/{otx_type}/{urllib.parse.quote(value)}/general"
        try:
            status_code, payload = _http_json(
                url,
                headers={"X-OTX-API-KEY": cfg.otx_api_key.get_secret_value()},
                timeout=cfg.ti_request_timeout_seconds,
            )
            if status_code == 429:
                return _rate_limited_result(self)
            if status_code >= 400:
                return _error_result(self, f"HTTP {status_code}")
            pulse_count = int(payload.get("pulse_info", {}).get("count", 0))
            risk = "malicious" if pulse_count >= 5 else ("suspicious" if pulse_count >= 1 else "unknown")
            conf = min(92, 45 + pulse_count * 7) if pulse_count > 0 else 40
            return IntelEnrichment(
                provider=self.name,
                provider_type=self.provider_type,
                risk=risk,
                confidence=conf,
                attributes={"pulse_count": str(pulse_count)},
                source_reliability=self.source_reliability,
                status="ok",
                ttl_seconds=cfg.ti_cache_ttl_seconds,
                raw_summary={"pulse_count": pulse_count},
            )
        except Exception as exc:
            return _error_result(self, str(exc))


class MISPPlugin(ThreatIntelPlugin):
    name = "misp"
    provider_type = ThreatIntelProviderType.stix_taxii
    description = "MISP instance attribute correlation (requires CH_MISP_URL and CH_MISP_API_KEY)."
    source_reliability = 85

    def is_configured(self, settings: Settings) -> bool:
        return bool(settings.misp_url and settings.misp_api_key)

    def supports(self, ioc_type: IOCType) -> bool:
        return ioc_type in {IOCType.ip, IOCType.domain, IOCType.url, IOCType.hash, IOCType.email}

    def enrich(
        self, ioc_type: IOCType, value: str, settings: Settings | None = None
    ) -> IntelEnrichment:
        cfg = settings or get_settings()
        if not self.is_configured(cfg):
            return _unconfigured_result(self, "CH_MISP_URL / CH_MISP_API_KEY not configured")
        assert cfg.misp_url and cfg.misp_api_key
        url = cfg.misp_url.rstrip("/") + "/attributes/restSearch"
        try:
            status_code, payload = _http_json(
                url,
                method="POST",
                headers={"Authorization": cfg.misp_api_key.get_secret_value()},
                body={"value": value, "limit": 10},
                timeout=cfg.ti_request_timeout_seconds,
            )
            if status_code == 429:
                return _rate_limited_result(self)
            if status_code >= 400:
                return _error_result(self, f"HTTP {status_code}")
            attrs = payload.get("response", {}).get("Attribute", [])
            hits = len(attrs) if isinstance(attrs, list) else 0
            return IntelEnrichment(
                provider=self.name,
                provider_type=self.provider_type,
                risk="malicious" if hits > 0 else "unknown",
                confidence=85 if hits > 0 else 35,
                attributes={"misp_attribute_matches": str(hits)},
                source_reliability=self.source_reliability,
                status="ok",
                ttl_seconds=cfg.ti_cache_ttl_seconds,
            )
        except Exception as exc:
            return _error_result(self, str(exc))


class OpenCTIPlugin(ThreatIntelPlugin):
    name = "opencti"
    provider_type = ThreatIntelProviderType.stix_taxii
    description = "OpenCTI STIX2 GraphQL observable lookup (requires CH_OPENCTI_URL and CH_OPENCTI_API_KEY)."
    source_reliability = 85

    def is_configured(self, settings: Settings) -> bool:
        return bool(settings.opencti_url and settings.opencti_api_key)

    def supports(self, ioc_type: IOCType) -> bool:
        return ioc_type in {IOCType.ip, IOCType.domain, IOCType.url, IOCType.hash}

    def enrich(
        self, ioc_type: IOCType, value: str, settings: Settings | None = None
    ) -> IntelEnrichment:
        cfg = settings or get_settings()
        if not self.is_configured(cfg):
            return _unconfigured_result(self, "CH_OPENCTI_URL / CH_OPENCTI_API_KEY not configured")
        assert cfg.opencti_url and cfg.opencti_api_key
        url = cfg.opencti_url.rstrip("/") + "/graphql"
        query = {
            "query": (
                "query($search: String) { stixCyberObservables(search: $search, first: 5) "
                "{ edges { node { id entity_type observable_value x_opencti_score } } } }"
            ),
            "variables": {"search": value},
        }
        try:
            status_code, payload = _http_json(
                url,
                method="POST",
                headers={"Authorization": f"Bearer {cfg.opencti_api_key.get_secret_value()}"},
                body=query,
                timeout=cfg.ti_request_timeout_seconds,
            )
            if status_code == 429:
                return _rate_limited_result(self)
            if status_code >= 400:
                return _error_result(self, f"HTTP {status_code}")
            edges = (
                payload.get("data", {})
                .get("stixCyberObservables", {})
                .get("edges", [])
            )
            hits = len(edges) if isinstance(edges, list) else 0
            max_score = max(
                [int(e.get("node", {}).get("x_opencti_score") or 0) for e in edges],
                default=0,
            )
            risk = "malicious" if max_score >= 70 else ("suspicious" if hits > 0 else "unknown")
            return IntelEnrichment(
                provider=self.name,
                provider_type=self.provider_type,
                risk=risk,
                confidence=max(40, max_score) if hits > 0 else 35,
                attributes={"opencti_matches": str(hits), "max_score": str(max_score)},
                source_reliability=self.source_reliability,
                status="ok",
                ttl_seconds=cfg.ti_cache_ttl_seconds,
            )
        except Exception as exc:
            return _error_result(self, str(exc))


def _unconfigured_result(plugin: ThreatIntelPlugin, detail: str) -> IntelEnrichment:
    return IntelEnrichment(
        provider=plugin.name,
        provider_type=plugin.provider_type,
        risk="unavailable",
        confidence=0,
        attributes={"status": "unconfigured", "detail": detail},
        source_reliability=plugin.source_reliability,
        status="unconfigured",
        ttl_seconds=300,
    )


def _rate_limited_result(plugin: ThreatIntelPlugin) -> IntelEnrichment:
    return IntelEnrichment(
        provider=plugin.name,
        provider_type=plugin.provider_type,
        risk="unavailable",
        confidence=0,
        attributes={"status": "rate_limited", "detail": "Provider rate limit reached"},
        source_reliability=plugin.source_reliability,
        status="rate_limited",
        ttl_seconds=120,
    )


def _error_result(plugin: ThreatIntelPlugin, detail: str) -> IntelEnrichment:
    return IntelEnrichment(
        provider=plugin.name,
        provider_type=plugin.provider_type,
        risk="unavailable",
        confidence=0,
        attributes={"status": "error", "detail": detail[:200]},
        source_reliability=plugin.source_reliability,
        status="error",
        ttl_seconds=120,
    )


class ThreatIntelRegistry:
    def __init__(self) -> None:
        self._plugins: builtins.list[ThreatIntelPlugin] = [
            LocalHeuristicsIntelPlugin(),
            AbuseIPDBPlugin(),
            VirusTotalPlugin(),
            AlienVaultOTXPlugin(),
            MISPPlugin(),
            OpenCTIPlugin(),
        ]

    def list(self) -> builtins.list[ThreatIntelPlugin]:
        return self._plugins

    def enrich(
        self,
        ioc_type: IOCType,
        value: str,
        *,
        settings: Settings | None = None,
        include_unconfigured: bool = False,
    ) -> builtins.list[IntelEnrichment]:
        cfg = settings or get_settings()
        results: builtins.list[IntelEnrichment] = []
        for plugin in self._plugins:
            if not plugin.supports(ioc_type):
                continue
            if not include_unconfigured and not plugin.is_configured(cfg):
                continue
            results.append(plugin.enrich(ioc_type, value, cfg))
        return results


threat_intel_registry = ThreatIntelRegistry()
