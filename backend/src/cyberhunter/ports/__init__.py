"""CyberHunter Port Intelligence Engine.

Continuous host attack surface monitoring, process mapping, reachability
classification, baseline anomaly detection, transparent risk scoring,
and alert deduplication.
"""

from cyberhunter.ports.alerts import AlertDeduplicator
from cyberhunter.ports.baseline import BaselineEngine, StateDiff
from cyberhunter.ports.collector import (
    BasePortMonitor,
    DiscoveredSocket,
    HostInfo,
    get_port_monitor,
)
from cyberhunter.ports.exposure import classify_exposure
from cyberhunter.ports.response import ResponseEngine
from cyberhunter.ports.risk import RiskEngine, RiskEvaluation
from cyberhunter.ports.service_mapper import ProcessServiceMapper, ServiceIdentity

__all__ = [
    "AlertDeduplicator",
    "BasePortMonitor",
    "BaselineEngine",
    "DiscoveredSocket",
    "HostInfo",
    "ProcessServiceMapper",
    "ResponseEngine",
    "RiskEngine",
    "RiskEvaluation",
    "ServiceIdentity",
    "StateDiff",
    "classify_exposure",
    "get_port_monitor",
]
