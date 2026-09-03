"""Exposure and Reachability Classifier.

Classifies socket bindings into precise operational reachability tiers:
- LISTENING: Base socket state
- LOCALLY_ACCESSIBLE: Bound strictly to loopback (127.0.0.1, ::1)
- NETWORK_ACCESSIBLE: Bound to 0.0.0.0, ::, or local LAN interface
- INTERNET_EXPOSED: Confirmed publicly routable external reachability
- UNKNOWN: Reachability cannot be deterministically verified
"""

from __future__ import annotations

import ipaddress

from cyberhunter.domain.enums import ExposureLevel


def classify_exposure(address: str) -> ExposureLevel:
    """Classifies the exposure level of a bound IP address string."""
    addr = (address or "").strip("[]").strip()

    if not addr:
        return ExposureLevel.unknown

    # Loopback bindings
    if addr in ("127.0.0.1", "::1", "localhost"):
        return ExposureLevel.locally_accessible

    # Broad wildcards (bound to all network interfaces)
    if addr in ("0.0.0.0", "::", "*"):
        return ExposureLevel.network_accessible

    # Parse specific IP address
    try:
        ip_obj = ipaddress.ip_address(addr)
        if ip_obj.is_loopback:
            return ExposureLevel.locally_accessible
        if ip_obj.is_private or ip_obj.is_link_local:
            return ExposureLevel.network_accessible
        if ip_obj.is_global:
            # Public routable IP on interface — network accessible, potentially internet exposed
            return ExposureLevel.network_accessible
    except ValueError:
        pass

    return ExposureLevel.unknown
