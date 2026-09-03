"""Host Port Discovery Collector.

Implements OS-specific and cross-platform native mechanisms to discover
listening TCP and bound UDP sockets with associated process metadata.
"""

from __future__ import annotations

import logging
import os
import platform
import re
import socket
import subprocess
import sys
from abc import ABC, abstractmethod
from dataclasses import dataclass, field

from cyberhunter.domain.enums import PortProtocol, PortState

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class HostInfo:
    hostname: str
    os_type: str
    os_release: str
    ip_addresses: list[str] = field(default_factory=list)
    agent_version: str = "1.0.0"
    role: str | None = None


@dataclass(frozen=True)
class DiscoveredSocket:
    protocol: PortProtocol
    address: str
    port: int
    ip_version: int
    state: PortState
    process_id: int | None = None
    process_name: str = "UNKNOWN"
    executable_path: str | None = None
    process_user: str | None = None
    parent_process: str | None = None


def get_local_ip_addresses() -> list[str]:
    """Collect non-loopback and loopback local IP addresses safely."""
    addresses: set[str] = {"127.0.0.1", "::1"}
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None):
            sockaddr = info[4]
            ip = sockaddr[0]
            if ip:
                addresses.add(ip)
    except Exception:
        pass
    return sorted(addresses)


class BasePortMonitor(ABC):
    """Abstract base class for host-level port and socket discovery."""

    @abstractmethod
    def discover_ports(
        self,
        tcp: bool = True,
        udp: bool = True,
        ipv4: bool = True,
        ipv6: bool = True,
    ) -> list[DiscoveredSocket]:
        raise NotImplementedError

    def get_host_info(self) -> HostInfo:
        return HostInfo(
            hostname=platform.node() or "localhost",
            os_type=sys.platform,
            os_release=platform.release() or "unknown",
            ip_addresses=get_local_ip_addresses(),
            agent_version="1.0.0",
        )


class CrossPlatformPortMonitor(BasePortMonitor):
    """Fallback monitor utilizing psutil when available or OS-native fallbacks."""

    def discover_ports(
        self,
        tcp: bool = True,
        udp: bool = True,
        ipv4: bool = True,
        ipv6: bool = True,
    ) -> list[DiscoveredSocket]:
        try:
            import psutil  # type: ignore[import-untyped]

            results: list[DiscoveredSocket] = []
            kinds = []
            if tcp and udp:
                kinds.append("inet")
            elif tcp:
                kinds.append("tcp")
            elif udp:
                kinds.append("udp")

            for kind in kinds:
                try:
                    connections = psutil.net_connections(kind=kind)
                except Exception as exc:
                    logger.debug("psutil net_connections failed for kind %s: %s", kind, exc)
                    continue

                for conn in connections:
                    proto = PortProtocol.tcp if conn.type == socket.SOCK_STREAM else PortProtocol.udp
                    if proto == PortProtocol.tcp and conn.status != psutil.CONN_LISTEN:
                        continue
                    if not conn.laddr:
                        continue

                    laddr_ip = conn.laddr.ip if hasattr(conn.laddr, "ip") else conn.laddr[0]
                    laddr_port = conn.laddr.port if hasattr(conn.laddr, "port") else conn.laddr[1]
                    is_v6 = ":" in str(laddr_ip)
                    ip_ver = 6 if is_v6 else 4

                    if is_v6 and not ipv6:
                        continue
                    if not is_v6 and not ipv4:
                        continue

                    pid = conn.pid
                    proc_name = "UNKNOWN"
                    exe_path = None
                    proc_user = None
                    parent_name = None

                    if pid:
                        try:
                            proc = psutil.Process(pid)
                            proc_name = proc.name() or "UNKNOWN"
                            try:
                                exe_path = proc.exe()
                            except (psutil.AccessDenied, psutil.NoSuchProcess):
                                exe_path = None
                            try:
                                proc_user = proc.username()
                            except (psutil.AccessDenied, psutil.NoSuchProcess):
                                proc_user = None
                            try:
                                parent = proc.parent()
                                parent_name = parent.name() if parent else None
                            except (psutil.AccessDenied, psutil.NoSuchProcess):
                                parent_name = None
                        except (psutil.NoSuchProcess, psutil.AccessDenied):
                            pass

                    results.append(
                        DiscoveredSocket(
                            protocol=proto,
                            address=_normalize_address(laddr_ip),
                            port=int(laddr_port),
                            ip_version=ip_ver,
                            state=PortState.listening if proto == PortProtocol.tcp else PortState.bound,
                            process_id=pid,
                            process_name=proc_name,
                            executable_path=exe_path,
                            process_user=proc_user,
                            parent_process=parent_name,
                        )
                    )
            return _deduplicate_sockets(results)
        except ImportError:
            # Fallback to platform-specific monitor
            if sys.platform.startswith("win"):
                return WindowsPortMonitor().discover_ports(tcp, udp, ipv4, ipv6)
            elif sys.platform.startswith("linux"):
                return LinuxPortMonitor().discover_ports(tcp, udp, ipv4, ipv6)
            elif sys.platform.startswith("darwin"):
                return MacOSPortMonitor().discover_ports(tcp, udp, ipv4, ipv6)
            return []


class LinuxPortMonitor(BasePortMonitor):
    """Linux native port monitor reading /proc/net or ss."""

    def discover_ports(
        self,
        tcp: bool = True,
        udp: bool = True,
        ipv4: bool = True,
        ipv6: bool = True,
    ) -> list[DiscoveredSocket]:
        results: list[DiscoveredSocket] = []
        # Try ss first (standard on modern Linux)
        ss_results = self._discover_via_ss(tcp, udp, ipv4, ipv6)
        if ss_results:
            return ss_results

        # Fallback to /proc/net
        return self._discover_via_proc(tcp, udp, ipv4, ipv6)

    def _discover_via_ss(
        self,
        tcp: bool,
        udp: bool,
        ipv4: bool,
        ipv6: bool,
    ) -> list[DiscoveredSocket]:
        flags = "-Hnl"
        if tcp and udp:
            flags += "tu"
        elif tcp:
            flags += "t"
        elif udp:
            flags += "u"
        if not (ipv4 and ipv6):
            if ipv4:
                flags += "4"
            elif ipv6:
                flags += "6"

        try:
            proc = subprocess.run(
                ["ss", flags, "-p"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if proc.returncode != 0 or not proc.stdout:
                return []
            sockets: list[DiscoveredSocket] = []
            for line in proc.stdout.splitlines():
                parts = line.strip().split()
                if len(parts) < 4:
                    continue
                netid = parts[0].lower()
                proto = PortProtocol.tcp if "tcp" in netid else PortProtocol.udp
                # local address is typically column 3 or 4
                addr_col = parts[3] if len(parts) >= 4 else parts[-1]
                addr, port, ip_ver = _parse_addr_port(addr_col)
                if port <= 0:
                    continue
                if ip_ver == 6 and not ipv6:
                    continue
                if ip_ver == 4 and not ipv4:
                    continue

                pid, proc_name = _extract_ss_process(line)
                sockets.append(
                    DiscoveredSocket(
                        protocol=proto,
                        address=addr,
                        port=port,
                        ip_version=ip_ver,
                        state=PortState.listening if proto == PortProtocol.tcp else PortState.bound,
                        process_id=pid,
                        process_name=proc_name,
                    )
                )
            return _deduplicate_sockets(sockets)
        except Exception as exc:
            logger.debug("Linux ss discovery failed: %s", exc)
            return []

    def _discover_via_proc(
        self,
        tcp: bool,
        udp: bool,
        ipv4: bool,
        ipv6: bool,
    ) -> list[DiscoveredSocket]:
        results: list[DiscoveredSocket] = []
        files = []
        if tcp and ipv4:
            files.append(("/proc/net/tcp", PortProtocol.tcp, 4))
        if tcp and ipv6:
            files.append(("/proc/net/tcp6", PortProtocol.tcp, 6))
        if udp and ipv4:
            files.append(("/proc/net/udp", PortProtocol.udp, 4))
        if udp and ipv6:
            files.append(("/proc/net/udp6", PortProtocol.udp, 6))

        for filepath, proto, ip_ver in files:
            if not os.path.exists(filepath):
                continue
            try:
                with open(filepath, "r", encoding="utf-8") as f:
                    lines = f.readlines()[1:]
                for line in lines:
                    parts = line.strip().split()
                    if len(parts) < 4:
                        continue
                    local_addr_hex = parts[1]
                    state_hex = parts[3]
                    # In /proc/net/tcp, state 0A is LISTEN, for UDP state 07 is typical
                    if proto == PortProtocol.tcp and state_hex != "0A":
                        continue

                    addr, port = _decode_hex_endpoint(local_addr_hex, ip_ver)
                    if port <= 0:
                        continue

                    inode = parts[9] if len(parts) > 9 else ""
                    pid, proc_name = _find_pid_by_inode(inode)

                    results.append(
                        DiscoveredSocket(
                            protocol=proto,
                            address=addr,
                            port=port,
                            ip_version=ip_ver,
                            state=PortState.listening if proto == PortProtocol.tcp else PortState.bound,
                            process_id=pid,
                            process_name=proc_name,
                        )
                    )
            except Exception as exc:
                logger.debug("Failed reading %s: %s", filepath, exc)
        return _deduplicate_sockets(results)


class WindowsPortMonitor(BasePortMonitor):
    """Windows native port monitor using netstat / tasklist safely."""

    def discover_ports(
        self,
        tcp: bool = True,
        udp: bool = True,
        ipv4: bool = True,
        ipv6: bool = True,
    ) -> list[DiscoveredSocket]:
        # First query process table for PID -> ProcessName mapping
        pid_map = self._get_windows_pid_map()

        results: list[DiscoveredSocket] = []
        try:
            proc = subprocess.run(
                ["netstat", "-ano"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if proc.returncode != 0 or not proc.stdout:
                return []

            for line in proc.stdout.splitlines():
                line = line.strip()
                if not line or line.startswith("Proto") or line.startswith("Active"):
                    continue

                parts = line.split()
                if len(parts) < 4:
                    continue

                proto_str = parts[0].upper()
                if proto_str.startswith("TCP") and not tcp:
                    continue
                if proto_str.startswith("UDP") and not udp:
                    continue

                proto = PortProtocol.tcp if proto_str.startswith("TCP") else PortProtocol.udp

                if proto == PortProtocol.tcp:
                    # TCP lines have State column (e.g. LISTENING)
                    if len(parts) < 5:
                        continue
                    state_str = parts[3].upper()
                    if state_str != "LISTENING":
                        continue
                    local_endpoint = parts[1]
                    pid_str = parts[4]
                else:
                    local_endpoint = parts[1]
                    pid_str = parts[3] if len(parts) >= 4 else parts[-1]

                addr, port, ip_ver = _parse_addr_port(local_endpoint)
                if port <= 0:
                    continue
                if ip_ver == 6 and not ipv6:
                    continue
                if ip_ver == 4 and not ipv4:
                    continue

                pid = int(pid_str) if pid_str.isdigit() else None
                proc_name = pid_map.get(pid, "UNKNOWN") if pid is not None else "UNKNOWN"

                results.append(
                    DiscoveredSocket(
                        protocol=proto,
                        address=addr,
                        port=port,
                        ip_version=ip_ver,
                        state=PortState.listening if proto == PortProtocol.tcp else PortState.bound,
                        process_id=pid,
                        process_name=proc_name,
                    )
                )
            return _deduplicate_sockets(results)
        except Exception as exc:
            logger.debug("Windows netstat discovery failed: %s", exc)
            return []

    def _get_windows_pid_map(self) -> dict[int, str]:
        pid_map: dict[int, str] = {0: "System Idle Process", 4: "System"}
        try:
            proc = subprocess.run(
                ["tasklist", "/FO", "CSV", "/NH"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout:
                for line in proc.stdout.splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    cols = [c.strip('"') for c in line.split('","')]
                    if len(cols) >= 2:
                        name = cols[0].strip('"')
                        pid_val = cols[1].strip('"')
                        if pid_val.isdigit():
                            pid_map[int(pid_val)] = name
        except Exception:
            pass
        return pid_map


class MacOSPortMonitor(BasePortMonitor):
    """macOS port monitor using lsof / netstat safely."""

    def discover_ports(
        self,
        tcp: bool = True,
        udp: bool = True,
        ipv4: bool = True,
        ipv6: bool = True,
    ) -> list[DiscoveredSocket]:
        results: list[DiscoveredSocket] = []
        try:
            proc = subprocess.run(
                ["lsof", "-iTCP", "-sTCP:LISTEN", "-n", "-P"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout:
                for line in proc.stdout.splitlines()[1:]:
                    parts = line.strip().split()
                    if len(parts) < 9:
                        continue
                    proc_name = parts[0]
                    pid_str = parts[1]
                    pid = int(pid_str) if pid_str.isdigit() else None
                    endpoint = parts[8]
                    addr, port, ip_ver = _parse_addr_port(endpoint)
                    if port > 0:
                        results.append(
                            DiscoveredSocket(
                                protocol=PortProtocol.tcp,
                                address=addr,
                                port=port,
                                ip_version=ip_ver,
                                state=PortState.listening,
                                process_id=pid,
                                process_name=proc_name,
                            )
                        )
        except Exception as exc:
            logger.debug("macOS lsof discovery failed: %s", exc)
        return _deduplicate_sockets(results)


def get_port_monitor() -> BasePortMonitor:
    """Factory creating the best available port monitor for the current OS."""
    try:
        import psutil  # noqa: F401
        return CrossPlatformPortMonitor()
    except ImportError:
        pass

    if sys.platform.startswith("win"):
        return WindowsPortMonitor()
    elif sys.platform.startswith("linux"):
        return LinuxPortMonitor()
    elif sys.platform.startswith("darwin"):
        return MacOSPortMonitor()
    return CrossPlatformPortMonitor()


# ---------------------------------------------------------------------------
# Helper Parsing Functions
# ---------------------------------------------------------------------------

def _normalize_address(addr: str) -> str:
    addr = addr.strip("[]").strip()
    if addr in ("*", "0.0.0.0"):
        return "0.0.0.0"
    if addr in ("::", "[::]"):
        return "::"
    if addr == "127.0.0.1":
        return "127.0.0.1"
    if addr in ("::1", "[::1]"):
        return "::1"
    return addr


def _parse_addr_port(endpoint: str) -> tuple[str, int, int]:
    """Parse strings like '0.0.0.0:80', '[::]:443', '127.0.0.1:3306', '*:8080'."""
    endpoint = endpoint.strip()
    if not endpoint:
        return "0.0.0.0", 0, 4

    if endpoint.startswith("["):
        match = re.match(r"\[([a-fA-F0-9:]+)\]:(\d+)", endpoint)
        if match:
            return match.group(1), int(match.group(2)), 6
    if endpoint.count(":") == 1:
        addr, port_str = endpoint.split(":")
        addr = _normalize_address(addr)
        port = int(port_str) if port_str.isdigit() else 0
        return addr, port, 4
    if endpoint.count(":") > 1:
        # IPv6 format like ':::80' or '::1:8080'
        last_colon = endpoint.rfind(":")
        addr = endpoint[:last_colon]
        port_str = endpoint[last_colon + 1 :]
        port = int(port_str) if port_str.isdigit() else 0
        return _normalize_address(addr), port, 6

    return "0.0.0.0", 0, 4


def _decode_hex_endpoint(hex_endpoint: str, ip_ver: int) -> tuple[str, int]:
    try:
        hex_ip, hex_port = hex_endpoint.split(":")
        port = int(hex_port, 16)
        if ip_ver == 4:
            # 4 bytes in little endian
            raw = bytes.fromhex(hex_ip)
            ip = socket.inet_ntop(socket.AF_INET, raw[::-1])
        else:
            raw = bytes.fromhex(hex_ip)
            ip = socket.inet_ntop(socket.AF_INET6, raw)
        return _normalize_address(ip), port
    except Exception:
        return "0.0.0.0", 0


def _find_pid_by_inode(inode: str) -> tuple[int | None, str]:
    if not inode or not os.path.exists("/proc"):
        return None, "UNKNOWN"
    try:
        socket_target = f"socket:[{inode}]"
        for pid_entry in os.listdir("/proc"):
            if not pid_entry.isdigit():
                continue
            fd_dir = os.path.join("/proc", pid_entry, "fd")
            if not os.path.isdir(fd_dir):
                continue
            try:
                for fd in os.listdir(fd_dir):
                    link = os.readlink(os.path.join(fd_dir, fd))
                    if link == socket_target:
                        pid = int(pid_entry)
                        comm_file = os.path.join("/proc", pid_entry, "comm")
                        proc_name = "UNKNOWN"
                        if os.path.exists(comm_file):
                            with open(comm_file, "r", encoding="utf-8") as cf:
                                proc_name = cf.read().strip()
                        return pid, proc_name
            except (PermissionError, FileNotFoundError, OSError):
                continue
    except Exception:
        pass
    return None, "UNKNOWN"


def _extract_ss_process(line: str) -> tuple[int | None, str]:
    # e.g. users:(("nginx",pid=1234,fd=6))
    match = re.search(r'users:\(\("([^"]+)",(?:pid=(\d+))?', line)
    if match:
        proc_name = match.group(1)
        pid_str = match.group(2)
        pid = int(pid_str) if pid_str and pid_str.isdigit() else None
        return pid, proc_name
    return None, "UNKNOWN"


def _deduplicate_sockets(sockets: list[DiscoveredSocket]) -> list[DiscoveredSocket]:
    seen: set[tuple[PortProtocol, str, int]] = set()
    unique: list[DiscoveredSocket] = []
    for s in sockets:
        key = (s.protocol, s.address, s.port)
        if key not in seen:
            seen.add(key)
            unique.append(s)
    return unique
