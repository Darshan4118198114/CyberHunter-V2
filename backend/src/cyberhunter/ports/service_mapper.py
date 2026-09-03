"""Process and Service Identification Mapper.

Maps sockets to process trees, owners, and resolves services with
explicit confidence levels (confirmed, probable, unknown) and safe version
metadata without aggressive network probing.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from cyberhunter.domain.enums import PortProtocol, ServiceConfidence


@dataclass(frozen=True)
class ServiceIdentity:
    service_name: str
    confidence: ServiceConfidence
    version: str | None = None
    category: str = "general"
    is_sensitive: bool = False


# Well-known service signatures mapped by process binary name (High Confidence)
PROCESS_SIGNATURES: dict[str, tuple[str, str, bool]] = {
    # process_name_lower -> (service_name, category, is_sensitive)
    "mysqld": ("MySQL", "database", True),
    "mariadbd": ("MariaDB", "database", True),
    "postgres": ("PostgreSQL", "database", True),
    "postmaster": ("PostgreSQL", "database", True),
    "redis-server": ("Redis", "database", True),
    "mongod": ("MongoDB", "database", True),
    "memcached": ("Memcached", "database", True),
    "couchdb": ("CouchDB", "database", True),
    "sshd": ("OpenSSH", "remote_access", True),
    "nginx": ("Nginx HTTP Server", "web", False),
    "httpd": ("Apache HTTP Server", "web", False),
    "apache2": ("Apache HTTP Server", "web", False),
    "caddy": ("Caddy Web Server", "web", False),
    "traefik": ("Traefik Reverse Proxy", "web", False),
    "docker-proxy": ("Docker Proxy", "container", False),
    "containerd": ("Containerd", "container", False),
    "dockerd": ("Docker Engine", "container", False),
    "kubelet": ("Kubernetes Kubelet", "orchestration", True),
    "etcd": ("Etcd", "database", True),
    "named": ("BIND DNS Server", "dns", False),
    "dnsmasq": ("Dnsmasq", "dns", False),
    "smbd": ("Samba SMB Server", "file_sharing", True),
    "nfsd": ("NFS Server", "file_sharing", True),
    "rpcbind": ("RPCBind", "rpc", True),
    "cupsd": ("CUPS Print Server", "printing", False),
    "snmpd": ("SNMP Agent", "management", True),
    "systemd-resolved": ("systemd-resolved", "dns", False),
    "elastic": ("Elasticsearch", "search", True),
    "neo4j": ("Neo4j Graph Database", "database", True),
}

# Probable service associations by common default ports
PORT_FALLBACKS: dict[tuple[PortProtocol, int], tuple[str, str, bool]] = {
    (PortProtocol.tcp, 22): ("SSH", "remote_access", True),
    (PortProtocol.tcp, 23): ("Telnet", "remote_access", True),
    (PortProtocol.tcp, 25): ("SMTP", "mail", False),
    (PortProtocol.tcp, 53): ("DNS", "dns", False),
    (PortProtocol.udp, 53): ("DNS", "dns", False),
    (PortProtocol.tcp, 80): ("HTTP", "web", False),
    (PortProtocol.tcp, 110): ("POP3", "mail", False),
    (PortProtocol.tcp, 123): ("NTP", "time", False),
    (PortProtocol.udp, 123): ("NTP", "time", False),
    (PortProtocol.tcp, 135): ("Microsoft RPC", "rpc", True),
    (PortProtocol.tcp, 139): ("NetBIOS Session", "file_sharing", True),
    (PortProtocol.tcp, 143): ("IMAP", "mail", False),
    (PortProtocol.tcp, 161): ("SNMP", "management", True),
    (PortProtocol.udp, 161): ("SNMP", "management", True),
    (PortProtocol.tcp, 389): ("LDAP", "directory", True),
    (PortProtocol.tcp, 443): ("HTTPS", "web", False),
    (PortProtocol.tcp, 445): ("Microsoft SMB", "file_sharing", True),
    (PortProtocol.tcp, 636): ("LDAPS", "directory", True),
    (PortProtocol.tcp, 1433): ("Microsoft SQL Server", "database", True),
    (PortProtocol.tcp, 1521): ("Oracle DB", "database", True),
    (PortProtocol.tcp, 3306): ("MySQL", "database", True),
    (PortProtocol.tcp, 3389): ("Microsoft RDP", "remote_access", True),
    (PortProtocol.tcp, 5432): ("PostgreSQL", "database", True),
    (PortProtocol.tcp, 5900): ("VNC", "remote_access", True),
    (PortProtocol.tcp, 6379): ("Redis", "database", True),
    (PortProtocol.tcp, 7474): ("Neo4j HTTP", "database", True),
    (PortProtocol.tcp, 7687): ("Neo4j Bolt", "database", True),
    (PortProtocol.tcp, 8000): ("HTTP Dev Server", "web", False),
    (PortProtocol.tcp, 8080): ("HTTP Alternate", "web", False),
    (PortProtocol.tcp, 8443): ("HTTPS Alternate", "web", False),
    (PortProtocol.tcp, 9200): ("Elasticsearch", "search", True),
    (PortProtocol.tcp, 27017): ("MongoDB", "database", True),
}


class ProcessServiceMapper:
    """Identifies services and extracts safe metadata from process context."""

    def identify_service(
        self,
        protocol: PortProtocol,
        port: int,
        process_name: str,
        executable_path: str | None = None,
    ) -> ServiceIdentity:
        proc_clean = (process_name or "").lower().replace(".exe", "").strip()

        # 1. Process Signature Match (CONFIRMED)
        if proc_clean in PROCESS_SIGNATURES:
            svc_name, category, is_sensitive = PROCESS_SIGNATURES[proc_clean]
            version = self._extract_version_from_path_or_name(proc_clean, executable_path)
            return ServiceIdentity(
                service_name=svc_name,
                confidence=ServiceConfidence.confirmed,
                version=version,
                category=category,
                is_sensitive=is_sensitive,
            )

        # 2. Generic Script Interpreters (PROBABLE)
        if proc_clean in ("python", "python3", "python.exe", "uvicorn", "gunicorn"):
            version = self._extract_version_from_path_or_name(proc_clean, executable_path)
            svc_name = f"Python Web App (port {port})"
            return ServiceIdentity(
                service_name=svc_name,
                confidence=ServiceConfidence.probable,
                version=version,
                category="web",
                is_sensitive=False,
            )

        if proc_clean in ("node", "node.exe", "deno", "bun"):
            return ServiceIdentity(
                service_name=f"Node.js App (port {port})",
                confidence=ServiceConfidence.probable,
                category="web",
                is_sensitive=False,
            )

        if proc_clean in ("java", "javaw", "java.exe"):
            return ServiceIdentity(
                service_name=f"Java Application (port {port})",
                confidence=ServiceConfidence.probable,
                category="application",
                is_sensitive=False,
            )

        # 3. Known Port Fallback (PROBABLE if process is unknown/generic)
        if (protocol, port) in PORT_FALLBACKS:
            svc_name, category, is_sensitive = PORT_FALLBACKS[(protocol, port)]
            return ServiceIdentity(
                service_name=svc_name,
                confidence=ServiceConfidence.probable,
                category=category,
                is_sensitive=is_sensitive,
            )

        # 4. Unknown Custom Service (UNKNOWN)
        display_name = process_name if process_name and process_name != "UNKNOWN" else f"Custom Service ({port}/{protocol.value.upper()})"
        return ServiceIdentity(
            service_name=display_name,
            confidence=ServiceConfidence.unknown,
            category="custom",
            is_sensitive=False,
        )

    def _extract_version_from_path_or_name(
        self,
        process_name: str,
        executable_path: str | None,
    ) -> str | None:
        if not executable_path:
            return None
        # Safe heuristic regex for version numbers in path (e.g. /usr/lib/postgresql/16/bin/postgres)
        match = re.search(r"/(?:v|version-)?(\d+(?:\.\d+)+)/", executable_path, re.IGNORECASE)
        if match:
            return match.group(1)
        return None
