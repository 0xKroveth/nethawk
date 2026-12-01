"""Service identification: port-to-name map plus banner fingerprinting."""

from __future__ import annotations

import re

PORT_SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap",
    161: "snmp", 389: "ldap", 443: "https", 445: "smb", 465: "smtps",
    587: "submission", 631: "ipp", 636: "ldaps", 993: "imaps", 995: "pop3s",
    1080: "socks", 1433: "mssql", 1521: "oracle", 1723: "pptp", 2049: "nfs",
    2222: "ssh-alt", 2375: "docker", 2376: "docker-tls", 3000: "http-dev",
    3306: "mysql", 3389: "rdp", 5000: "http-dev", 5432: "postgresql",
    5601: "kibana", 5900: "vnc", 5984: "couchdb", 6379: "redis",
    7001: "weblogic", 8000: "http-alt", 8008: "http-alt", 8080: "http-proxy",
    8081: "http-alt", 8088: "http-alt", 8443: "https-alt", 8888: "http-alt",
    9000: "http-alt", 9042: "cassandra", 9090: "http-alt", 9200: "elasticsearch",
    11211: "memcached", 15672: "rabbitmq", 27017: "mongodb", 50000: "db2",
}

# (service product, regex) applied to the banner to refine identification.
_BANNER_SIGS = [
    ("OpenSSH", re.compile(r"SSH-[\d.]+-OpenSSH[_-]([\w.]+)", re.I)),
    ("SSH", re.compile(r"SSH-([\d.]+)", re.I)),
    ("nginx", re.compile(r"(?:Server:\s*)?nginx/?([\d.]+)?", re.I)),
    ("Apache", re.compile(r"(?:Server:\s*)?Apache/?([\d.]+)?", re.I)),
    ("Microsoft-IIS", re.compile(r"Server:\s*Microsoft-IIS/([\d.]+)", re.I)),
    ("vsftpd", re.compile(r"\(vsFTPd ([\d.]+)\)", re.I)),
    ("ProFTPD", re.compile(r"ProFTPD ([\d.]+)", re.I)),
    ("Postfix", re.compile(r"ESMTP Postfix", re.I)),
    ("Exim", re.compile(r"ESMTP Exim ([\d.]+)", re.I)),
    ("MySQL", re.compile(r"([\d]+\.[\d.]+)-.*mysql|mysql_native_password", re.I)),
    ("MariaDB", re.compile(r"([\d.]+)-MariaDB", re.I)),
    ("Redis", re.compile(r"redis_version:([\d.]+)", re.I)),
    ("Redis", re.compile(r"-NOAUTH|-DENIED Redis", re.I)),
    ("RabbitMQ", re.compile(r"RabbitMQ", re.I)),
    ("Elastic", re.compile(r'"cluster_name"', re.I)),
]

# HTTP ports we send a GET to for a Server header.
HTTP_PORTS = {80, 591, 3000, 5000, 8000, 8008, 8080, 8081, 8088, 8888, 9000, 9090}


def service_for_port(port: int) -> str:
    return PORT_SERVICES.get(port, "unknown")


def fingerprint(port: int, banner: str) -> tuple[str, str]:
    """Return (service, product/version) best-guessed from the port and banner."""
    service = service_for_port(port)
    if not banner:
        return service, ""
    for product, pattern in _BANNER_SIGS:
        m = pattern.search(banner)
        if m:
            version = (m.group(1) if m.groups() and m.group(1) else "").strip()
            return service, f"{product} {version}".strip()
    # Fall back to a Server: header if present.
    m = re.search(r"(?im)^server:\s*(.+)$", banner)
    if m:
        return service, m.group(1).strip()[:60]
    return service, ""
