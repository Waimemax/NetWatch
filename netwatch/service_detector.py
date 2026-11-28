"""Conventional service hints for TCP ports (spec 10.7, FR-11).

A hint is a guess from the port NUMBER alone (22 -> "ssh"). It is not verified:
any program can listen on any port. Reports must present these as hints, never
as confirmed service identification, and this module never touches the network.
"""

from __future__ import annotations

UNKNOWN = "unknown"

# Conventional IANA-style assignments for commonly seen TCP ports.
COMMON_SERVICES: dict[int, str] = {
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    67: "dhcp",
    80: "http",
    110: "pop3",
    111: "rpcbind",
    123: "ntp",
    135: "msrpc",
    139: "netbios-ssn",
    143: "imap",
    161: "snmp",
    389: "ldap",
    443: "https",
    445: "smb",
    465: "smtps",
    514: "syslog",
    587: "smtp-submission",
    631: "ipp",
    636: "ldaps",
    993: "imaps",
    995: "pop3s",
    1433: "mssql",
    1521: "oracle",
    2049: "nfs",
    3306: "mysql",
    3389: "rdp",
    5432: "postgresql",
    5900: "vnc",
    6379: "redis",
    8000: "http-alt",
    8080: "http-proxy",
    8443: "https-alt",
    27017: "mongodb",
}


def get_service_hint(port: int) -> str:
    """Return the conventional service name for a port, or "unknown"."""
    if isinstance(port, bool) or not isinstance(port, int):
        return UNKNOWN
    return COMMON_SERVICES.get(port, UNKNOWN)