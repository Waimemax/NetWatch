"""Host discovery (spec 10.4, 13.1; FR-04, FR-05, FR-06, NFR-02, NFR-03).

Finds hosts that answer on a network, without special privileges, using two
kinds of evidence:

  tcp-connect  A few ordinary TCP connection attempts per host. Either an
               accepted connection OR an active refusal proves the host is up,
               because a refusal is a reply sent by that host. A timeout proves
               nothing.
  arp-cache    The operating system's neighbour (ARP) table, read after probing.
               A complete entry means the host answered at the link layer, even
               if it silently drops every TCP probe. Local subnet only.

Honest limits: a host that is off, on another subnet and filtering all probed
ports, or otherwise silent will NOT be listed. "Not observed" never means
"offline" or "absent", and reports must say so (see FR-17).

Every host is labelled with the evidence that observed it; MAC addresses come
only from the ARP table and are never guessed.
"""

from __future__ import annotations

import logging
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timezone
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from typing import Callable, Iterable, Optional, Union

from config import DEFAULT_SETTINGS, Settings
from .models import HostObservation, PortState
from .port_scanner import Connector, _join_stragglers, _scan_counter, classify_connect_error, tcp_connect
from .validator import ValidationError, parse_network, parse_timeout, parse_workers

logger = logging.getLogger(__name__)

# Few and common on purpose: enough to elicit a reply from most hosts without
# generating much traffic. At most MAX_PROBE_PORTS may ever be used.
DISCOVERY_PORTS: tuple[int, ...] = (80, 443, 22, 445, 139)
MAX_PROBE_PORTS = 10
DISCOVERY_TIMEOUT = 0.5  # seconds per probe; shorter than a port scan's default

ARP_CACHE_PATH = Path("/proc/net/arp")
_ARP_COMPLETE_FLAG = 0x2
_NULL_MAC = "00:00:00:00:00:00"

ArpReader = Callable[[], Optional[dict[IPv4Address, str]]]


class ConfirmationRequired(ValidationError):
    """The range is larger than the confirmation threshold (FR-03).

    Raised so that library callers cannot skip the confirmation the CLI shows.
    Pass confirmed=True only after the user has agreed.
    """


class DiscoveryInterrupted(Exception):
    """Discovery was stopped early. `partial_result` holds what was found so far."""

    def __init__(self, partial_result: "DiscoveryResult") -> None:
        super().__init__(f"Discovery interrupted after probing {partial_result.hosts_probed} host(s).")
        self.partial_result = partial_result


@dataclass(frozen=True)
class DiscoveryResult:
    observations: tuple[HostObservation, ...]
    hosts_probed: int
    probe_ports: tuple[int, ...]
    arp_available: bool  # False when the OS neighbour table could not be read


# --------------------------------------------------------------------------
# ARP / neighbour table
# --------------------------------------------------------------------------

def parse_proc_net_arp(text: str) -> dict[IPv4Address, str]:
    """Parse the contents of /proc/net/arp into {ip: mac} for complete entries.

    Incomplete entries (flag 0x2 not set), all-zero MACs, the header and any
    malformed line are skipped; a bad line never raises.
    """
    entries: dict[IPv4Address, str] = {}
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 4:
            continue
        ip_text, _hw_type, flags_text, mac_text = parts[:4]
        try:
            ip = IPv4Address(ip_text)
            flags = int(flags_text, 16)
        except ValueError:
            continue
        mac = mac_text.lower()
        if not flags & _ARP_COMPLETE_FLAG or mac == _NULL_MAC:
            continue
        entries[ip] = mac
    return entries


def read_arp_cache(path: Path = ARP_CACHE_PATH) -> Optional[dict[IPv4Address, str]]:
    """Read the OS ARP table. Returns None where it is unavailable (non-Linux)."""
    try:
        return parse_proc_net_arp(path.read_text(encoding="ascii", errors="replace"))
    except OSError:
        logger.info("ARP table not readable at %s; relying on TCP evidence only", path)
        return None


# --------------------------------------------------------------------------
# probing
# --------------------------------------------------------------------------

def probe_host(
    ip: IPv4Address,
    ports: Iterable[int],
    timeout: float,
    *,
    connector: Connector = tcp_connect,
    stop: Optional[threading.Event] = None,
) -> Optional[str]:
    """Probe one host. Returns evidence text if it replied, else None.

    Stops at the first conclusive reply, so live hosts cost one or two attempts.
    """
    for port in ports:
        if stop is not None and stop.is_set():
            return None
        try:
            connector(str(ip), port, timeout)
            return f"tcp/{port} accepted the connection"
        except Exception as error:  # a per-host failure must not stop discovery
            if classify_connect_error(error) is PortState.CLOSED:
                return f"tcp/{port} refused the connection (the host replied)"
    return None


def _build_observations(
    tcp_evidence: dict[IPv4Address, str],
    arp: Optional[dict[IPv4Address, str]],
    network: IPv4Network,
    now: datetime,
) -> tuple[HostObservation, ...]:
    arp_in_scope = {ip: mac for ip, mac in (arp or {}).items() if ip in network}
    observations = []
    for ip in sorted(set(tcp_evidence) | set(arp_in_scope)):
        methods, evidence = [], []
        if ip in tcp_evidence:
            methods.append("tcp-connect")
            evidence.append(tcp_evidence[ip])
        if ip in arp_in_scope:
            methods.append("arp-cache")
            evidence.append("complete entry in the OS ARP table")
        observations.append(HostObservation(
            ip_address=ip,
            method="+".join(methods),
            observed_at=now,
            mac_address=arp_in_scope.get(ip),
            evidence="; ".join(evidence),
        ))
    return tuple(observations)


def _validate_probe_ports(ports: Iterable[int]) -> tuple[int, ...]:
    result = tuple(ports)
    if not result or len(result) > MAX_PROBE_PORTS:
        raise ValidationError(f"Discovery uses between 1 and {MAX_PROBE_PORTS} probe ports.")
    for port in result:
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65_535:
            raise ValidationError(f"Invalid probe port {port!r}; ports must be 1 to 65535.")
    return result


def discover_hosts(
    network: Union[str, IPv4Network],
    timeout: Union[str, int, float, None] = None,
    workers: Union[str, int, None] = None,
    settings: Settings = DEFAULT_SETTINGS,
    *,
    confirmed: bool = False,
    probe_ports: Iterable[int] = DISCOVERY_PORTS,
    stop_event: Optional[threading.Event] = None,
    connector: Connector = tcp_connect,
    arp_reader: ArpReader = read_arp_cache,
    on_host: Optional[Callable[[IPv4Address], None]] = None,
) -> DiscoveryResult:
    """Discover responding hosts on one authorized IPv4 network.

    Re-validates scope and limits itself. Raises ValidationError for unsafe
    input, ConfirmationRequired for ranges above the confirmation threshold
    unless confirmed=True, and DiscoveryInterrupted (with partial results) when
    stopped by Ctrl+C or stop_event.
    """
    target = parse_network(str(network), settings)
    if target.needs_confirmation and not confirmed:
        raise ConfirmationRequired(
            f"{target.network} contains {target.host_count:,} hosts, which is more than "
            f"{settings.confirm_above_targets:,}. Explicit confirmation is required."
        )
    timeout_s = DISCOVERY_TIMEOUT if timeout is None else parse_timeout(timeout, settings)
    worker_count = settings.default_workers if workers is None else parse_workers(workers, settings)
    ports = _validate_probe_ports(probe_ports)

    hosts = list(target.network.hosts())  # bounded by max_targets
    stop = stop_event if stop_event is not None else threading.Event()

    def task(ip: IPv4Address) -> Optional[tuple[IPv4Address, Optional[str]]]:
        if stop.is_set():
            return None
        evidence = probe_host(ip, ports, timeout_s, connector=connector, stop=stop)
        if evidence is not None and on_host is not None:
            on_host(ip)
        return ip, evidence

    logger.info("Discovery started: %s, %d host(s), timeout=%gs, workers=%d",
                target.network, len(hosts), timeout_s, worker_count)

    prefix = f"netwatch-scan-{next(_scan_counter)}"
    executor = ThreadPoolExecutor(max_workers=min(worker_count, len(hosts)), thread_name_prefix=prefix)
    futures = []
    interrupted = False
    try:
        for ip in hosts:  # submission is inside the try so Ctrl+C here is clean too
            futures.append(executor.submit(task, ip))
        for future in as_completed(futures):
            future.result()
    except KeyboardInterrupt:
        stop.set()
        interrupted = True
    finally:
        executor.shutdown(wait=True, cancel_futures=True)
        _join_stragglers(prefix, timeout_s + 1.0)

    finished = [f.result() for f in futures if f.done() and not f.cancelled() and f.result() is not None]
    tcp_evidence = {ip: ev for ip, ev in finished if ev is not None}

    # Read the ARP table last so it includes entries created by our own probes.
    arp = arp_reader()
    observations = _build_observations(tcp_evidence, arp, target.network, datetime.now(timezone.utc))
    result = DiscoveryResult(
        observations=observations,
        hosts_probed=len(finished),
        probe_ports=ports,
        arp_available=arp is not None,
    )

    if interrupted or len(finished) < len(hosts):
        logger.warning("Discovery interrupted: %d of %d host(s) probed", len(finished), len(hosts))
        raise DiscoveryInterrupted(result)
    logger.info("Discovery finished: %d of %d host(s) observed", len(observations), len(hosts))
    return result