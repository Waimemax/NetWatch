"""Command-line interface (spec 10.2, 12).

Commands so far: `validate` (check input, no network), `scan` (TCP connect
scan of one host) and `discover` (find responding hosts on a network). A
command is not advertised until it is implemented and tested; later
milestones add compare and history.
"""

from __future__ import annotations

import argparse
import sys
import time
from typing import Optional, Sequence

from config import DEFAULT_SETTINGS
from . import __version__
from .discovery import (
    DISCOVERY_PORTS,
    DISCOVERY_TIMEOUT,
    DiscoveryInterrupted,
    DiscoveryResult,
    discover_hosts,
)
from .models import PortResult, PortState
from .port_scanner import ScanInterrupted, scan_ports
from .service_detector import get_service_hint
from .validator import (
    ValidationError,
    parse_host,
    parse_network,
    parse_ports,
    parse_timeout,
    parse_workers,
)

EXIT_OK = 0
EXIT_CANCELLED = 1
EXIT_INVALID_INPUT = 2
EXIT_INTERRUPTED = 130

# Above this many ports, list only open ports unless --show-all is given.
FULL_LISTING_LIMIT = 25

SAFE_USE_NOTICE = (
    "Use NetWatch only on networks and systems you own or are explicitly "
    "authorized to assess."
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netwatch",
        description="NetWatch - network discovery and monitoring for authorized lab use.",
        epilog=SAFE_USE_NOTICE,
    )
    parser.add_argument("--version", action="version", version=f"netwatch {__version__}")
    sub = parser.add_subparsers(dest="command", required=True, metavar="command")

    validate = sub.add_parser(
        "validate",
        help="check targets, ports, timeout and workers without scanning",
        description="Validate scan input and show how NetWatch interprets it. "
                    "Nothing is sent over the network.",
        epilog="Example: python main.py validate --network 192.168.10.0/24 --ports 22,80,443",
    )
    validate.add_argument("--network", metavar="CIDR", help="IPv4 address or CIDR range (e.g. 192.168.10.0/24)")
    validate.add_argument("--target", metavar="IP", help="single IPv4 address for a port scan")
    validate.add_argument("--ports", metavar="LIST", help="ports, e.g. 22,80,443 or 1-100")
    validate.add_argument("--timeout", metavar="SECONDS", help=f"per-connection timeout (default {DEFAULT_SETTINGS.default_timeout:g})")
    validate.add_argument("--workers", metavar="N", help=f"concurrent workers (default {DEFAULT_SETTINGS.default_workers})")

    scan = sub.add_parser(
        "scan",
        help="TCP connect scan of selected ports on one host",
        description="Test selected TCP ports on a single authorized host using ordinary "
                    "connection attempts. Only private/lab addresses are accepted by default.",
        epilog="Example: python main.py scan --target 127.0.0.1 --ports 22,80,8000\n" + SAFE_USE_NOTICE,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    scan.add_argument("--target", metavar="IP", required=True, help="single IPv4 address to scan")
    scan.add_argument("--ports", metavar="LIST", help="ports, e.g. 22,80,443 or 1-100 (default: a short list of common ports)")
    scan.add_argument("--timeout", metavar="SECONDS", help=f"per-connection timeout (default {DEFAULT_SETTINGS.default_timeout:g})")
    scan.add_argument("--workers", metavar="N", help=f"concurrent workers (default {DEFAULT_SETTINGS.default_workers})")
    scan.add_argument("--show-all", action="store_true", help=f"list every port, not just open ones (automatic for {FULL_LISTING_LIMIT} ports or fewer)")

    discover = sub.add_parser(
        "discover",
        help="find responding hosts on a network",
        description="Find hosts that answer on an authorized IPv4 network using ordinary TCP "
                    "connection attempts and the operating system's ARP table. No special "
                    "privileges are needed. Silent hosts are not listed.",
        epilog="Example: python main.py discover --network 192.168.10.0/24\n" + SAFE_USE_NOTICE,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    discover.add_argument("--network", metavar="CIDR", required=True, help="IPv4 address or CIDR range (e.g. 192.168.10.0/24)")
    discover.add_argument("--timeout", metavar="SECONDS", help=f"per-probe timeout (default {DISCOVERY_TIMEOUT:g})")
    discover.add_argument("--workers", metavar="N", help=f"concurrent workers (default {DEFAULT_SETTINGS.default_workers})")
    discover.add_argument("--yes", action="store_true", help="confirm a large range without prompting")
    return parser


# --------------------------------------------------------------------------
# validate
# --------------------------------------------------------------------------

def _format_ports(ports: tuple[int, ...], shown: int = 10) -> str:
    head = ", ".join(str(p) for p in ports[:shown])
    return head if len(ports) <= shown else f"{head}, ... ({len(ports)} total)"


def _run_validate(args: argparse.Namespace) -> int:
    if not any((args.network, args.target, args.ports, args.timeout, args.workers)):
        raise ValidationError("Nothing to validate; give at least one of --network, --target, --ports, --timeout or --workers.")

    if args.network is not None:
        target = parse_network(args.network)
        print(f"Network:   {target.network} ({target.host_count:,} host{'s' if target.host_count != 1 else ''})")
        if target.needs_confirmation:
            print("           Note: this range is large and would need explicit confirmation before scanning.")
    if args.target is not None:
        print(f"Target:    {parse_host(args.target)}")
    if args.ports is not None:
        ports = parse_ports(args.ports)
        print(f"Ports:     {len(ports)} ({_format_ports(ports)})")
    if args.timeout is not None:
        print(f"Timeout:   {parse_timeout(args.timeout):g} s")
    if args.workers is not None:
        print(f"Workers:   {parse_workers(args.workers)}")
    print("Result:    input is valid (nothing was sent over the network).")
    return EXIT_OK


# --------------------------------------------------------------------------
# scan
# --------------------------------------------------------------------------

def _latency(result: PortResult) -> str:
    return "-" if result.latency_ms is None else f"{result.latency_ms:.1f} ms"


def _print_results(results: list[PortResult], total_ports: int, show_all: bool) -> None:
    listing = results if (show_all or total_ports <= FULL_LISTING_LIMIT) \
        else [r for r in results if r.state is PortState.OPEN]

    if listing:
        print(f"{'PORT':<7}{'STATE':<13}{'SERVICE HINT':<18}LATENCY")
        for r in listing:
            print(f"{r.port:<7}{r.state.value:<13}{r.service_hint:<18}{_latency(r)}")
    else:
        print("No open ports found among the ports checked.")

    counts: dict[str, int] = {}
    for r in results:
        counts[r.state.value] = counts.get(r.state.value, 0) + 1
    summary = ", ".join(f"{n} {state}" for state, n in sorted(counts.items(), key=lambda kv: -kv[1]))
    print(f"\nChecked {len(results)} of {total_ports} port(s): {summary or 'none'}.")


def _run_scan(args: argparse.Namespace) -> int:
    ip = parse_host(args.target)
    ports = parse_ports(args.ports) if args.ports is not None else DEFAULT_SETTINGS.default_ports
    timeout = parse_timeout(args.timeout) if args.timeout is not None else DEFAULT_SETTINGS.default_timeout
    workers = parse_workers(args.workers) if args.workers is not None else DEFAULT_SETTINGS.default_workers

    print(f"Scanning {ip} - {len(ports)} port(s), timeout {timeout:g}s, {workers} worker(s)")
    print("Reminder: scan only systems you are authorized to test.\n")

    started = time.perf_counter()
    interrupted = False
    try:
        results = scan_ports(ip, ports, timeout, workers, service_lookup=get_service_hint)
    except ScanInterrupted as stop:
        results, interrupted = stop.partial_results, True
    elapsed = time.perf_counter() - started

    if interrupted:
        print("\nInterrupted - showing the ports completed so far.\n", file=sys.stderr)
    _print_results(results, len(ports), args.show_all)
    print(f"Duration: {elapsed:.2f} s")
    print("Note: service names are conventional hints from the port number, not verified.")
    print("      'no_response' means the attempt timed out; it does not prove a firewall.")
    return EXIT_INTERRUPTED if interrupted else EXIT_OK


# --------------------------------------------------------------------------
# discover
# --------------------------------------------------------------------------

def _confirm(question: str) -> bool:
    """Ask the user a yes/no question. Refuses outright when there is no terminal."""
    if not sys.stdin.isatty():
        raise ValidationError(
            "This range needs confirmation but no terminal is available. "
            "Re-run interactively, or pass --yes if you are authorized to scan it."
        )
    try:
        return input(question).strip().lower() in ("y", "yes")
    except EOFError:
        return False


def _print_discovery(result: DiscoveryResult, host_total: int) -> None:
    if result.observations:
        print(f"{'IP ADDRESS':<17}{'MAC ADDRESS':<20}{'METHOD':<24}EVIDENCE")
        for obs in result.observations:
            print(f"{str(obs.ip_address):<17}{obs.mac_address or '-':<20}{obs.method:<24}{obs.evidence}")
    else:
        print("No responding hosts were observed.")
    print(f"\nObserved {len(result.observations)} host(s) after probing {result.hosts_probed} of {host_total}.")
    if not result.arp_available:
        print("Note: the OS ARP table could not be read, so only TCP evidence was used.")


def _run_discover(args: argparse.Namespace) -> int:
    target = parse_network(args.network)
    if target.needs_confirmation and not args.yes:
        question = (f"{target.network} contains {target.host_count:,} hosts. "
                    "Scan it? You must be authorized to do so. [y/N] ")
        if not _confirm(question):
            print("Cancelled; nothing was scanned.")
            return EXIT_CANCELLED

    timeout = parse_timeout(args.timeout) if args.timeout is not None else DISCOVERY_TIMEOUT
    workers = parse_workers(args.workers) if args.workers is not None else DEFAULT_SETTINGS.default_workers
    ports = ", ".join(str(p) for p in DISCOVERY_PORTS)
    print(f"Discovering hosts on {target.network} - {target.host_count:,} host(s), "
          f"probe ports {ports}, timeout {timeout:g}s, {workers} worker(s)")
    print("Reminder: scan only networks you are authorized to test.\n")

    started = time.perf_counter()
    interrupted = False
    try:
        result = discover_hosts(target.network, timeout, workers, confirmed=True)
    except DiscoveryInterrupted as stop:
        result, interrupted = stop.partial_result, True
    elapsed = time.perf_counter() - started

    if interrupted:
        print("\nInterrupted - showing the hosts found so far.\n", file=sys.stderr)
    _print_discovery(result, target.host_count)
    print(f"Duration: {elapsed:.2f} s")
    print("Note: hosts not listed were NOT observed. They may be offline, or simply not answer")
    print("      these probes, so absence from this list is not proof that a host is absent.")
    return EXIT_INTERRUPTED if interrupted else EXIT_OK


# --------------------------------------------------------------------------

def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)  # argparse exits with code 2 on bad usage
    try:
        if args.command == "validate":
            return _run_validate(args)
        if args.command == "scan":
            return _run_scan(args)
        if args.command == "discover":
            return _run_discover(args)
        parser.error(f"unknown command {args.command!r}")  # pragma: no cover
    except ValidationError as error:
        print(f"error: {error}", file=sys.stderr)
        return EXIT_INVALID_INPUT
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return EXIT_INTERRUPTED
    return EXIT_OK  # pragma: no cover