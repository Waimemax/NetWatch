"""Command-line interface (spec 10.2, 12).

Commands so far: `validate` (check input, no network) and `scan` (TCP connect
scan of one host). A command is not advertised until it is implemented and
tested; later milestones add discover, compare and history.
"""

from __future__ import annotations

import argparse
import sys
import time
from typing import Optional, Sequence

from config import DEFAULT_SETTINGS
from . import __version__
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

def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)  # argparse exits with code 2 on bad usage
    try:
        if args.command == "validate":
            return _run_validate(args)
        if args.command == "scan":
            return _run_scan(args)
        parser.error(f"unknown command {args.command!r}")  # pragma: no cover
    except ValidationError as error:
        print(f"error: {error}", file=sys.stderr)
        return EXIT_INVALID_INPUT
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return EXIT_INTERRUPTED
    return EXIT_OK  # pragma: no cover