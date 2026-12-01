"""CLI tests for the validate and scan commands (no external network)."""

import socket

import pytest

from netwatch import cli
from netwatch.cli import EXIT_INTERRUPTED, EXIT_INVALID_INPUT, EXIT_OK, main
from netwatch.models import PortResult, PortState
from netwatch.port_scanner import ScanInterrupted


@pytest.fixture
def listener():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(8)
    yield server.getsockname()[1]
    server.close()


@pytest.fixture
def closed_port():
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


def test_version(capsys):
    with pytest.raises(SystemExit) as exit_info:
        main(["--version"])
    assert exit_info.value.code == 0
    assert "netwatch" in capsys.readouterr().out


def test_no_command_is_a_usage_error():
    with pytest.raises(SystemExit) as exit_info:
        main([])
    assert exit_info.value.code == 2


# ---- validate -------------------------------------------------------------

def test_validate_ok(capsys):
    code = main(["validate", "--network", "192.168.10.0/24", "--ports", "22,80", "--timeout", "0.5", "--workers", "10"])
    out = capsys.readouterr().out
    assert code == EXIT_OK
    assert "254 hosts" in out and "nothing was sent" in out


def test_validate_bad_input_exits_2(capsys):
    assert main(["validate", "--network", "8.8.8.8"]) == EXIT_INVALID_INPUT
    assert "error:" in capsys.readouterr().err


def test_validate_requires_something(capsys):
    assert main(["validate"]) == EXIT_INVALID_INPUT


# ---- scan -----------------------------------------------------------------

def test_scan_shows_open_and_closed_ports(capsys, listener, closed_port):
    code = main(["scan", "--target", "127.0.0.1", "--ports", f"{listener},{closed_port}", "--timeout", "1"])
    out = capsys.readouterr().out
    assert code == EXIT_OK
    assert "PORT" in out and "STATE" in out
    assert f"{listener}" in out and "open" in out and "closed" in out
    assert "conventional hints" in out
    assert "1 open" in out and "1 closed" in out


def test_scan_uses_service_hints(capsys):
    # Port 22/80 are almost certainly closed on the test host; the hint still shows.
    main(["scan", "--target", "127.0.0.1", "--ports", "22,80", "--timeout", "0.5"])
    out = capsys.readouterr().out
    assert "ssh" in out and "http" in out


def test_scan_default_ports_when_none_given(capsys):
    code = main(["scan", "--target", "127.0.0.1", "--timeout", "0.3"])
    assert code == EXIT_OK
    assert "14 port(s)" in capsys.readouterr().out


@pytest.mark.parametrize("argv", [
    ["scan", "--target", "8.8.8.8", "--ports", "80"],
    ["scan", "--target", "192.168.1.0/24", "--ports", "80"],
    ["scan", "--target", "127.0.0.1", "--ports", "0"],
    ["scan", "--target", "127.0.0.1", "--ports", "1-65535"],
    ["scan", "--target", "127.0.0.1", "--ports", "80", "--timeout", "abc"],
    ["scan", "--target", "127.0.0.1", "--ports", "80", "--workers", "9999"],
])
def test_scan_rejects_unsafe_input_with_exit_2(argv, capsys):
    assert main(argv) == EXIT_INVALID_INPUT
    captured = capsys.readouterr()
    assert "error:" in captured.err
    assert "Scanning" not in captured.out  # nothing was attempted


def test_scan_requires_target():
    with pytest.raises(SystemExit) as exit_info:
        main(["scan", "--ports", "80"])
    assert exit_info.value.code == 2


def test_large_scans_list_only_open_ports_unless_show_all(capsys, listener):
    ports = f"{listener},1-40"  # 41 ports > FULL_LISTING_LIMIT
    # Exclude an accidental collision of the random port with 1-40 (practically impossible).
    main(["scan", "--target", "127.0.0.1", "--ports", ports, "--timeout", "0.3", "--workers", "50"])
    out = capsys.readouterr().out
    assert f"{listener}" in out and " closed " not in out.split("Checked")[0]

    main(["scan", "--target", "127.0.0.1", "--ports", ports, "--timeout", "0.3", "--workers", "50", "--show-all"])
    assert " closed " in capsys.readouterr().out.split("Checked")[0]


def test_interrupted_scan_prints_partial_results_and_exits_130(monkeypatch, capsys):
    from ipaddress import IPv4Address
    from datetime import datetime, timezone

    partial = [PortResult(IPv4Address("127.0.0.1"), 22, PortState.CLOSED, datetime.now(timezone.utc))]

    def fake_scan(*args, **kwargs):
        raise ScanInterrupted(partial)

    monkeypatch.setattr(cli, "scan_ports", fake_scan)
    code = main(["scan", "--target", "127.0.0.1", "--ports", "22,80,443"])
    captured = capsys.readouterr()
    assert code == EXIT_INTERRUPTED
    assert "Interrupted" in captured.err
    assert "Checked 1 of 3 port(s)" in captured.out


# ---- discover -------------------------------------------------------------

def test_discover_loopback_end_to_end(capsys):
    code = main(["discover", "--network", "127.0.0.0/30", "--timeout", "0.5"])
    out = capsys.readouterr().out
    assert code == EXIT_OK
    assert "127.0.0.1" in out and "127.0.0.2" in out
    assert "tcp-connect" in out
    assert "NOT observed" in out  # the honesty note is always shown


@pytest.mark.parametrize("argv", [
    ["discover", "--network", "8.8.8.0/24"],
    ["discover", "--network", "10.0.0.0/8"],
    ["discover", "--network", "garbage"],
    ["discover", "--network", "127.0.0.1", "--workers", "9999"],
    ["discover", "--network", "127.0.0.1", "--timeout", "0"],
])
def test_discover_rejects_unsafe_input_with_exit_2(argv, capsys):
    assert main(argv) == EXIT_INVALID_INPUT
    captured = capsys.readouterr()
    assert "error:" in captured.err
    assert "Discovering" not in captured.out


def test_discover_large_range_refused_without_terminal_or_yes(capsys, monkeypatch):
    called = []
    monkeypatch.setattr(cli, "discover_hosts", lambda *a, **k: called.append(1))
    monkeypatch.setattr("sys.stdin", type("NoTty", (), {"isatty": lambda self: False})())
    assert main(["discover", "--network", "10.0.0.0/23"]) == EXIT_INVALID_INPUT
    assert "--yes" in capsys.readouterr().err
    assert called == []


def test_discover_large_range_prompt_declined_scans_nothing(capsys, monkeypatch):
    called = []
    monkeypatch.setattr(cli, "discover_hosts", lambda *a, **k: called.append(1))
    monkeypatch.setattr(cli, "_confirm", lambda question: False)
    assert main(["discover", "--network", "10.0.0.0/23"]) == cli.EXIT_CANCELLED
    assert "nothing was scanned" in capsys.readouterr().out
    assert called == []


def test_discover_large_range_runs_when_confirmed(capsys, monkeypatch):
    from netwatch.discovery import DiscoveryResult
    seen = {}

    def fake(network, timeout, workers, **kwargs):
        seen["confirmed"] = kwargs.get("confirmed")
        return DiscoveryResult((), 510, (80,), True)

    monkeypatch.setattr(cli, "discover_hosts", fake)
    assert main(["discover", "--network", "10.0.0.0/23", "--yes"]) == EXIT_OK
    assert seen["confirmed"] is True
    assert "No responding hosts" in capsys.readouterr().out


def test_interrupted_discovery_prints_partial_results_and_exits_130(monkeypatch, capsys):
    from datetime import datetime, timezone
    from ipaddress import IPv4Address
    from netwatch.discovery import DiscoveryInterrupted, DiscoveryResult
    from netwatch.models import HostObservation

    obs = HostObservation(IPv4Address("10.0.0.2"), "tcp-connect", datetime.now(timezone.utc), evidence="x")

    def fake(*args, **kwargs):
        raise DiscoveryInterrupted(DiscoveryResult((obs,), 5, (80,), True))

    monkeypatch.setattr(cli, "discover_hosts", fake)
    code = main(["discover", "--network", "10.0.0.0/28"])
    captured = capsys.readouterr()
    assert code == EXIT_INTERRUPTED
    assert "Interrupted" in captured.err
    assert "10.0.0.2" in captured.out