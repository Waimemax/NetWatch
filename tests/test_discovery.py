"""Discovery tests. Real-socket tests touch only 127.0.0.0/8; everything else uses fakes."""

import errno
import threading
import time
from datetime import datetime, timezone
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

import pytest

from config import Settings
from netwatch.discovery import (
    DISCOVERY_PORTS,
    ConfirmationRequired,
    DiscoveryInterrupted,
    discover_hosts,
    parse_proc_net_arp,
    probe_host,
    read_arp_cache,
)
from netwatch.validator import ValidationError

IP = IPv4Address

ARP_SAMPLE = """\
IP address       HW type     Flags       HW address            Mask     Device
192.168.10.1     0x1         0x2         AA:BB:CC:00:00:01     *        eth0
192.168.10.7     0x1         0x0         00:00:00:00:00:00     *        eth0
192.168.10.9     0x1         0x2         00:00:00:00:00:00     *        eth0
192.168.10.20    0x1         0x6         aa:bb:cc:00:00:20     *        eth0
garbage line
999.1.1.1        0x1         0x2         aa:bb:cc:00:00:99     *        eth0
192.168.10.30    0x1         zz          aa:bb:cc:00:00:30     *        eth0
"""


def never_replies(host, port, timeout):
    raise TimeoutError()


def refuses(host, port, timeout):
    raise ConnectionRefusedError()


def accepts(host, port, timeout):
    return None


def no_arp():
    return {}


# ---- ARP parsing ----------------------------------------------------------

def test_parse_arp_keeps_only_complete_nonzero_entries():
    parsed = parse_proc_net_arp(ARP_SAMPLE)
    assert parsed == {
        IP("192.168.10.1"): "aa:bb:cc:00:00:01",   # lower-cased
        IP("192.168.10.20"): "aa:bb:cc:00:00:20",  # flags 0x6 still has the complete bit
    }


@pytest.mark.parametrize("text", ["", "header only\n", "\n\n", "a b\n"])
def test_parse_arp_tolerates_empty_and_junk(text):
    assert parse_proc_net_arp(text) == {}


def test_read_arp_cache_missing_file_returns_none(tmp_path):
    assert read_arp_cache(tmp_path / "does-not-exist") is None


def test_read_arp_cache_reads_a_file(tmp_path):
    f = tmp_path / "arp"
    f.write_text(ARP_SAMPLE)
    assert IP("192.168.10.1") in read_arp_cache(f)


# ---- probing one host -----------------------------------------------------

def test_refusal_counts_as_alive():
    evidence = probe_host(IP("10.0.0.5"), DISCOVERY_PORTS, 0.1, connector=refuses)
    assert "refused" in evidence and "replied" in evidence


def test_accepted_connection_counts_as_alive():
    assert "accepted" in probe_host(IP("10.0.0.5"), [80], 0.1, connector=accepts)


def test_timeouts_and_unreachable_prove_nothing():
    assert probe_host(IP("10.0.0.5"), DISCOVERY_PORTS, 0.1, connector=never_replies) is None

    def unreachable(host, port, timeout):
        raise OSError(errno.EHOSTUNREACH, "no route")
    assert probe_host(IP("10.0.0.5"), DISCOVERY_PORTS, 0.1, connector=unreachable) is None


def test_probe_continues_past_silent_ports_and_stops_at_first_reply():
    calls = []

    def connector(host, port, timeout):
        calls.append(port)
        if port == 22:
            raise ConnectionRefusedError()
        raise TimeoutError()

    evidence = probe_host(IP("10.0.0.5"), (80, 443, 22, 445), 0.1, connector=connector)
    assert "tcp/22" in evidence
    assert calls == [80, 443, 22]  # 445 never tried


def test_unexpected_exceptions_do_not_escape_probe():
    def buggy(host, port, timeout):
        raise RuntimeError("boom")
    assert probe_host(IP("10.0.0.5"), [80], 0.1, connector=buggy) is None


# ---- discovery over a network --------------------------------------------

def test_discovery_reports_only_hosts_with_evidence_sorted_by_ip():
    live = {IP("10.0.0.9"), IP("10.0.0.2")}

    def connector(host, port, timeout):
        if IP(host) in live:
            raise ConnectionRefusedError()
        raise TimeoutError()

    result = discover_hosts("10.0.0.0/28", connector=connector, arp_reader=no_arp)
    assert [o.ip_address for o in result.observations] == [IP("10.0.0.2"), IP("10.0.0.9")]
    assert result.hosts_probed == 14
    assert all(o.method == "tcp-connect" for o in result.observations)
    assert all(o.mac_address is None for o in result.observations)  # never guessed
    assert result.arp_available


def test_arp_adds_mac_and_catches_hosts_that_drop_all_probes():
    arp = {
        IP("10.0.0.2"): "aa:bb:cc:00:00:02",  # also answers TCP
        IP("10.0.0.5"): "aa:bb:cc:00:00:05",  # silent to TCP, but in ARP
        IP("10.9.9.9"): "aa:bb:cc:00:09:09",  # outside the target: must be ignored
    }

    def connector(host, port, timeout):
        if host == "10.0.0.2":
            raise ConnectionRefusedError()
        raise TimeoutError()

    result = discover_hosts("10.0.0.0/28", connector=connector, arp_reader=lambda: arp)
    by_ip = {o.ip_address: o for o in result.observations}
    assert set(by_ip) == {IP("10.0.0.2"), IP("10.0.0.5")}
    assert by_ip[IP("10.0.0.2")].method == "tcp-connect+arp-cache"
    assert by_ip[IP("10.0.0.2")].mac_address == "aa:bb:cc:00:00:02"
    assert by_ip[IP("10.0.0.5")].method == "arp-cache"
    assert "ARP" in by_ip[IP("10.0.0.5")].evidence


def test_unreadable_arp_table_is_reported_not_fatal():
    result = discover_hosts("10.0.0.0/30", connector=refuses, arp_reader=lambda: None)
    assert not result.arp_available
    assert len(result.observations) == 2


def test_observations_are_valid_models_with_aware_timestamps():
    result = discover_hosts("10.0.0.0/30", connector=refuses, arp_reader=no_arp)
    for obs in result.observations:
        assert obs.observed_at.tzinfo is not None
        assert obs.observed_at <= datetime.now(timezone.utc)


def test_single_host_target():
    result = discover_hosts("10.0.0.5", connector=refuses, arp_reader=no_arp)
    assert [o.ip_address for o in result.observations] == [IP("10.0.0.5")]
    assert result.hosts_probed == 1


def test_on_host_callback_fires_for_tcp_hits():
    seen = []
    discover_hosts("10.0.0.0/30", connector=refuses, arp_reader=no_arp, on_host=seen.append)
    assert sorted(seen) == [IP("10.0.0.1"), IP("10.0.0.2")]


# ---- real sockets, loopback only -----------------------------------------

def test_loopback_hosts_are_found_with_real_connections():
    result = discover_hosts("127.0.0.0/30", timeout=0.5, arp_reader=no_arp)
    assert [str(o.ip_address) for o in result.observations] == ["127.0.0.1", "127.0.0.2"]
    assert all("tcp-connect" in o.method for o in result.observations)


# ---- scope safety and limits ----------------------------------------------

@pytest.mark.parametrize("target", [
    "8.8.8.8", "8.8.8.0/24", "0.0.0.0/0", "224.0.0.0/24", "10.0.0.0/8", "not-a-network", "10.0.0.5/24",
])
def test_unsafe_targets_refused_before_any_connection(target):
    calls = []

    def connector(host, port, timeout):
        calls.append(host)

    with pytest.raises(ValidationError):
        discover_hosts(target, connector=connector, arp_reader=no_arp)
    assert calls == []


def test_large_range_requires_confirmation_and_is_blocked_without_it():
    calls = []

    def connector(host, port, timeout):
        calls.append(host)
        raise TimeoutError()

    with pytest.raises(ConfirmationRequired):
        discover_hosts("10.0.0.0/23", connector=connector, arp_reader=no_arp)  # 510 hosts
    assert calls == []
    result = discover_hosts("10.0.0.0/23", connector=connector, arp_reader=no_arp, confirmed=True, workers=50)
    assert result.hosts_probed == 510


def test_confirmation_error_is_a_validation_error():
    assert issubclass(ConfirmationRequired, ValidationError)


@pytest.mark.parametrize("kwargs", [
    {"timeout": 0}, {"timeout": 99}, {"timeout": "x"},
    {"workers": 0}, {"workers": 101}, {"workers": "many"},
    {"probe_ports": []}, {"probe_ports": [0]}, {"probe_ports": [70000]},
    {"probe_ports": list(range(1, 12))}, {"probe_ports": [True]},
])
def test_bad_options_rejected(kwargs):
    with pytest.raises(ValidationError):
        discover_hosts("10.0.0.0/30", connector=refuses, arp_reader=no_arp, **kwargs)


def test_custom_settings_limit_range_size():
    strict = Settings(max_targets=16, confirm_above_targets=8)
    with pytest.raises(ValidationError):
        discover_hosts("10.0.0.0/26", settings=strict, connector=refuses, arp_reader=no_arp)


# ---- concurrency and interruption ----------------------------------------

def test_concurrency_never_exceeds_worker_limit():
    lock = threading.Lock()
    active = peak = 0

    def connector(host, port, timeout):
        nonlocal active, peak
        with lock:
            active += 1
            peak = max(peak, active)
        time.sleep(0.005)
        with lock:
            active -= 1
        raise TimeoutError()

    discover_hosts("10.0.0.0/27", workers=3, connector=connector, arp_reader=no_arp, probe_ports=[80])
    assert 1 < peak <= 3


def test_stop_event_returns_partial_results():
    stop = threading.Event()
    seen = []

    def connector(host, port, timeout):
        seen.append(host)
        if len(seen) == 4:
            stop.set()
        raise ConnectionRefusedError()

    with pytest.raises(DiscoveryInterrupted) as info:
        discover_hosts("10.0.0.0/24", workers=1, connector=connector, arp_reader=no_arp, stop_event=stop)
    partial = info.value.partial_result
    assert 4 <= partial.hosts_probed < 254
    assert len(partial.observations) == partial.hosts_probed
    assert len(seen) < 254


def test_keyboard_interrupt_is_clean():
    import _thread
    fired = threading.Event()

    def connector(host, port, timeout):
        if host.endswith(".3") and not fired.is_set():
            fired.set()
            _thread.interrupt_main()
        time.sleep(0.02)
        raise TimeoutError()

    with pytest.raises(DiscoveryInterrupted):
        discover_hosts("10.0.0.0/24", workers=2, connector=connector, arp_reader=no_arp)
    assert not [t for t in threading.enumerate() if t.name.startswith("netwatch-scan")]