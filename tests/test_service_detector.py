import pytest

from netwatch.service_detector import COMMON_SERVICES, UNKNOWN, get_service_hint


@pytest.mark.parametrize("port,name", [
    (22, "ssh"), (80, "http"), (443, "https"), (445, "smb"), (3389, "rdp"), (8080, "http-proxy"),
])
def test_common_ports_have_conventional_names(port, name):
    assert get_service_hint(port) == name


@pytest.mark.parametrize("port", [1, 9999, 65535, 0, -1, 70000])
def test_unlisted_ports_are_unknown(port):
    assert get_service_hint(port) == UNKNOWN


@pytest.mark.parametrize("bad", [True, None, "22", 22.0])
def test_non_integer_input_is_unknown_not_an_error(bad):
    assert get_service_hint(bad) == UNKNOWN  # type: ignore[arg-type]


def test_table_is_well_formed():
    for port, name in COMMON_SERVICES.items():
        assert 1 <= port <= 65535
        assert name and name == name.lower() and " " not in name
        assert name != UNKNOWN


def test_default_ports_are_all_known_services():
    from config import DEFAULT_PORTS
    assert all(get_service_hint(p) != UNKNOWN for p in DEFAULT_PORTS)