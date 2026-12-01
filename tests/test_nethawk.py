"""Tests for parsing, service fingerprinting, and the async scanner against a
real listening socket on localhost.
"""

import socket
import threading

import pytest

from nethawk.targets import parse_hosts, parse_ports, TOP_PORTS, MAX_HOSTS
from nethawk.services import service_for_port, fingerprint
from nethawk.scanner import Scanner
from nethawk.report import to_json, to_html


# --- target parsing ---------------------------------------------------
def test_parse_hosts_cidr():
    hosts = parse_hosts("192.168.1.0/30")
    assert "192.168.1.1" in hosts and "192.168.1.2" in hosts


def test_parse_hosts_list_dedup():
    assert parse_hosts("a.com, b.com, a.com") == ["a.com", "b.com"]


def test_parse_hosts_rejects_huge_cidr():
    with pytest.raises(ValueError):
        parse_hosts("10.0.0.0/8")


def test_parse_ports_variants():
    assert parse_ports("top") == TOP_PORTS
    assert parse_ports("22,80,443") == [22, 80, 443]
    assert parse_ports("1-5") == [1, 2, 3, 4, 5]
    assert len(parse_ports("all")) == 65535


def test_parse_ports_rejects_bad():
    with pytest.raises(ValueError):
        parse_ports("70000")


# --- service fingerprinting ------------------------------------------
def test_service_for_port():
    assert service_for_port(22) == "ssh"
    assert service_for_port(65000) == "unknown"


def test_fingerprint_openssh():
    svc, product = fingerprint(22, "SSH-2.0-OpenSSH_8.9p1 Ubuntu")
    assert svc == "ssh"
    assert "OpenSSH" in product


def test_fingerprint_server_header():
    svc, product = fingerprint(80, "HTTP/1.1 200 OK\r\nServer: nginx/1.25.3\r\n")
    assert svc == "http"
    assert "nginx" in product


# --- live scan --------------------------------------------------------
@pytest.fixture
def banner_server():
    """A TCP server on localhost that greets with an SSH-like banner."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]

    def serve():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                break
            try:
                conn.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
            except OSError:
                pass
            conn.close()

    threading.Thread(target=serve, daemon=True).start()
    yield port
    srv.close()


def test_scan_detects_open_port_and_banner(banner_server):
    scanner = Scanner([banner_server], timeout=1.0, discovery=False)
    result = scanner.scan(["127.0.0.1"])
    host = result.hosts[0]
    assert host.up
    assert host.open_ports and host.open_ports[0].port == banner_server
    assert "OpenSSH" in host.open_ports[0].product


def test_scan_closed_port_marks_host_up():
    # A very likely-closed high port: connection refused => host is up, no open.
    scanner = Scanner([1], timeout=1.0, discovery=False)
    result = scanner.scan(["127.0.0.1"])
    assert result.hosts[0].up
    assert result.hosts[0].open_ports == []


def test_reports_render(banner_server):
    result = Scanner([banner_server], discovery=False).scan(["127.0.0.1"])
    assert '"hosts"' in to_json(result)
    assert "NetHawk" in to_html(result)
