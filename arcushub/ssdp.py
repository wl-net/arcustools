"""SSDP/UPnP discovery for Arcus hubs."""

import re
import socket
import subprocess

SSDP_ADDR = "239.255.255.250"
SSDP_PORT = 1900

MSEARCH = (
    "M-SEARCH * HTTP/1.1\r\n"
    f"HOST: {SSDP_ADDR}:{SSDP_PORT}\r\n"
    'MAN: "ssdp:discover"\r\n'
    "MX: 3\r\n"
    "ST: ssdp:all\r\n"
    "\r\n"
)


# ifconfig on macOS and Linux, old and new, and `ip -o addr`; "inet " leaves out inet6
_INET = re.compile(r"\binet (?:addr:)?(\d{1,3}(?:\.\d{1,3}){3})")


def discover(timeout: float = 5.0) -> list[dict]:
    """Send an SSDP M-SEARCH out of every IPv4 interface and return the parsed responses.

    Each response is a dict with the IP and all headers (lowercased keys).
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.settimeout(timeout)
        _send_msearch(sock)

        responses = []
        while True:
            try:
                data, (ip, _port) = sock.recvfrom(4096)
            except socket.timeout:
                break
            headers = _parse_response(data.decode(errors="replace"))
            headers["_ip"] = ip
            responses.append(headers)
        return responses
    finally:
        sock.close()


def _send_msearch(sock) -> None:
    """Send the M-SEARCH from each local address, as multicast otherwise only leaves by
    the default route: a machine on two networks wouldn't find the hubs on the other.

    Raises OSError if it can't be sent at all.
    """
    addrs = _local_ipv4_addresses()
    if not addrs:
        sock.sendto(MSEARCH.encode(), (SSDP_ADDR, SSDP_PORT))
        return
    sent = False
    error = None
    for addr in addrs:
        try:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(addr))
            sock.sendto(MSEARCH.encode(), (SSDP_ADDR, SSDP_PORT))
            sent = True
        except OSError as e:  # a tunnel, say, that won't carry multicast
            error = e
    if not sent:
        raise error


def _local_ipv4_addresses() -> list[str]:
    """This machine's IPv4 addresses, without loopback, from ifconfig, or ip without it."""
    for cmd in (["ifconfig"], ["ip", "-4", "-o", "addr"]):
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False).stdout
        except (OSError, subprocess.TimeoutExpired):
            continue
        addrs = [a for a in dict.fromkeys(_INET.findall(out)) if not a.startswith("127.")]
        if addrs:
            return addrs
    return []


def _parse_response(raw: str) -> dict:
    """Parse SSDP response headers into a dict with lowercased keys."""
    headers = {}
    for line in raw.splitlines()[1:]:  # skip status line
        if ":" in line:
            key, _, value = line.partition(":")
            headers[key.strip().lower()] = value.strip()
    return headers
