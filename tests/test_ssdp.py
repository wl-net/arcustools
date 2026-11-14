import errno
import socket
import subprocess

import pytest

from arcushub import ssdp

# A Mac with the hubs on en0, and the default route on en15
MACOS_IFCONFIG = """\
lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
\tinet6 ::1 prefixlen 128
\tinet6 fe80::1%lo0 prefixlen 64 scopeid 0x1
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tether 3c:22:fb:00:00:01
\tinet6 fe80::1c:2b3a:9f00:1%en0 prefixlen 64 secured scopeid 0x4
\tinet 172.16.1.99 netmask 0xffffff00 broadcast 172.16.1.255
utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1280
\tinet 100.120.153.15 --> 100.120.153.15 netmask 0xffffffff
en15: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet 192.168.1.176 netmask 0xffffff00 broadcast 192.168.1.255
"""

LINUX_IFCONFIG = """\
eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500
        inet 10.0.0.5  netmask 255.255.255.0  broadcast 10.0.0.255
        inet6 fe80::5054:ff:fe12:3456  prefixlen 64  scopeid 0x20<link>
lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536
        inet 127.0.0.1  netmask 255.0.0.0
"""

OLD_LINUX_IFCONFIG = """\
eth0      Link encap:Ethernet  HWaddr 52:54:00:12:34:56
          inet addr:10.0.0.5  Bcast:10.0.0.255  Mask:255.255.255.0
lo        Link encap:Local Loopback
          inet addr:127.0.0.1  Mask:255.0.0.0
"""

IP_ADDR = """\
1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever
2: eth0    inet 10.0.0.5/24 brd 10.0.0.255 scope global dynamic eth0\\       valid_lft 85613sec preferred_lft 85613sec
"""

LOOPBACK_ONLY = "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n\tinet 127.0.0.1 netmask 0xff000000\n"

HUB_RESPONSE = (b"HTTP/1.1 200 OK\r\nSERVER: Iris OS/2.0 UPnP/1.0 Iris/2.0\r\n"
                b"USN: uuid:798ce300-0e35-11e5-89ca-b319bc985778::upnp:rootdevice\r\n\r\n")


class FakeNetwork:
    """Interfaces from canned ifconfig/ip output, and hubs that answer an M-SEARCH
    only if it went out of the interface on their network."""

    def __init__(self, monkeypatch):
        self.commands = {"ifconfig": MACOS_IFCONFIG}  # others aren't installed
        self.default_route = "192.168.1.176"
        self.hubs = {"172.16.1.99": ["172.16.1.19"]}  # interface address -> hubs on its network
        self.unsendable = set()
        self.sent = []  # the IP_MULTICAST_IF of each M-SEARCH, None if not set
        self.closed = False
        monkeypatch.setattr(subprocess, "run", self._run)
        monkeypatch.setattr(socket, "socket", lambda *args: FakeSocket(self))

    def _run(self, cmd, **kwargs):
        if cmd[0] not in self.commands:
            raise FileNotFoundError(errno.ENOENT, "No such file or directory", cmd[0])
        return subprocess.CompletedProcess(cmd, 0, self.commands[cmd[0]], "")


class FakeSocket:
    def __init__(self, net):
        self.net = net
        self.multicast_if = None
        self.replies = None

    def setsockopt(self, level, option, value):
        if (level, option) == (socket.IPPROTO_IP, socket.IP_MULTICAST_IF):
            self.multicast_if = socket.inet_ntoa(value)

    def settimeout(self, timeout):
        pass

    def sendto(self, data, addr):
        assert addr == (ssdp.SSDP_ADDR, ssdp.SSDP_PORT) and data == ssdp.MSEARCH.encode()
        if self.multicast_if in self.net.unsendable:
            raise OSError(errno.EHOSTUNREACH, "No route to host")
        self.net.sent.append(self.multicast_if)

    def recvfrom(self, n):
        if self.replies is None:
            self.replies = [(HUB_RESPONSE, (hub, ssdp.SSDP_PORT))
                            for iface in self.net.sent
                            for hub in self.net.hubs.get(iface or self.net.default_route, [])]
        if not self.replies:
            raise socket.timeout()
        return self.replies.pop(0)

    def close(self):
        self.net.closed = True


@pytest.fixture
def net(monkeypatch):
    return FakeNetwork(monkeypatch)


def test_finds_hubs_off_the_default_route(net):
    responses = ssdp.discover()
    assert [r["_ip"] for r in responses] == ["172.16.1.19"]
    assert responses[0]["server"] == "Iris OS/2.0 UPnP/1.0 Iris/2.0"
    assert net.sent == ["172.16.1.99", "100.120.153.15", "192.168.1.176"]
    assert net.closed


def test_an_interface_that_cant_send_is_skipped(net):
    net.unsendable = {"100.120.153.15"}
    assert [r["_ip"] for r in ssdp.discover()] == ["172.16.1.19"]
    assert net.sent == ["172.16.1.99", "192.168.1.176"]


def test_raises_if_no_interface_can_send(net):
    net.unsendable = {"172.16.1.99", "100.120.153.15", "192.168.1.176"}
    with pytest.raises(OSError):
        ssdp.discover()
    assert net.closed


@pytest.mark.parametrize("commands", [
    {"ifconfig": LINUX_IFCONFIG},
    {"ifconfig": OLD_LINUX_IFCONFIG},
    {"ip": IP_ADDR},
    {"ifconfig": LOOPBACK_ONLY, "ip": IP_ADDR},
])
def test_linux_addresses_are_read(net, commands):
    net.commands = commands
    net.hubs = {"10.0.0.5": ["10.0.0.42"]}
    assert [r["_ip"] for r in ssdp.discover()] == ["10.0.0.42"]
    assert net.sent == ["10.0.0.5"]


def test_without_addresses_it_sends_by_the_default_route(net):
    net.commands = {}
    net.hubs = {"192.168.1.176": ["192.168.1.30"]}
    assert [r["_ip"] for r in ssdp.discover()] == ["192.168.1.30"]
    assert net.sent == [None]
