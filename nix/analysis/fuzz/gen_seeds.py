"""Seed corpora for the fuzz harnesses.

usage: gen_seeds.py SOURCE_TREE OUTPUT_DIR

Writes OUTPUT_DIR/<harness>/<name>, one valid input per code path worth
starting from; the fuzzer mutates from there.
"""

import os
import socket
import struct
import sys


def cksum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def emit(outdir, harness, name, data):
    d = os.path.join(outdir, harness)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, name), "wb") as fh:
        fh.write(data)


# ── smcroute.conf ────────────────────────────────────────────────────
CONF = {
    "routes": """\
phyint fz0 enable ttl-threshold 3
phyint fz1 enable mrdisc
mgroup from fz0 group 225.1.2.3
mgroup from fz0 source 10.0.0.9 group 232.1.2.0/28
mroute from fz0 group 225.1.2.3 to fz1 fz2
mroute from fz0 source 10.0.0.9 group 232.1.2.3 to fz1
mroute from fz0 source fc00::1 group ff2e::42 to fz1
mroute from fz+ group ff2e::/120 to fz2
""",
    "proxy": """\
global-query-interval 30
global-response-interval 5
robustness 3
router-timeout 90
proxy-limit 100
phyint fz0 enable upstream
phyint fz1 enable downstream igmpv2 mldv1 query-interval 20
phyint fz2 enable downstream proxy-querier igmp-robustness 4 mld off
mfilter from fz1 deny group 239.255.255.250
mfilter allow group 225.0.0.0/8
""",
    "pending": """\
phyint nosuch0 enable
mgroup from nosuch0 group 225.3.2.1
mroute from nosuch0 group 225.3.2.1 to fz1 nosuch1
include /etc/smcroute.d/*.conf
""",
    "continuation": "mroute from fz0 \\\n  group 225.1.2.3 \\\n  to fz1 # trailing\n",
    # B1: source and group of different families aborted the daemon (#229)
    "regress-b1-mixed-family": """\
mroute from fz0 source 10.0.0.9 group ff2e::42 to fz1
mroute from fz0 source fc00::1 group 225.1.2.3 to fz1
mgroup from fz0 source 10.0.0.9 group ff2e::1
mgroup from nosuch0 source fc00::1 group 225.1.2.3
""",
    # B2, B3: a wide range joined group by group for minutes, and the
    # count shifted an int by up to 128 bits (#228)
    "regress-b2-b3-wide-range": """\
mgroup from fz0 group 225.0.0.0/4
mgroup from fz0 source 10.0.0.0/8 group 225.1.0.0/16
mgroup from fz1 group ff2e::/64
mgroup from fz1 group ff2e::/97
mgroup from fz1 source fc00::/96 group ff3e::/120
mroute from fz0 group ff2e::/96 to fz1
""",
}


# ── IPC ──────────────────────────────────────────────────────────────
def ipc(cmd, *args):
    """struct ipc_msg { size_t len; uint16_t cmd, count; char *argv[0]; }"""
    body = b"".join(a.encode() + b"\0" for a in args) + b"\0"
    return struct.pack("=QHH4x", 16 + len(body), ord(cmd), len(args)) + body


IPC = {
    "add": ipc("a", "fz1", "225.1.2.9", "fz2"),
    "add-ssm": ipc("a", "fz1", "10.0.1.9", "232.1.2.9", "fz0", "fz2"),
    "add-range6": ipc("a", "fz1", "ff2e::/120", "fz2"),
    "remove": ipc("r", "fz1", "225.1.2.3"),
    "join": ipc("j", "fz1", "225.1.2.0/28"),
    "leave": ipc("l", "fz1", "225.1.2.3"),
    "flush": ipc("F"),
    "show-routes": ipc("s", "routes"),
    "show-detail": ipc("S", "groups"),
    "show-json": ipc("J", "interfaces"),
    "show-pending": ipc("S", "pending"),
    "regress-b1-mixed-family": ipc("a", "fz1", "10.0.0.9", "ff2e::42", "fz2")
        + ipc("j", "fz1", "fc00::1", "225.1.2.3"),
    "regress-b2-b3-wide-range": ipc("j", "fz1", "225.0.0.0/4") + ipc("j", "fz1", "ff2e::/64")
        + ipc("j", "fz1", "ff2e::/97") + ipc("l", "fz1", "ff2e::/64"),
    "batch": ipc("j", "fz1", "225.9.9.9") + ipc("a", "fz1", "225.9.9.9", "fz2") + ipc("J", "routes"),
}


# ── packets ──────────────────────────────────────────────────────────
def frame(flags, payload):
    return struct.pack("<BH", flags, len(payload)) + payload


def ipv4(src, dst, payload, options=b""):
    hl = 5 + len(options) // 4
    hdr = struct.pack("!BBHHHBBH4s4s", 0x40 | hl, 0xC0, 20 + len(options) + len(payload), 0, 0, 1, 2, 0,
                      socket.inet_aton(src), socket.inet_aton(dst)) + options
    return hdr + payload


def igmp(kind, code, group, extra=b""):
    body = struct.pack("!BBH4s", kind, code, 0, socket.inet_aton(group)) + extra
    return body[:2] + struct.pack("!H", cksum(body)) + body[4:]


def igmp3_report(records):
    body = struct.pack("!BBHHH", 0x22, 0, 0, 0, len(records))
    for kind, group, srcs in records:
        body += struct.pack("!BBH4s", kind, 0, len(srcs), socket.inet_aton(group))
        body += b"".join(socket.inet_aton(s) for s in srcs)
    return body[:2] + struct.pack("!H", cksum(body)) + body[4:]


def mld(kind, maxdelay, group, extra=b""):
    return struct.pack("!BBHHH16s", kind, 0, 0, maxdelay, 0,
                       socket.inet_pton(socket.AF_INET6, group)) + extra


def mld2_report(records):
    body = struct.pack("!BBHHH", 143, 0, 0, 0, len(records))
    for kind, group, srcs in records:
        body += struct.pack("!BBH16s", kind, 0, len(srcs), socket.inet_pton(socket.AF_INET6, group))
        body += b"".join(socket.inet_pton(socket.AF_INET6, s) for s in srcs)
    return body


RA = b"\x94\x04\x00\x00"  # router alert option
V4, V6, DIRECT = 0x00, 0x01, 0x20
UP, DN, Q = 0 << 1, 1 << 1, 2 << 1


def both(flags, payload):
    """Through the socket handler, and straight into the parser."""
    return frame(flags, payload) + frame(flags | DIRECT, payload)


def igmpmsg(kind, vif, src, dst):
    """struct igmpmsg: ip_p (offset 9) is 0, msgtype at 8, vif at 10."""
    return struct.pack("!8xBBBx4s4s", kind, 0, vif, socket.inet_aton(src), socket.inet_aton(dst))


def mrt6msg(kind, mif, src, dst):
    return struct.pack("=BBHI16s16s", 0, kind, mif, 0,
                       socket.inet_pton(socket.AF_INET6, src), socket.inet_pton(socket.AF_INET6, dst))


PACKET = {
    "igmp2-report-leave":
        both(V4 | DN, ipv4("10.0.1.9", "225.1.2.3", igmp(0x16, 0, "225.1.2.3"), RA))
        + both(V4 | DN, ipv4("10.0.1.9", "224.0.0.2", igmp(0x17, 0, "225.1.2.3"), RA)),
    "igmp1-report": both(V4 | Q, ipv4("10.0.2.9", "225.1.2.4", igmp(0x12, 0, "225.1.2.4"))),
    "igmp2-query": both(V4 | UP, ipv4("10.0.0.9", "224.0.0.1", igmp(0x11, 100, "0.0.0.0"), RA)),
    "igmp3-query": both(V4 | UP, ipv4("10.0.0.9", "224.0.0.1",
                                      igmp(0x11, 100, "225.1.2.3", struct.pack("!BBH4s", 2, 125, 1, socket.inet_aton("10.0.1.7"))), RA)),
    "igmp3-report": both(V4 | DN, ipv4("10.0.1.9", "224.0.0.22", igmp3_report([
        (4, "225.1.2.5", []), (1, "232.1.2.3", ["10.0.1.7", "10.0.1.8"]),
        (5, "232.1.2.3", ["10.0.1.9"]), (6, "232.1.2.3", ["10.0.1.7"]), (3, "225.1.2.6", [])]), RA)),
    "mrdisc-solicit": both(V4 | DN, ipv4("10.0.1.9", "224.0.0.2", igmp(0x31, 0, "0.0.0.0")[:4], RA)),
    "mld1-report-done":
        both(V6 | DN, mld(131, 0, "ff2e::42")) + both(V6 | DN, mld(132, 0, "ff2e::42")),
    "mld1-query": both(V6 | UP, mld(130, 10000, "::")),
    "mld2-query": both(V6 | UP, mld(130, 10000, "ff2e::42", struct.pack("!BBH", 2, 125, 0))),
    "mld2-report": both(V6 | Q, mld2_report([
        (4, "ff2e::43", []), (1, "ff3e::1", ["fc00::7", "fc00::8"]), (6, "ff3e::1", ["fc00::7"])])),
    "mld-not-linklocal": frame(V6 | DN | 0x10, mld(131, 0, "ff2e::42")),
    "mld-hoplimit": frame(V6 | DN | 0x08, mld(131, 0, "ff2e::42")),
    "mrdisc6-solicit": both(V6 | DN, bytes([152, 0, 0, 0])),
    "upcall-nocache": frame(V4 | DN, igmpmsg(1, 1, "10.0.1.9", "225.1.2.77")),
    "upcall-wrongvif": frame(V4 | DN, igmpmsg(1, 1, "10.0.1.9", "225.1.2.78"))
        + frame(V4 | DN, igmpmsg(2, 2, "10.0.1.9", "225.1.2.78")),
    "upcall6-nocache": frame(V6 | DN, mrt6msg(1, 1, "fc00::9", "ff2e::77")),
    "upcall6-wrongmif": frame(V6 | DN, mrt6msg(1, 1, "fc00::9", "ff2e::78"))
        + frame(V6 | DN, mrt6msg(2, 2, "fc00::9", "ff2e::78")),
}


# ── rtnetlink ────────────────────────────────────────────────────────
def rta(kind, payload):
    length = 4 + len(payload)
    return struct.pack("=HH", length, kind) + payload + b"\0" * (-length % 4)


def newlink(family, index, attrs):
    body = struct.pack("=BxHiII", family, 1, index, 0x1043, 0) + attrs
    return struct.pack("=IHHII", 16 + len(body), 16, 0, 0, 0) + body


AF_BRIDGE, IFLA_MASTER, IFLA_PROTINFO, NESTED, BRPORT_STATE = 7, 10, 12, 0x8000, 1

NETLINK = {
    "bridge-forwarding": newlink(AF_BRIDGE, 11, rta(IFLA_MASTER, struct.pack("=i", 12))
                                 + rta(IFLA_PROTINFO | NESTED, rta(BRPORT_STATE, b"\x03"))),
    "bridge-blocking": newlink(AF_BRIDGE, 11, rta(IFLA_MASTER, struct.pack("=i", 12))
                               + rta(IFLA_PROTINFO | NESTED, rta(BRPORT_STATE, b"\x04"))),
    "link-up": newlink(0, 10, rta(3, b"fz0\0")),
    "two-messages": newlink(0, 10, rta(3, b"fz0\0"))
        + newlink(AF_BRIDGE, 10, rta(IFLA_MASTER, struct.pack("=i", 12))
                  + rta(IFLA_PROTINFO | NESTED, rta(BRPORT_STATE, b"\x03"))),
}


def main():
    src, out = sys.argv[1:3]
    for name, text in CONF.items():
        emit(out, "conf", name, text.encode())
    with open(os.path.join(src, "smcroute.conf"), "rb") as fh:
        emit(out, "conf", "sample", fh.read())
    for harness, seeds in (("ipc", IPC), ("packet", PACKET), ("netlink", NETLINK)):
        for name, data in seeds.items():
            emit(out, harness, name, data)


if __name__ == "__main__":
    main()
