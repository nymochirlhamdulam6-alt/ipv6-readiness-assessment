"""Бүх вендорын задлагчид дундын хэрэгслүүд.

Баримт бүр: {"value": …, "from": "<команд>", "line": "<гаралтын мөр>"}.
Команд ажиллаагүй бол түүнээс гарах баримт огт бичигдэхгүй (худал false гэж таамаглахгүй).
"""
from __future__ import annotations

import ipaddress
import re

V6 = r"[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}"
V6_RE = re.compile(rf"(?<![0-9A-Fa-f:]){V6}(?![0-9A-Fa-f:])")
V4 = r"\d{1,3}(?:\.\d{1,3}){3}"


class Facts:
    def __init__(self):
        self.data: dict = {}

    def put(self, name, value, cmd, line=None, override=False):
        if override or name not in self.data:
            self.data[name] = {"value": value, "from": cmd, "line": (str(line) if line is not None else "").strip()[:160]}

    def has(self, name):
        return name in self.data

    def val(self, name, default=None):
        return self.data[name]["value"] if name in self.data else default


def first(rx, text, flags=re.M | re.I):
    m = re.search(rx, text or "", flags)
    return m.group(0) if m else None


def count_lines(rx, text, flags=re.I):
    lines = [ln for ln in (text or "").splitlines() if re.search(rx, ln, flags)]
    return len(lines), (lines[0].strip() if lines else None)


def is_v6(s: str) -> bool:
    try:
        return ipaddress.ip_address(s.strip("[]").split("%")[0]).version == 6
    except ValueError:
        return False


def is_v4(s: str) -> bool:
    try:
        return ipaddress.ip_address(s.strip()).version == 4
    except ValueError:
        return False


def v6_kind(addr: str) -> str:
    """link | ula | global | other"""
    try:
        a = ipaddress.IPv6Address(addr.split("/")[0].split("%")[0])
    except ValueError:
        return "other"
    if a.is_link_local:
        return "link"
    if a in ipaddress.IPv6Network("fc00::/7"):
        return "ula"
    if a.is_loopback or a.is_unspecified or a.is_multicast:
        return "other"
    return "global"


def flag(F: Facts, name, text, rx, cmd, absent="(not in configuration)"):
    line = first(rx, text)
    F.put(name, bool(line), cmd, line or absent)
    return bool(line)


def addr_facts(F: Facts, cmd: str, addrs: list[tuple[str, str]], up: dict | None = None, eth_rx=None):
    """[(интерфейс, IPv6 хаяг)] → ipv6_enabled, has_link_local, has_global_or_ula, ula, mgmt, ethernet LL."""
    up = up or {}
    ll = [(i, a) for i, a in addrs if v6_kind(a) == "link"]
    gl = [(i, a) for i, a in addrs if v6_kind(a) in ("global", "ula")]
    ula = [(i, a) for i, a in addrs if v6_kind(a) == "ula"]
    F.put("ipv6_capable", True, cmd, "command works")
    F.put("ipv6_enabled", bool(addrs), cmd, f"{addrs[0][0]}: {addrs[0][1]}" if addrs else "(no interface with an IPv6 address)", override=True)
    F.put("has_link_local", bool(ll), cmd, f"{ll[0][0]}: {ll[0][1]}" if ll else "(no link-local)", override=True)
    F.put("has_global_or_ula", bool(gl), cmd, f"{gl[0][0]}: {gl[0][1]}" if gl else "(no global/ULA address)", override=True)
    F.put("ula_address_present", bool(ula), cmd, f"{ula[0][0]}: {ula[0][1]}" if ula else "(no ULA)", override=bool(ula))
    if eth_rx is not None:
        eth = sorted({i for i, _ in ll if re.match(eth_rx, i, re.I)})
        F.put("ethernet_ifaces_with_link_local", len(eth), cmd, f"{eth[0]}: link-local" if eth else "(none)", override=True)
    mg = [(i, a) for i, a in gl if up.get(i, True)]
    F.put("mgmt_ipv6_address_present", bool(mg), cmd,
          f"{mg[0][0]}: {mg[0][1]}" if mg else "(no global/ULA management address — link-local only)", override=True)
    if any(a.split("/")[-1] == "127" for _, a in addrs if "/" in a):
        x = next(f"{i}: {a}" for i, a in addrs if a.endswith("/127"))
        F.put("ipv6_127_prefixes_present", True, cmd, x, override=True)


# ------------------------------------------------------------------ Linux (HAProxy, OpenWrt)
LINUX_ETH = r"^(eth|ens|enp|eno|enx|lan|wan|br-|bond|wl|phy)"


def linux_ip6_addr(out: str, F: Facts, cmd: str = "ip -6 addr show"):
    """ip -6 addr show → хаяг, MTU."""
    cur, mtu, addrs, up = None, {}, [], {}
    for ln in out.splitlines():
        m = re.match(r"^\d+:\s+([^:@\s]+)(?:@\S+)?:\s+<([^>]*)>.*?\bmtu (\d+)", ln)
        if m:
            cur = m.group(1)
            mtu[cur] = int(m.group(3))
            up[cur] = "UP" in m.group(2).split(",")
            continue
        m = re.match(r"^\s+inet6 (\S+)\s+scope (\w+)", ln)
        if m and cur:
            addrs.append((cur, m.group(1)))
    real = [(i, a) for i, a in addrs if i != "lo"]
    addr_facts(F, cmd, real, up, eth_rx=LINUX_ETH)
    v6ifs = sorted({i for i, _ in real})
    if v6ifs:
        m = min(mtu.get(i, 1500) for i in v6ifs)
        F.put("min_ipv6_mtu", m, cmd, f"{min(v6ifs, key=lambda i: mtu.get(i, 1500))}: mtu {m}", override=True)
    return len(addrs)                                   # lo-гийн ::1-ийг оруулаад нийт inet6 мөр


def no_ipv6_stack(F: Facts, cmd: str, line: str):
    """Цөмд IPv6 стек огт алга (жишээ нь kmod-ipv6 суугаагүй хуучин firmware) — функц бүхэлдээ байхгүй."""
    F.put("ipv6_capable", False, cmd, line, override=True)
    F.put("ipv6_enabled", False, cmd, line, override=True)


def cmd_status(collection: dict) -> dict:
    """каталогийн үндсэн команд → цуглуулалтын мөр (ok биш командын төлөвийг харахад)"""
    return {(c["tried"][0]["command"] if c.get("tried") else c.get("command")): c
            for c in collection.get("commands", [])}


def first_err_line(item: dict | None) -> str:
    out = (item or {}).get("output") or ""
    return next((ln.strip() for ln in out.splitlines() if ln.strip()), "")


def linux_ip4_addr(out: str, F: Facts, cmd: str = "ip -4 addr show"):
    rows = [ln.strip() for ln in out.splitlines() if re.match(r"^\s+inet \d", ln) and "127.0.0.1" not in ln]
    F.put("ipv4_configured", bool(rows), cmd, rows[0] if rows else "(no IPv4 address)", override=True)


def linux_ip6_neigh(out: str, F: Facts, cmd: str = "ip -6 neigh show"):
    rows = [ln for ln in out.splitlines() if re.match(rf"^{V6}\s+dev", ln) and "FAILED" not in ln]
    F.put("ipv6_neighbors_count", len(rows), cmd, rows[0] if rows else "(no neighbors)")
