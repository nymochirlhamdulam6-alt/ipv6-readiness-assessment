"""Cisco IOS / IOS-XE задлагч: түүхий гаралт → баримт (fact) + нотолгоо.

Дараалал: эхлээд төлөвийн командууд (show …) — бодит байдлыг илүү найдвартай харуулна,
дараа нь running-config дутуу баримтыг нөхнө. Баримт бүр:
    {"value": …, "from": "<команд>", "line": "<гаралтын мөр>"}
Команд ажиллаагүй (timeout г.м.) бол түүнээс гарах баримт огт бичигдэхгүй →
дүгнэлтэд "Мэдээлэл дутуу" болно (худал false гэж таамаглахгүй).
"""
from __future__ import annotations

import re

V6 = r"[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}"
ETH = re.compile(r"^(Gi|Fa|Te|Tw|Fo|Hu|Et|Vl|Mg|Twe|Fi|Ap)", re.I)


class Facts:
    def __init__(self):
        self.data: dict = {}

    def put(self, name, value, cmd, line=None, override=False):
        if override or name not in self.data:
            self.data[name] = {"value": value, "from": cmd, "line": (line or "").strip()[:160]}

    def has(self, name):
        return name in self.data


def _first(rx, text, flags=re.M | re.I):
    m = re.search(rx, text, flags)
    return m.group(0) if m else None


def _count_lines(rx, text):
    lines = [ln for ln in text.splitlines() if re.search(rx, ln, re.I)]
    return len(lines), (lines[0] if lines else None)


# ------------------------------------------------------------------ running-config
def _blocks(cfg: str, head: str) -> list[tuple[str, str]]:
    """'interface …', 'router bgp …' зэрэг блокууд: [(толгой, бие)]"""
    out, cur, body = [], None, []
    for ln in cfg.splitlines():
        if ln.startswith(head):
            if cur:
                out.append((cur, "\n".join(body)))
            cur, body = ln.strip(), []
        elif cur and (ln.startswith(" ") or ln.strip() == ""):
            body.append(ln)
        elif cur:
            out.append((cur, "\n".join(body)))
            cur, body = None, []
    if cur:
        out.append((cur, "\n".join(body)))
    return out


def parse_running_config(cfg: str, F: Facts):
    C = "show running-config"
    yes = lambda rx: _first(rx, cfg)            # noqa: E731

    def flag(name, rx, absent="(not in configuration)"):
        line = yes(rx)
        F.put(name, bool(line), C, line or absent)

    flag("ipv6_unicast_routing", r"^ipv6 unicast-routing")
    flag("ipv4_multicast_routing", r"^ip multicast-routing")
    flag("ipv6_multicast_routing", r"^ipv6 multicast-routing")
    flag("ospfv2_configured", r"^router ospf \d+")
    flag("ospfv3_configured", r"^(router ospfv3|ipv6 router ospf)")
    flag("isis_configured", r"^router isis")
    flag("bgp_configured", r"^router bgp \d+")
    flag("dhcpv4_configured", r"^ip dhcp pool|ip helper-address")
    flag("dhcpv6_configured", r"ipv6 dhcp (pool|server|relay|guard)|ipv6 dhcp-ldra|ipv6 address dhcp")
    flag("dhcpv6_server_or_relay_configured", r"^ipv6 dhcp pool|ipv6 dhcp (server|relay)")
    flag("dhcpv6_pd_configured", r"prefix-delegation")
    flag("dhcpv6_stateless_configured", r"ipv6 nd other-config-flag")
    flag("ldra_configured", r"ipv6 dhcp-ldra")
    flag("dhcpv6_relay_remote_id", r"remote-id")
    flag("dhcpv6_relay_subscriber_id", r"subscriber-id")
    flag("snmp_configured", r"^snmp-server ")
    flag("snmpv3_configured", r"^snmp-server (group \S+ v3 (priv|auth)|user \S+ \S+ v3)")
    flag("syslog_configured", r"^logging (host )?[0-9A-Fa-f:.]+$|^logging host")
    flag("ntp_configured", r"^ntp server")
    flag("ra_dns_configured", r"ipv6 nd ra dns server")
    flag("ra_router_preference_configured", r"ipv6 nd router-preference")
    flag("ra_pref64_configured", r"nat64-prefix")
    flag("ospfv3_auth_configured", r"ospfv3 (\d+ )?(authentication|encryption)|ipv6 ospf (authentication|encryption)|authentication (ipsec|key-chain)")
    flag("ikev2_configured", r"^crypto ikev2 (proposal|profile|policy)")
    flag("esp_in_use", r"esp-(aes|gcm|sha|3des)")
    flag("mpls_configured", r"^mpls (ip|label)|^ mpls ip$")
    flag("mpls_te_configured", r"mpls traffic-eng tunnels")
    flag("mpls_l3vpn_configured", r"^(vrf definition|ip vrf) ")
    flag("mipv6_configured", r"ipv6 mobile")
    flag("nat64_configured", r"^nat64 ")
    flag("ula_address_present", r"ipv6 address [fF][cdCD][0-9A-Fa-f]{0,2}:")
    flag("ipv6_127_prefixes_present", r"ipv6 address \S+/127")
    flag("ipv6_dns_server_configured", rf"^ip name-server .*{V6}")
    snmp6 = yes(rf"^snmp-server host {V6}")
    F.put("snmp_ipv6_transport", bool(snmp6), C, snmp6 or "(no IPv6 SNMP host)")

    # IGP
    igp4 = yes(r"^router (ospf|eigrp|rip|isis)")
    F.put("ipv4_igp_configured", bool(igp4), C, igp4 or "(no IPv4 IGP)")
    isis = dict(_blocks(cfg, "router isis"))
    isis_v6 = any("address-family ipv6" in b for b in isis.values())
    F.put("isis_ipv6_multitopology", any("multi-topology" in b for b in isis.values()), C,
          "multi-topology" if any("multi-topology" in b for b in isis.values()) else "(none)")
    igp6 = yes(r"^(router ospfv3|ipv6 router (ospf|rip))")
    F.put("ipv6_igp_configured", bool(igp6) or isis_v6, C, igp6 or ("router isis / address-family ipv6" if isis_v6 else "(no IPv6 IGP)"))

    # BGP
    bgp = _blocks(cfg, "router bgp")
    body = "\n".join(b for _, b in bgp)
    af6 = re.search(r"address-family ipv6( unicast)?\s*$", body, re.M)
    F.put("bgp_ipv6_configured", bool(af6), C, af6.group(0) if af6 else "(no address-family ipv6)")
    F.put("bgp_vpnv6_configured", "address-family vpnv6" in body, C,
          "address-family vpnv6" if "address-family vpnv6" in body else "(none)")
    six_pe = re.search(r"address-family ipv6[\s\S]*?send-label", body)
    F.put("bgp_6pe_configured", bool(six_pe), C, "send-label" if six_pe else "(none)")
    F.put("bgp_ipv6_send_community", bool(re.search(r"send-community", body)), C)

    # Интерфейсүүд
    ifs = _blocks(cfg, "interface ")
    def count_if(rx):
        hits = [h for h, b in ifs if re.search(rx, b, re.M)]
        return len(hits), (f"{hits[0]}: " + _first(rx, dict(ifs)[hits[0]]).strip()) if hits else None

    for name, rx in [
        ("ra_guard_applied_ports", r"ipv6 nd raguard( attach-policy)?"),
        ("dhcpv6_guard_applied_ports", r"ipv6 dhcp guard( attach-policy)?"),
        ("device_tracking_applied_ports", r"device-tracking( attach-policy)?|ipv6 snooping( attach-policy)?"),
        ("nd_inspection_applied_ports", r"ipv6 nd inspection|device-tracking attach-policy|ipv6 snooping attach-policy"),
        ("ipv6_source_guard_applied_ports", r"ipv6 source-guard attach-policy|ipv6 verify source"),
    ]:
        n, line = count_if(rx)
        F.put(name, n, C, line or "(not applied to any port)")

    hsrp = count_if(r"^ standby \d")
    F.put("hsrp_configured", hsrp[0] > 0, C, hsrp[1] or "(none)")
    vrrp4 = count_if(r"^ vrrp \d+ (ip |address-family ipv4)")
    F.put("vrrp4_configured", vrrp4[0] > 0, C, vrrp4[1] or "(none)")
    vrrp = count_if(r"^ vrrp \d+")
    F.put("vrrp_configured", vrrp[0] > 0, C, vrrp[1] or "(none)")
    v4 = count_if(r"^ ip address \d")
    F.put("ipv4_configured", v4[0] > 0, C, v4[1] or "(no IPv4 address)")

    # Свитч: "switchport" мөр эсвэл SVI (interface Vlan). ISR-ийн Gi0/0/0 гэх мэт нэрээр таамаглахгүй
    sw = count_if(r"^ switchport")
    svi = [h for h, _ in ifs if h.startswith("interface Vlan")]
    F.put("has_switchports", sw[0] > 0 or bool(svi), C,
          sw[1] or (svi[0] if svi else "(no switchport)"))

    tun = [(h, b) for h, b in ifs if h.startswith("interface Tunnel")]
    tun6 = [(h, b) for h, b in tun if re.search(r"tunnel mode (ipv6ip|ipv6|gre ipv6)|ipv6 address", b)]
    F.put("ipv6_tunnels_configured", bool(tun6), C, tun6[0][0] if tun6 else "(no IPv6 tunnel)")
    gre6 = [h for h, b in tun if "tunnel mode gre ipv6" in b]
    F.put("gre_ipv6_tunnels", len(gre6), C, gre6[0] if gre6 else "(none)")
    prot = [h for h, b in tun if "tunnel mode ipv6ip" in b and "tunnel protection ipsec" in b]
    F.put("ipsec_protected_6in4", bool(prot), C, prot[0] if prot else "(none)")

    # IPv6 ACL: routing header шүүлт (хэрэглэгдсэн эсэх) ба Packet Too Big
    acls = dict(_blocks(cfg, "ipv6 access-list "))
    applied = set(re.findall(r"ipv6 traffic-filter (\S+)", cfg))
    rh = [h.split()[-1] for h, b in acls.items() if re.search(r"deny ipv6 any any routing", b)]
    rh_on = [a for a in rh if a in applied]
    F.put("routing_header_filter_configured", bool(rh_on), C,
          f"ipv6 access-list {rh_on[0]} (deny … routing) + ipv6 traffic-filter" if rh_on else
          ("routing filter defined but not applied to an interface" if rh else "(no routing header filter)"))
    ptb = _first(r"deny icmp any any packet-too-big", "\n".join(acls.values()))
    F.put("ptb_not_blocked", not ptb, C, ptb or "(no rule blocking packet-too-big)")

    # QoS
    pm = "\n".join(b for _, b in _blocks(cfg, "policy-map ")) + "\n" + "\n".join(b for _, b in _blocks(cfg, "class-map "))
    F.put("qos_uses_af", bool(re.search(r"dscp af\d\d", pm)), C, _first(r"dscp af\d\d.*", pm) or "(none)")
    F.put("qos_uses_ef", bool(re.search(r"dscp ef", pm)), C, _first(r"dscp ef.*", pm) or "(none)")
    m6 = _first(r"match (dscp|protocol ipv6).*", pm)
    F.put("qos_matches_ipv6", bool(m6), C, m6 or "(no IPv6 class-map match)")
    aqm = _first(r"random-detect.*|fair-queue.*", pm)
    F.put("aqm_configured", bool(aqm), C, aqm or "(none)")


# ------------------------------------------------------------------ show командууд
def parse_ipv6_brief(out, F, C):
    cur, up, addrs = None, {}, {}
    for ln in out.splitlines():
        m = re.match(r"^(\S+)\s+\[([^\]]+)\]", ln)
        if m:
            cur = m.group(1)
            up[cur] = m.group(2).replace(" ", "").lower().startswith("up/up")
            addrs[cur] = []
        elif cur and re.match(rf"^\s+({V6})", ln):
            addrs[cur].append(ln.strip().split(",")[0])
    all_a = [(i, a) for i, l in addrs.items() for a in l]
    ll = [(i, a) for i, a in all_a if a.upper().startswith("FE80")]
    gl = [(i, a) for i, a in all_a if not a.upper().startswith("FE80") and a.lower() != "unassigned"]
    ula = [(i, a) for i, a in gl if a.upper()[:2] in ("FC", "FD")]
    F.put("ipv6_capable", True, C, "command works")
    F.put("ipv6_enabled", bool(all_a), C, f"{all_a[0][0]}: {all_a[0][1]}" if all_a else "(no interface with an IPv6 address)")
    F.put("has_link_local", bool(ll), C, f"{ll[0][0]}: {ll[0][1]}" if ll else "(no link-local)")
    F.put("has_global_or_ula", bool(gl), C, f"{gl[0][0]}: {gl[0][1]}" if gl else "(no global/ULA address)")
    F.put("ula_address_present", bool(ula), C, f"{ula[0][0]}: {ula[0][1]}" if ula else "(no ULA)", override=True)
    eth = sorted({i for i, _ in ll if ETH.match(i)})
    F.put("ethernet_ifaces_with_link_local", len(eth), C, f"{eth[0]}: link-local" if eth else "(none)")
    mg = [(i, a) for i, a in gl if up.get(i)]
    F.put("mgmt_ipv6_address_present", bool(mg), C, f"{mg[0][0]}: {mg[0][1]}" if mg else "(no global/ULA management address — link-local only)")
    tun_up = [i for i in addrs if i.lower().startswith("tunnel") and up.get(i) and addrs[i]]
    F.put("ipv6_tunnels_up", len(tun_up), C, tun_up[0] if tun_up else "(none)")


def parse_show(cmd: str, out: str, F: Facts):
    c = cmd
    if c == "show ipv6 interface brief":
        parse_ipv6_brief(out, F, c)
    elif c == "show ipv6 interface":
        mtus = [int(x) for x in re.findall(r"MTU is (\d+) bytes", out)]
        if mtus:
            F.put("min_ipv6_mtu", min(mtus), c, f"MTU is {min(mtus)} bytes")
        if re.search(r"/127", out):
            F.put("ipv6_127_prefixes_present", True, c, _first(r".*/127.*", out), override=True)
        pref = _first(r"default router preference is (High|Low)", out)
        if pref:
            F.put("ra_router_preference_configured", True, c, pref, override=True)
    elif c == "show ip interface brief":
        rows = [ln for ln in out.splitlines() if re.match(r"^\S+\s+\d+\.\d+\.\d+\.\d+", ln)]
        F.put("ipv4_configured", bool(rows), c, rows[0] if rows else "(no interface with an IPv4 address)", override=True)
    elif c == "show ipv6 neighbors":
        n, line = _count_lines(rf"^{V6}\s+\d+", out)
        F.put("ipv6_neighbors_count", n, c, line or "(no neighbors)")
    elif c in ("show ospfv3 neighbor", "show ipv6 ospf neighbor", "show isis neighbors"):
        n, line = _count_lines(r"FULL|\bUP\b", out)
        prev = F.data.get("ipv6_igp_adjacencies")
        total = (prev["value"] if prev else 0) + n
        F.put("ipv6_igp_adjacencies", total, c if n or not prev else prev["from"],
              line or (prev["line"] if prev else "(no neighbors)"), override=True)
    elif c == "show bgp ipv6 unicast summary":
        est, first, carry = 0, None, None
        started = False
        for ln in out.splitlines():
            if ln.startswith("Neighbor"):
                started = True
                continue
            if not started or not ln.strip():
                continue
            t = ln.split()
            if len(t) == 1 and ":" in t[0]:          # урт IPv6 хаяг тусдаа мөрөнд
                carry = t[0]
                continue
            if t[-1].isdigit():
                est += 1
                first = first or (f"{carry} " if carry else "") + ln.strip()
            carry = None
        F.put("bgp_ipv6_peers_established", est, c, first or "(no Established neighbor)")
    elif c == "show vrrp brief":
        n6, l6 = _count_lines(rf"\s{V6}", out)
        F.put("vrrp_ipv6_groups", n6, c, l6 or "(no IPv6 VRRP group)")
    elif c == "show standby brief":
        n, line = _count_lines(r"\b(Active|Standby)\b", out)
        F.put("hsrp_configured", n > 0, c, line or "(no HSRP)", override=True)
    elif c == "show ipv6 mld snooping":
        m = _first(r"MLD snooping\s*:\s*(Enabled|Disabled)", out)
        if m:
            F.put("mld_snooping_enabled", "Enabled" in m, c, m, override=True)
    elif c == "show ipv6 mld interface":
        m = _first(r"(Current )?MLD version is 2", out)
        F.put("mldv2_active", bool(m), c, m or "(no interface with MLDv2 active)")
    elif c == "show ipv6 pim interface":
        n, line = _count_lines(r"^(Gi|Te|Vl|Fa|Lo|Tu)\S*\d", out)
        F.put("ipv6_pim_interfaces", n, c, line or "(none)")
    elif c in ("show device-tracking policies", "show ipv6 snooping policies"):
        n, line = _count_lines(r"\bPORT\b", out)
        F.put("device_tracking_applied_ports", n, c, line or "(not applied to any port)", override=True)
        F.put("nd_inspection_applied_ports", n, c, line or "(not applied to any port)", override=True)
    elif c == "show ipv6 nd raguard policy":
        n, line = _count_lines(r"\bPORT\b", out)
        F.put("ra_guard_applied_ports", n, c, line or "(policy not applied to any port)", override=True)
    elif c == "show ipv6 dhcp guard policy":
        n, line = _count_lines(r"\bPORT\b", out)
        F.put("dhcpv6_guard_applied_ports", n, c, line or "(policy not applied to any port)", override=True)
    elif c == "show ipv6 source-guard policy":
        n, line = _count_lines(r"\bPORT\b", out)
        F.put("ipv6_source_guard_applied_ports", n, c, line or "(not applied to any port)", override=True)
    elif c == "show snmp host":
        hosts = re.findall(r"Notification host:\s*(\S+)", out)
        h6 = [h for h in hosts if ":" in h]
        F.put("snmp_ipv6_transport", bool(h6), c, f"Notification host: {h6[0]}" if h6 else "(no IPv6 host)", override=bool(h6))
    elif c == "show ipv6 dhcp pool":
        if re.search(r"DHCPv6 pool:", out):
            F.put("dhcpv6_server_or_relay_configured", True, c, _first(r"DHCPv6 pool:.*", out), override=True)
        if re.search(r"[Pp]refix pool|IA PD", out):
            F.put("dhcpv6_pd_configured", True, c, _first(r".*([Pp]refix pool|IA PD).*", out), override=True)
    elif c == "show mpls interfaces":
        n, line = _count_lines(r"\bYes\b", out)
        F.put("mpls_configured", n > 0, c, line or "(no MPLS)", override=n > 0)
    elif c == "show crypto ikev2 sa":
        n, line = _count_lines(r"READY|ESTABLISHED", out)
        if n:
            F.put("ikev2_configured", True, c, line, override=True)
    elif c == "show bgp vpnv6 unicast all summary":
        n, line = _count_lines(r"^\S+\s+4\s+\d+", out)
        if n:
            F.put("bgp_vpnv6_configured", True, c, line, override=True)
    elif c in ("show ipv6 access-list",):
        ptb = _first(r".*deny icmp any any packet-too-big.*", out)
        if ptb:
            F.put("ptb_not_blocked", False, c, ptb, override=True)
    elif c == "show ip protocols":
        if re.search(r'Routing Protocol is "ospf', out):
            F.put("ospfv2_configured", True, c, _first(r'Routing Protocol is "ospf.*', out))
        if re.search(r'Routing Protocol is "bgp', out):
            F.put("bgp_configured", True, c, _first(r'Routing Protocol is "bgp.*', out))
    elif c == "show ipv6 protocols":
        if re.search(r'IPv6 Routing Protocol is "(ospf|rip|isis)', out):
            F.put("ipv6_igp_configured", True, c, _first(r'IPv6 Routing Protocol is "(ospf|rip|isis).*', out))


def parse(collection: dict) -> dict:
    F = Facts()
    cfg = None
    for c in collection.get("commands", []):
        if c["status"] != "ok":
            continue
        if c["command"] == "show running-config":
            cfg = c["output"]
            continue
        parse_show(c["command"], c["output"], F)
    if cfg is not None:
        parse_running_config(cfg, F)
    return F.data
