"""Juniper Junos задлагч (MX, EX, SRX, vMX, vSRX, vJunos).

Тохиргоог `show configuration | display set` хэлбэрээр авна — мөр бүр нэг бүрэн тохиргоо тул
шатлал задлах шаардлагагүй.
"""
from __future__ import annotations

import re

from .common import V6, V6_RE, Facts, addr_facts, count_lines, first, v6_kind

CFG = "show configuration | display set"
ETH = r"^(ge|xe|et|fe|mge|fxp|em|me|irb|vlan)-?"


def parse_config(cfg: str, F: Facts):
    C = CFG
    lines = [ln.strip() for ln in cfg.splitlines() if ln.startswith("set ")]
    txt = "\n".join(lines)

    def has(name, rx, absent="(not in configuration)"):
        line = first(rx, txt)
        F.put(name, bool(line), C, line or absent)
        return bool(line)

    # Интерфейс ба хаяг
    inet6 = [ln for ln in lines if re.search(r"^set interfaces \S+ unit \d+ family inet6", ln)]
    inet = [ln for ln in lines if re.search(r"^set interfaces \S+ unit \d+ family inet address", ln)]
    F.put("ipv4_configured", bool(inet), C, inet[0] if inet else "(no IPv4 address)")
    F.put("ipv6_enabled", bool(inet6), C, inet6[0] if inet6 else "(no family inet6)")
    sw = first(r"^set interfaces \S+ unit \d+ family ethernet-switching.*|^set interfaces \S+ (unit \d+ )?.*interface-mode (access|trunk).*", txt)
    irb = first(r"^set interfaces (irb|vlan) unit \d+ family inet6.*", txt)
    F.put("has_switchports", bool(sw), C, sw or "(no ethernet-switching)")
    # Junos family inet6 тохируулсан интерфейсүүдийн хооронд IPv6 дамжуулна (тусдаа unicast-routing тушаал байхгүй)
    routed6 = [ln for ln in inet6 if not re.search(r"ethernet-switching", ln)]
    F.put("ipv6_unicast_routing", bool(routed6) and (not sw or bool(irb)), C,
          (irb or routed6[0]) if routed6 else "(no routed family inet6 interface)")
    addrs = re.findall(rf"^set interfaces \S+ unit \d+ family inet6 address ({V6}/\d+)", txt, re.M)
    if any(a.endswith("/127") for a in addrs):
        F.put("ipv6_127_prefixes_present", True, C, first(r"^set interfaces .* family inet6 address \S+/127", txt))
    else:
        F.put("ipv6_127_prefixes_present", False, C, "(none)")
    ula = [a for a in addrs if v6_kind(a) == "ula"]
    F.put("ula_address_present", bool(ula), C, first(r"^set interfaces .* family inet6 address [fF][cdCD]\S*", txt) or "(no ULA)",
          override=bool(ula))                          # lo0 дээрх ULA terse-ийн шүүлтэд орохгүй
    mtus = [int(x) for x in re.findall(r"^set interfaces \S+ unit \d+ family inet6 mtu (\d+)", txt, re.M)]
    if mtus:
        F.put("min_ipv6_mtu", min(mtus), C, f"family inet6 mtu {min(mtus)}")

    # Чиглүүлэлт
    has("ospfv2_configured", r"^set protocols ospf .*")
    has("ospfv3_configured", r"^set protocols ospf3 .*")
    has("isis_configured", r"^set protocols isis .*")
    has("isis_ipv6_multitopology", r"^set protocols isis topologies ipv6-unicast.*", "(none)")
    has("ospfv3_auth_configured", r"^set protocols ospf3 .*(ipsec-sa|authentication).*")
    has("bgp_configured", r"^set protocols bgp .*")
    nb6 = first(rf"^set protocols bgp group \S+ neighbor {V6}.*", txt)
    f6 = first(r"^set protocols bgp .*family inet6 unicast.*", txt)
    F.put("bgp_ipv6_configured", bool(nb6 or f6), C, nb6 or f6 or "(no IPv6 BGP neighbor / family inet6)")
    has("bgp_vpnv6_configured", r"^set protocols bgp .*family inet6-vpn.*", "(none)")
    has("bgp_6pe_configured", r"^set protocols bgp .*family inet6 labeled-unicast.*", "(none)")
    has("bgp_ipv6_send_community", r"^set policy-options .*then community (add|set).*", "(none)")
    igp4 = first(r"^set protocols (ospf|rip|isis) .*", txt)
    F.put("ipv4_igp_configured", bool(igp4), C, igp4 or "(no IPv4 IGP)")
    igp6 = first(r"^set protocols (ospf3|ripng) .*", txt) or (first(r"^set protocols isis .*", txt) if inet6 else None)
    F.put("ipv6_igp_configured", bool(igp6), C, igp6 or "(no IPv6 IGP)")

    # FHRP
    v4 = first(r"^set interfaces .* family inet address .* vrrp-group .*", txt)
    v6 = first(r"^set interfaces .* family inet6 address .* vrrp-inet6-group .*", txt)
    F.put("vrrp4_configured", bool(v4), C, v4 or "(none)")
    F.put("vrrp_configured", bool(v4 or v6), C, v4 or v6 or "(none)")
    F.put("hsrp_configured", False, C, "(HSRP is Cisco-only)")

    # DHCP
    has("dhcpv4_configured", r"^set (system services dhcp-local-server group|forwarding-options dhcp-relay (server-group|group)|system services dhcp ).*")
    has("dhcpv6_configured", r"^set (system services dhcp-local-server dhcpv6|forwarding-options dhcp-relay dhcpv6|interfaces .* family inet6 dhcpv6-client).*")
    has("dhcpv6_server_or_relay_configured", r"^set (system services dhcp-local-server dhcpv6|forwarding-options dhcp-relay dhcpv6).*")
    has("dhcpv6_pd_configured", r"^set .*(prefix-delegating|delegated-prefix|ia-type ia-pd|req-option .*pd).*")
    has("dhcpv6_stateless_configured", r"^set protocols router-advertisement .*other-stateful-configuration.*")
    has("ldra_configured", r"^set .*light-weight-dhcpv6-relay.*")
    has("dhcpv6_relay_remote_id", r"^set .*dhcpv6 .*remote-id.*")
    has("dhcpv6_relay_subscriber_id", r"^set .*dhcpv6 .*(interface-id|subscriber-id).*")

    # RA
    has("ra_dns_configured", r"^set protocols router-advertisement .*dns-server-address.*")
    has("ra_router_preference_configured", r"^set protocols router-advertisement .*preference (high|low).*")
    has("ra_pref64_configured", r"^set protocols router-advertisement .*nat64prefix.*")

    # Удирдлага
    has("snmp_configured", r"^set snmp .*")
    has("snmpv3_configured", r"^set snmp v3 usm .*")
    trap6 = first(rf"^set snmp (trap-group \S+ targets|v3 target-address \S+ address) {V6}.*", txt)
    F.put("snmp_ipv6_transport", bool(trap6), C, trap6 or "(no IPv6 SNMP target)")
    sl6 = re.findall(rf"^set system syslog host ({V6}) ", txt, re.M)
    F.put("syslog_configured", bool(first(r"^set system syslog host .*", txt)), C, first(r"^set system syslog host .*", txt) or "(none)")
    F.put("syslog_ipv6_targets", len(sl6), C, f"set system syslog host {sl6[0]}" if sl6 else "(no IPv6 syslog)")
    nt6 = re.findall(rf"^set system ntp server ({V6})", txt, re.M)
    F.put("ntp_configured", bool(first(r"^set system ntp server .*", txt)), C, first(r"^set system ntp server .*", txt) or "(none)")
    F.put("ntp_ipv6_servers", len(nt6), C, f"set system ntp server {nt6[0]}" if nt6 else "(no IPv6 NTP)")
    dns6 = first(rf"^set system name-server {V6}.*", txt)
    F.put("ipv6_dns_server_configured", bool(dns6), C, dns6 or "(no IPv6 name-server)")

    # Свитчийн хамгаалалт (EX/QFX)
    def ports(rx):
        hits = sorted(set(re.findall(rx, txt, re.M)))
        return len(hits), hits[0] if hits else None
    n, h = ports(r"^set forwarding-options access-security router-advertisement-guard interface (\S+)")
    F.put("ra_guard_applied_ports", n, C, f"router-advertisement-guard interface {h}" if h else "(not applied to any port)")
    n, h = ports(r"^set vlans (\S+) forwarding-options dhcp-security .*")
    F.put("dhcpv6_guard_applied_ports", n, C, f"vlans {h} forwarding-options dhcp-security" if h else "(not applied to any VLAN)")
    n, h = ports(r"^set vlans (\S+) forwarding-options dhcp-security neighbor-discovery-inspection")
    F.put("nd_inspection_applied_ports", n, C, f"vlans {h} … neighbor-discovery-inspection" if h else "(not applied to any VLAN)")
    F.put("device_tracking_applied_ports", n, C, f"vlans {h} … neighbor-discovery-inspection" if h else "(not applied to any VLAN)")
    n, h = ports(r"^set vlans (\S+) forwarding-options dhcp-security ipv6-source-guard")
    F.put("ipv6_source_guard_applied_ports", n, C, f"vlans {h} … ipv6-source-guard" if h else "(not applied to any VLAN)")

    # Multicast
    has("mld_snooping_enabled", r"^set protocols mld-snooping vlan .*")
    has("ipv4_multicast_routing", r"^set protocols pim rp (static address|local address) \d.*|^set protocols pim .*family inet .*", "(none)")
    has("ipv6_multicast_routing", rf"^set protocols pim rp (static address|local family inet6 address) {V6}.*|^set protocols pim .*family inet6.*", "(none)")
    pim = sorted(set(re.findall(r"^set protocols pim interface (\S+)", txt, re.M)))
    F.put("ipv6_pim_interfaces", len(pim) if F.val("ipv6_multicast_routing") else 0, C,
          f"protocols pim interface {pim[0]}" if pim else "(none)")

    # Шүүлтүүр
    filt = re.findall(r"^set firewall family inet6 filter (\S+) term \S+ from (?:next-header|extension-header) routing", txt, re.M)
    applied = set(re.findall(r"^set interfaces \S+ unit \d+ family inet6 filter (?:input|output) (\S+)", txt, re.M))
    on = [f for f in filt if f in applied]
    F.put("routing_header_filter_configured", bool(on), C,
          f"firewall family inet6 filter {on[0]} (routing header) + family inet6 filter input" if on else
          ("routing filter defined but not applied to an interface" if filt else "(no routing header filter)"))
    ptb = first(r"^set firewall family inet6 filter \S+ term (\S+) from icmp-type packet-too-big", txt)
    blocked = False
    if ptb:
        term = ptb.split()[7]
        blocked = bool(re.search(rf"term {re.escape(term)} then (discard|reject)", txt))
    F.put("ptb_not_blocked", not blocked, C, ptb if blocked else "(no rule blocking packet-too-big)")

    # QoS
    has("qos_matches_ipv6", r"^set class-of-service (classifiers dscp-ipv6|interfaces \S+ unit \S+ classifiers dscp-ipv6).*", "(no dscp-ipv6 classifier)")
    has("qos_uses_af", r"^set class-of-service .*code-points af\d\d.*", "(none)")
    has("qos_uses_ef", r"^set class-of-service .*code-points ef.*", "(none)")
    has("aqm_configured", r"^set class-of-service (drop-profiles|schedulers \S+ drop-profile-map).*", "(none)")

    # Туннель, IPsec, MPLS
    tun = first(r"^set interfaces (ip|gr|st)-\S+ unit \d+ family inet6.*", txt)
    F.put("ipv6_tunnels_configured", bool(tun), C, tun or "(no IPv6 tunnel)")
    gre = sorted(set(re.findall(r"^set interfaces (gr-\S+) unit \d+ family inet6", txt, re.M)))
    F.put("gre_ipv6_tunnels", len(gre), C, f"interfaces {gre[0]} family inet6" if gre else "(none)")
    has("ikev2_configured", r"^set security ike (gateway \S+ version v2-only|proposal) .*", "(none)")
    has("esp_in_use", r"^set security ipsec proposal \S+ protocol esp", "(none)")
    has("ipsec_protected_6in4", r"^set security ipsec vpn \S+ bind-interface st\d.*", "(none)")
    has("mpls_configured", r"^set protocols (mpls|ldp) .*", "(none)")
    has("mpls_te_configured", r"^set protocols (rsvp .*|mpls label-switched-path .*)", "(none)")
    has("mpls_l3vpn_configured", r"^set routing-instances \S+ instance-type vrf", "(none)")
    has("mipv6_configured", r"^set protocols mobile-ipv6 .*", "(none)")
    has("nat64_configured", r"^set (security nat (static|source) .* (inet|nat64).*|services nat .*translation-type .*nat64.*)", "(none)")


def parse_terse(out: str, F: Facts, C="show interfaces terse"):
    cur, up, addrs, v4 = None, {}, [], []
    proto = None
    for ln in out.splitlines():
        t = ln.split()
        if not t or ln.startswith("Interface"):
            continue
        if not ln.startswith(" "):
            cur = t[0]
            up[cur] = len(t) > 2 and t[1] == "up" and t[2] == "up"
            rest = t[3:]
        else:
            rest = t
        if rest and rest[0] in ("inet", "inet6", "iso", "mpls", "eth-switch", "tnp", "vpls", "aenet"):
            proto, rest = rest[0], rest[1:]
        if rest and cur:
            a = rest[0]
            if proto == "inet6" and ":" in a:
                addrs.append((cur, a))
            elif proto == "inet" and re.match(r"\d+\.\d+\.\d+\.\d+", a) and not a.startswith("127."):
                v4.append((cur, a))
    real = [(i, a) for i, a in addrs if not i.startswith(("lo0", "pp0", "jsrv", "pfh", "pfe", "bme", "em1"))]
    addr_facts(F, C, real, up, eth_rx=ETH)
    F.put("ipv4_configured", bool(v4), C, f"{v4[0][0]}: {v4[0][1]}" if v4 else "(no IPv4 address)", override=True)
    tun = sorted({i for i, _ in addrs if i.startswith(("ip-", "gr-")) and up.get(i, False)})   # IPv6-тэй туннель, up
    F.put("ipv6_tunnels_up", len(tun), C, f"{tun[0]}: up, inet6" if tun else "(no IPv6 tunnel up)")


def parse_show(cmd: str, out: str, F: Facts):
    c = cmd
    if c == "show interfaces terse":
        parse_terse(out, F)
    elif c == "show interfaces detail":
        mt = [int(x) for x in re.findall(r"Protocol inet6, MTU: (\d+)", out)]
        if mt:
            F.put("min_ipv6_mtu", min(mt), c, f"Protocol inet6, MTU: {min(mt)}", override=True)
    elif c == "show ipv6 neighbors":
        n, line = count_lines(rf"^{V6}\s+\S+\s+\S+", out)
        F.put("ipv6_neighbors_count", n, c, line or "(no neighbors)")
    elif c in ("show ospf3 neighbor", "show isis adjacency"):
        n, line = count_lines(r"\bFull\b|\bUp\b", out)
        prev = F.data.get("ipv6_igp_adjacencies")
        total = (prev["value"] if prev else 0) + n
        F.put("ipv6_igp_adjacencies", total, c if n or not prev else prev["from"],
              line or (prev["line"] if prev else "(no neighbors)"), override=True)
    elif c == "show bgp summary":
        est, first_line, carry = 0, None, None
        for ln in out.splitlines():
            t = ln.split()
            if not t:
                continue
            if re.match(rf"^{V6}$", t[0]) and ":" in t[0]:
                state = t[-1] if len(t) > 1 else ""
                # Establ эсвэл "Active/Received/Accepted/Damped" (0/0/0/0) бол холбогдсон
                ok = state == "Establ" or bool(re.match(r"^\d+/\d+/\d+/\d+$", state)) or "inet6.0:" in ln
                if len(t) == 1:
                    carry = t[0]
                    continue
                if ok:
                    est += 1
                    first_line = first_line or ln.strip()
            elif carry and re.search(r"Establ|inet6\.0: \d+/\d+", ln):
                est += 1
                first_line = first_line or f"{carry} {ln.strip()}"
                carry = None
        F.put("bgp_ipv6_peers_established", est, c, first_line or "(no Established IPv6 neighbor)")
    elif c == "show vrrp summary":
        groups, cur = {}, None                             # (интерфейс, бүлэг) → [хаягууд]; "vip" мөрүүд үргэлжлэл
        for ln in out.splitlines():
            m = re.match(r"^(\S+\.\d+)\s+\S+\s+(\d+)\s", ln)
            if m:
                cur = (m.group(1), m.group(2))
                groups[cur] = [ln.strip()]
            elif cur and ln.strip():
                groups[cur].append(ln.strip())
        v6 = [(k, rows) for k, rows in groups.items() if any(V6_RE.search(r) for r in rows)]
        F.put("vrrp_ipv6_groups", len(v6), c, v6[0][1][0] if v6 else "(no IPv6 VRRP group)")
    elif c == "show mld snooping membership":
        if re.search(r"VLAN|Instance|Vlan", out):
            F.put("mld_snooping_enabled", True, c, first(r".*(VLAN|Vlan|Instance).*", out), override=True)
    elif c == "show mld interface":
        m = first(r"MLD (Query )?[Vv]ersion:?\s*2|Version:\s*2", out)
        F.put("mldv2_active", bool(m), c, m or "(no interface with MLDv2 active)")
    elif c == "show dhcpv6 server binding":
        n, line = count_lines(r"BOUND|Bound", out)
        if n:
            F.put("dhcpv6_server_or_relay_configured", True, c, line, override=True)
    elif c == "show security ike security-associations":
        n, line = count_lines(r"\bUP\b", out)
        if n:
            F.put("ikev2_configured", True, c, line, override=True)


def parse(collection: dict) -> dict:
    F = Facts()
    cfg = None
    for c in collection.get("commands", []):
        if c["status"] != "ok":
            continue
        if c["command"].startswith("show configuration"):
            cfg = c["output"]
            continue
        parse_show(c["command"], c["output"], F)
    if cfg is not None:
        parse_config(cfg, F)
    return F.data
