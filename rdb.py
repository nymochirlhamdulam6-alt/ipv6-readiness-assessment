"""Шаардлагын сан (RIPE-772_shaardlaguud.xlsx)-ийг санах ойд ачаална.

    requirements : {ID: {...шаардлага + дүрэм...}}
    catalog_caps : {платформ: [{"try": [...], "facts": [...], "rfcs": [...]}]}  (чадварын шалгалтад)
"""
from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path

from openpyxl import load_workbook

from i18n import CATEGORY, LEVEL, PLANE, tr

HERE = Path(__file__).resolve().parent
DEFAULT_DB = HERE / "RIPE-772_shaardlaguud.xlsx"

SECTION_NAME = {                      # хамрах хүрээ: зөвхөн 4.3 ба 4.4
    "4.3": "4.3 Enterprise/ISP L2 switch",
    "4.4": "4.4 Router / L3 switch",
}

# Нөхцөлт шаардлагыг IPv4 дээрх ижил функцээр идэвхжүүлнэ
# (RIPE-772: "if X is requested" → "төхөөрөмж X-ийг IPv4 дээр ашиглаж байвал")
IPV4_EQUIVALENT = {
    "IGP": "ipv4_igp_configured == true OR ipv6_igp_configured == true",
    "OSPFv3": "ospfv2_configured == true OR ospfv3_configured == true",
    "OSPFv3 + SNMP": "ospfv2_configured == true AND snmp_configured == true",
    "BGP4": "bgp_configured == true",
    "VRRP": "vrrp4_configured == true OR hsrp_configured == true OR vrrp_configured == true",
    "PIM-SM": "ipv4_multicast_routing == true OR ipv6_multicast_routing == true",
    "DHCPv6": "dhcpv4_configured == true OR dhcpv6_configured == true",
}


def _rfcs(cell) -> list[str]:
    return [x.replace(" ", "") for x in re.findall(r"RFC\s?\d{3,4}", str(cell or ""))]


@lru_cache(maxsize=4)
def load(path: str = str(DEFAULT_DB)) -> dict:
    wb = load_workbook(path, read_only=True)
    reqs = {}
    for r in list(wb["Шаардлагууд"].iter_rows(values_only=True))[1:]:
        if not r[0]:
            continue
        reqs[r[0]] = {
            "id": r[0], "section": r[1], "category": tr(CATEGORY, r[2]), "level": tr(LEVEL, r[3]), "plane": tr(PLANE, r[4]),
            "condition": r[5], "condition_text": r[6], "subgroup": r[7], "text": r[8],
            "rfcs": _rfcs(r[9]), "rfc_text": r[9] or "", "ipv6_ready": r[11] == "Тийм", "note": r[12],
        }
    for r in list(wb["Дүрмүүд"].iter_rows(values_only=True))[1:]:
        if not r[0] or r[0] not in reqs:
            continue
        clean = lambda v: None if v in (None, "—", "-", "") else str(v).strip()   # noqa: E731
        q = reqs[r[0]]
        q.update(check_type=r[5], active_if=clean(r[6]), pass_if=clean(r[7]),
                 facts=[f.strip() for f in str(r[8] or "").split(",") if f.strip() and f.strip() != "—"],
                 rationale=r[9])
        # IPv4-тэй ижил функцээр идэвхжүүлэх
        if q["level"] == "Conditional" and q.get("condition") in IPV4_EQUIVALENT:
            q["active_if"] = IPV4_EQUIVALENT[q["condition"]]

    caps: dict = {}
    for r in list(wb["Цуглуулалт"].iter_rows(values_only=True))[1:]:
        if not r[0] or not r[2]:
            continue
        caps.setdefault(r[0], []).append({
            "try": [str(r[2]).strip()] + ([str(r[3]).strip()] if r[3] else []),
            "facts": [f.strip().split(" ")[0] for f in str(r[7] or "").split(",") if f.strip()],
            "rfcs": _rfcs(r[8]),
        })
    return {"requirements": reqs, "catalog_caps": caps}


def requirements_for(section: str, db: dict) -> list[dict]:
    return [q for q in db["requirements"].values() if q["section"] == section]


# ------------------------------------------------------------------ дүрмийн илэрхийлэл
TERM = re.compile(r"\s*([a-z0-9_]+)\s*(==|!=|>=|<=|>|<)\s*(\S+)\s*")


def expr_facts(expr: str | None) -> list[str]:
    return [m.group(1) for m in TERM.finditer(expr or "")]


def evaluate(expr: str | None, facts: dict) -> bool | None:
    """'a == true AND b > 0 OR c == true' (AND нь OR-оос өмнө).
    Баримт дутуу бол None (мэдэхгүй) буцаана — false гэж таамаглахгүй."""
    if not expr:
        return True
    results = []
    for alt in re.split(r"\s+OR\s+", expr):
        vals = []
        for t in re.split(r"\s+AND\s+", alt):
            m = TERM.fullmatch(t)
            if not m:
                raise ValueError(f"Invalid rule expression: {t!r}")
            key, op, raw = m.groups()
            if key not in facts or facts[key] is None:
                vals.append(None)
                continue
            have = facts[key]
            if raw in ("true", "false"):
                want, have = raw == "true", bool(have)
            else:
                want, have = float(raw), float(have or 0)
            vals.append({"==": have == want, "!=": have != want, ">": have > want,
                         ">=": have >= want, "<": have < want, "<=": have <= want}[op])
        if False in vals:
            results.append(False)
        elif None in vals:
            results.append(None)
        else:
            results.append(True)
    if True in results:
        return True
    if None in results:
        return None
    return False
