"""2. RIPE-772 READINESS — Current (баримт) ба Required (шаардлага)-ыг харьцуулж Зөрүү гаргана.

Шаардлага бүрийн дараалал:
  ① active_if биелэхгүй            → N/A
     active_if-ийн баримт дутуу      → Мэдээлэл дутуу
  ② C төрөл                         → Шалгах боломжгүй
  ③ pass_if биелсэн                 → PASS
  ④ pass_if биелээгүй / баримт дутуу → чадварын шалгалт (функц төхөөрөмжид байна уу):
        бүх хувилбар "танихгүй"        → FAIL · функц байхгүй
        IPv6 стек огт алга             → FAIL (ipv6_capable = false)
        холбогдох команд ажилласан     → PASS (тохируулаагүй ч функц бий)
        тохиргоо уншигдсан, үгүйсгэх нотолгоо алга → PASS
        баримт ч, команд ч алга        → Мэдээлэл дутуу
Төхөөрөмжийн дүгнэлт: Заавал/идэвхтэй Нөхцөлт шаардлагад FAIL (функц байхгүй) бий → Unsupported,
үгүй бол Supported. Цуглуулалт амжилтгүй эсвэл хамрах хүрээнээс гадуур → Үнэлэгдээгүй.
Хамрах хүрээ: RIPE-772 4.3 (Байгууллага/ISP L2 свитч) ба 4.4 (Рутер / L3 свитч).
Энэ нь тохиргооны аудит биш — төхөөрөмж IPv6-ийн шаардлагатай функцийг ДЭМЖДЭГ эсэхийн үнэлгээ.
"""
from __future__ import annotations

import re

import parsers
import rdb

PASS, FAIL, NA, NC, MISSING = "PASS", "FAIL", "N/A", "Not checkable", "Insufficient data"
NOT_ASSESSED_V = "Not assessed"
LEVEL_ORDER = {"Mandatory": 0, "Conditional": 1, "Optional": 2}
# Тохиргооны бүрэн/хэсэгчилсэн гаралт — функц байгааг баталж чадахгүй тул чадварын шалгалтад тооцохгүй
CONFIG_DUMPS = ("show running-config", "show configuration", "display current-configuration")


def is_config_dump(cmd: str) -> bool:
    return any(cmd == d or cmd.startswith(d + " ") for d in CONFIG_DUMPS)

# Цуглуулалтын төлөв → Үнэлэгдээгүй шалтгаан
NOT_ASSESSED = {
    "unreachable": "Unreachable", "auth_failed": "Authentication failed", "low_privilege": "Insufficient privilege",
    "input_error": "Input error", "unsupported_vendor": "Unsupported vendor", "manual": "No SSH (manual check)",
}
OUT_OF_SCOPE_V = "Out of scope (not a router or switch)"

# Ангилал: role-ийн нэрнээс (NetBox / dev.yaml), эсвэл тохиргооноос — зөвхөн 4.3, 4.4
# Firewall / load balancer / CPE гэсэн role → хамрах хүрээнээс гадуур (RIPE-772 4.5–4.7)
OUT_OF_SCOPE_ROLE = re.compile(r"\bfw\b|firewall|security|\bips\b|utm|\basa\b|\blb\b|load.?balanc|\badc\b|"
                               r"\bf5\b|haproxy|\bcpe\b|\bont\b|soho|home", re.I)
ROLE_RULES = [
    (r"l3.?switch|dist|aggregation|core.?switch", ["4.3", "4.4"]),
    (r"access|switch|\bsw\b|l2", ["4.3"]),
    (r"core|router|rtr|gateway|wan|edge|branch|pe\b|ce\b|l3", ["4.4"]),
]


def classify(platform: str, role: str | None, vals: dict) -> tuple[list[str], str]:
    if role and OUT_OF_SCOPE_ROLE.search(role):
        return [], f"role: {role} — out of scope (only RIPE-772 4.3, 4.4)"
    if role:
        for rx, secs in ROLE_RULES:
            if re.search(rx, role, re.I):
                return secs, f"role: {role}"
    sw, rt = vals.get("has_switchports"), vals.get("ipv6_unicast_routing") or vals.get("ipv4_igp_configured") \
        or vals.get("bgp_configured")
    if sw is None and rt is None:
        return ["4.4"], "undetermined — treated as router (provide a role)"
    if sw and rt:
        return ["4.3", "4.4"], "from config: switchport + routing → L3 switch"
    if sw:
        return ["4.3"], "from config: switchport → L2 switch"
    return ["4.4"], "from config: routing → router"


# ------------------------------------------------------------------ чадварын шалгалт
def _status_by_cmd(collection: dict) -> dict:
    """каталогийн үндсэн команд → цуглуулалтын мөр"""
    return {c["tried"][0]["command"] if c.get("tried") else c.get("command"): c
            for c in collection.get("commands", [])}


def capability(req: dict, platform: str, needed: list[str], db: dict, by_cmd: dict):
    """True (функц бий) / False (функц байхгүй) / None (тодорхойгүй) + нотолгоо"""
    entries = [e for e in db["catalog_caps"].get(platform, [])
               if not is_config_dump(e["try"][0]) and
               (set(e["rfcs"]) & set(req["rfcs"]) or set(e["facts"]) & set(needed))]
    seen = []
    for e in entries:
        item = by_cmd.get(e["try"][0])
        if item:
            seen.append(item)
    if not seen:
        return None, None
    ok = [i for i in seen if i["status"] == "ok"]
    if ok:
        return True, {"command": ok[0]["command"], "line": "command works (feature present on device)"}
    if all(i["status"] == "unsupported" for i in seen):
        i = seen[0]
        first = next((ln for ln in (i.get("output") or "").splitlines() if ln.strip() and ln.strip() != "^"), "")
        return False, {"command": " → ".join(t["command"] for t in i.get("tried", [])),
                       "line": first.strip() or "unrecognized command"}
    return None, None


# ------------------------------------------------------------------ нэг шаардлага
def evaluate(req, facts, vals, platform, db, by_cmd, has_parser):
    base = {"id": req["id"], "requirement": req["text"], "rfc": req["rfc_text"], "level": req["level"],
            "section": req["section"], "plane": req["plane"], "condition": req.get("condition"),
            "check_type": req.get("check_type"), "ipv6_ready": req["ipv6_ready"]}

    def ev(names):
        for n in names:
            if n in facts:
                f = facts[n]
                return {"command": f["from"], "line": f["line"], "fact": n, "value": f["value"]}
        return None

    # ① идэвхжих нөхцөл
    if req.get("active_if"):
        a = rdb.evaluate(req["active_if"], vals)
        if a is False:
            return {**base, "status": NA, "reason": f"condition not met ({req['active_if']})",
                    "evidence": ev(rdb.expr_facts(req["active_if"]))}
        if a is None:
            return {**base, "status": MISSING, "reason": "facts for the activation condition are missing"
                    + ("" if has_parser else " (no parser)")}
    # ② C төрөл
    if req.get("check_type") == "C":
        return {**base, "status": NC, "reason": "not visible in command output (verify via IPv6 Ready Logo)"}

    # ③ Үнэлгээ = функц төхөөрөмжид байна уу (тохируулсан эсэх биш)
    needed = rdb.expr_facts(req.get("pass_if"))
    res = rdb.evaluate(req.get("pass_if"), vals)
    if res is True:                                    # тохиргоонд ажиллаж байгаа → дэмждэг нь илт
        return {**base, "status": PASS, "evidence": ev(needed), "reason": "enabled in configuration"}

    cap, cap_ev = capability(req, platform, needed, db, by_cmd)
    if cap is False:
        return {**base, "status": FAIL, "evidence": cap_ev,
                "reason": "device does not recognize the command — feature missing"}
    if vals.get("ipv6_capable") is False:              # IPv6 стек огт алга → ямар ч IPv6 функц байхгүй
        return {**base, "status": FAIL, "evidence": ev(["ipv6_capable"]),
                "reason": "device has no IPv6 stack — feature missing"}
    if cap is True:
        return {**base, "status": PASS, "evidence": cap_ev,
                "reason": "feature present on device (command works)"}
    if res is False:                                   # тохиргоо уншигдсан, функцийг үгүйсгэх нотолгоо алга
        return {**base, "status": PASS, "evidence": ev(needed),
                "reason": "command/configuration recognized, no evidence the feature is missing"}
    return {**base, "status": MISSING,
            "reason": "no facts extracted" + (" (no parser)" if not has_parser else " (command did not run)")}


# ------------------------------------------------------------------ нэг төхөөрөмж
def assess_device(collection: dict, db: dict | None = None) -> tuple[dict, dict]:
    """→ (current, gap)"""
    db = db or rdb.load()
    platform = collection.get("platform")
    head = {k: collection.get(k) for k in ("name", "host", "port", "vendor", "role", "platform", "prompt")}

    if collection.get("status") != "collected":
        reason = NOT_ASSESSED.get(collection.get("status"), collection.get("status"))
        gap = {**head, "verdict": NOT_ASSESSED_V, "reason": reason, "detail": collection.get("error"),
               "results": [], "counts": {}}
        return {**head, "facts": {}, "capabilities": {}}, gap

    facts = parsers.parse(platform, collection)
    vals = {k: v["value"] for k, v in facts.items()}
    has_parser = parsers.has_parser(platform)
    by_cmd = _status_by_cmd(collection)

    sections, why = classify(platform, collection.get("role"), vals)
    if not sections:                                   # firewall / LB / CPE → үнэлэхгүй
        gap = {**head, "sections": [], "verdict": NOT_ASSESSED_V, "reason": OUT_OF_SCOPE_V, "detail": why,
               "results": [], "counts": {}}
        return {**head, "sections": [], "facts": facts, "capabilities": {}}, gap
    reqs = [q for s in sections for q in rdb.requirements_for(s, db)]
    results = [evaluate(q, facts, vals, platform, db, by_cmd, has_parser) for q in reqs]
    results.sort(key=lambda r: (LEVEL_ORDER.get(r["level"], 9), r["id"]))

    def counted(r):                                    # дүгнэлтэд зөвхөн Заавал + идэвхтэй Нөхцөлт
        return r["level"] in ("Mandatory", "Conditional")
    missing_fn = [r for r in results if counted(r) and r["status"] == FAIL]
    data_gaps = [r for r in results if r["level"] == "Mandatory" and r["status"] == MISSING]
    verdict = "Unsupported" if missing_fn else "Supported"
    # Задлагчгүй платформд мэдээлэлгүйгээр "Supported" гэж дүгнэхгүй
    if verdict == "Supported" and not has_parser:
        verdict = NOT_ASSESSED_V

    counts = {k: 0 for k in (PASS, FAIL, "N/A", NC, MISSING)}
    for r in results:
        if counted(r):
            counts[r["status"]] = counts.get(r["status"], 0) + 1

    v4, v6 = vals.get("ipv4_configured"), vals.get("ipv6_enabled")
    state = None if v4 is None and v6 is None else \
        ("IPv4 + IPv6" if v4 and v6 else "IPv6 only" if v6 else "IPv4 only")

    caps = {c["command"] or c["tried"][-1]["command"]: c["status"] for c in collection.get("commands", [])}
    current = {**head, "sections": sections, "facts": facts, "capabilities": caps}
    gap = {**head, "sections": sections, "current_state": state, "parser": has_parser,
           "verdict": verdict, "data_incomplete": bool(data_gaps),
           "reason": f"No parser ({platform})" if verdict == NOT_ASSESSED_V else None,
           "replace_reasons": [{"id": r["id"], "requirement": r["requirement"], "rfc": r["rfc"],
                                "evidence": r.get("evidence")} for r in missing_fn],
           "counts": counts, "results": results}
    return current, gap
