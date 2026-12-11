"""Salt-ын өөрийн execution модуль: төхөөрөмж дээр RIPE-772-ын командуудыг ажиллуулна.

salt-sproxy нь энэ модулийг төхөөрөмж бүрийн netmiko proxy дотор ажиллуулна:
    salt-sproxy '*' ripe772.collect

Командын жагсаалтыг pillar-аас (ripe772: …) авна — collect.py үүсгэдэг.
Гол логик (run_commands) нь Salt-аас хамааралгүй тул тест, replay горимд шууд дуудна.

Командын үр дүн (status):
    ok           — команд ажилласан, гаралт бий
    unsupported  — төхөөрөмж командыг танихгүй (функц байхгүй гэсэн нотолгоо)
    cmd_error    — командын бичлэг буруу / дутуу (функцийн тухай юу ч хэлэхгүй)
    error        — холболт, timeout зэрэг техникийн алдаа (мэдээлэл дутуу)
    blocked      — зөвхөн унших командын жагсаалтад ороогүй тул ажиллуулаагүй
"""
import re
import time

__virtualname__ = "ripe772"

# Зөвхөн унших командууд. Үүнээс гадуурх юуг ч ажиллуулахгүй.
# Рутер/свитч (Cisco IOS/IOS-XE, Juniper Junos): зөвхөн show
READ_ONLY = re.compile(r"^show ", re.I)

# Бичлэгийн / эрхийн алдаа — функц байхгүй гэсэн үг БИШ
CMD_ERROR = re.compile(r"% ?(Incomplete|Ambiguous) command|missing argument|Incomplete command|"
                       r"Permission denied|Operation not permitted|do not have permission|not authorized|"
                       r"% ?Authorization failed|insufficient privilege", re.I)


def __virtual__():
    return __virtualname__


def run_commands(send, find_prompt, spec, enable=None):
    """Salt-аас хамааралгүй гол логик.

    send(cmd) -> str      : командыг ажиллуулж гаралт буцаана (алдаа гарвал exception)
    find_prompt() -> str  : prompt (hostname)
    enable() -> None      : ">" горимоос "#" руу орох (Cisco). None бол оролдохгүй
    spec                  : {"platform", "error_pattern", "privilege": [cmd, re]|None,
                             "config_check": [команд, [муу төлөвүүд]]|None,
                             "commands": [{"group", "try": [үндсэн, нөөц…], "facts"}]}
    """
    unsup = re.compile(spec["error_pattern"], re.I)
    res = {"platform": spec["platform"], "started": time.strftime("%Y-%m-%dT%H:%M:%S"),
           "prompt": None, "privilege_ok": None, "commands": []}
    try:
        res["prompt"] = (find_prompt() or "").strip()
    except Exception as e:                                     # pragma: no cover
        res["prompt_error"] = str(e)

    # 0. ">" байвал өөрөө "#" руу орно (enable) — хэрэглэгчээс юу ч шаардахгүй
    if enable and spec.get("enable_mode") and (res["prompt"] or "").rstrip().endswith(">"):
        try:
            enable()
            res["prompt"] = (find_prompt() or "").strip()
            res["enabled"] = True
        except Exception as e:
            res["enabled"], res["enable_error"] = False, str(e).splitlines()[0] if str(e) else repr(e)

    # 1. Эрх хүрэлцэх үү — хүрэлцэхгүй бол цааш явахгүй (худал "функц байхгүй" гарахаас сэргийлнэ)
    if spec.get("privilege"):
        pcmd, pre = spec["privilege"]
        try:
            out = send(pcmd)
            res["privilege_ok"] = bool(re.search(pre, out or "", re.I))
            res["privilege_output"] = out
        except Exception as e:
            res["privilege_ok"], res["privilege_output"] = False, f"ERROR: {e}"
        if not res["privilege_ok"]:
            res["status"] = "low_privilege"
            res["finished"] = time.strftime("%Y-%m-%dT%H:%M:%S")
            return res

    # 2. Командууд: үндсэн → болохгүй бол нөөц
    for item in spec["commands"]:
        tried, final, last_out = [], None, None
        for cmd in item["try"]:
            if not READ_ONLY.match(cmd):
                tried.append({"command": cmd, "status": "blocked"})
                continue
            t0 = time.time()
            try:
                out = send(cmd) or ""
            except Exception as e:
                tried.append({"command": cmd, "status": "error", "error": str(e)})
                continue
            if CMD_ERROR.search(out):
                st = "cmd_error"
            elif unsup.search(out):
                st = "unsupported"
            else:
                st = "ok"
            tried.append({"command": cmd, "status": st, "seconds": round(time.time() - t0, 2)})
            if st == "ok":
                final = {"status": "ok", "command": cmd, "output": out}
                break
            last_out = out
        if final is None:
            statuses = {t["status"] for t in tried}
            # Бүх хувилбар "танихгүй" гэвэл л функц байхгүй гэж үзнэ
            st = "unsupported" if statuses == {"unsupported"} else \
                 "error" if "error" in statuses else \
                 "blocked" if statuses == {"blocked"} else "cmd_error"
            final = {"status": st, "command": None,
                     "output": last_out if st in ("unsupported", "cmd_error") else None}
        final.update(group=item["group"], facts=item.get("facts", []), tried=tried)
        res["commands"].append(final)

    # 3. Тохиргоо уншигдсан уу — платформ бүрт заавал байдаг командыг танихгүй / эрхгүй гэвэл
    #    бусад "танихгүй" нь функц биш ЭРХ-ийн асуудал (Cisco privilege < 15, Junos class г.м.) → худал FAIL гаргахгүй
    cfg = spec.get("config_check")
    if cfg:
        ccmd, bad = cfg
        item = next((c for c in res["commands"] if c["tried"] and c["tried"][0]["command"] == ccmd), None)
        if item and item["status"] in bad:
            first = next((ln.strip() for ln in (item.get("output") or "").splitlines() if ln.strip() and ln.strip() != "^"), "")
            res["status"], res["privilege_ok"] = "low_privilege", False
            res["privilege_output"] = f"{ccmd} → {first or item['status']} (account cannot read the configuration)"
            res["finished"] = time.strftime("%Y-%m-%dT%H:%M:%S")
            return res

    res["status"] = "collected"
    res["finished"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    return res


def collect():
    """Salt-ын функц: pillar-ын ripe772 тохиргоогоор цуглуулна."""
    spec = __pillar__["ripe772"]                                   # noqa: F821
    send = lambda c: __salt__["netmiko.send_command"](c, read_timeout=90)   # noqa: F821,E731
    prompt = lambda: __salt__["netmiko.call"]("find_prompt")       # noqa: F821,E731
    enable = lambda: __salt__["netmiko.call"]("enable")            # noqa: F821,E731
    return run_commands(send, prompt, spec, enable)
