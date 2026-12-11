"""3. REPORT — Basic IPv6 Deployment Tech Report.

gap.json (төхөөрөмж бүрийн зөрүү) → report.json (GUI-д) + report.xlsx (татах).
Хэсгүүд: Хураангуй · You should replace · Supported · Үнэлэгдээгүй · Бүх үр дүн
"""
from __future__ import annotations

import re

from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

def clean_req(text) -> str:
    """Шаардлагын нэрээс RFC/STD дугаарыг хасна (тайланд RFC харуулахгүй)."""
    t = re.sub(r"\s*\[[^\]]*(?:RFC|STD)[^\]]*\](?:\s*(?:and|or|,)\s*\[[^\]]*(?:RFC|STD)[^\]]*\])*", "",
               str(text or ""), flags=re.I)
    t = re.sub(r"\s*\((RFC|STD)\s?\d+[^)]*\)", "", t, flags=re.I)
    t = re.sub(r"\s*,\s*(?:RFC|STD)\s?\d+(?:\s*,\s*(?:RFC|STD)\s?\d+)*\s*\]", "", t, flags=re.I)  # эвдэрсэн хаалт (R070)
    return re.sub(r"\s{2,}", " ", t).strip()


# Үнэлэгдээгүй шалтгаан бүрийн хийх арга (алхмаар)
STEPS = {
    "Unreachable": [
        "Check that the device is powered on and connected to the network (ping <IP>)",
        "Check the IP address and SSH port in dev.yaml",
        "Check whether a firewall/ACL between the server and the device blocks SSH (port 22)",
        "Fix the issue and run the assessment again"],
    "Authentication failed": [
        "Check the username and pass in dev.yaml",
        "Check that the user exists on the device and is allowed to log in over SSH (AAA/TACACS)",
        "Fix the issue and run the assessment again"],
    "Insufficient privilege": [
        "Put the correct enable password in the enable_secret (or secret) field of dev.yaml",
        "Or use a privilege 15 user that logs straight into # mode",
        "Fix the issue and run the assessment again"],
    "Input error": [
        "Fix the dev.yaml entry according to the error above",
        "If the vendor is wrong, use one of the supported values",
        "Validate the file again on the New assessment page and start"],
    "Unsupported vendor": [
        "Add a command catalog and a parser for this vendor",
        "Meanwhile, check the device manually"],
    "No SSH (manual check)": [
        "Check the IPv6 configuration manually via the device web interface",
        "Or enable SSH, set ssh: 22 in dev.yaml and run again"],
    "Out of scope (not a router or switch)": [
        "The system assesses only RIPE-772 4.3 (enterprise/ISP L2 switch) and 4.4 (router / L3 switch)",
        "Firewalls, load balancers and CPE (RIPE-772 4.5–4.7) are not assessed",
        "If the device is a router or switch, correct its role in dev.yaml / NetBox and run again"],
}
# Эрх хүрэлцээгүй үед вендор бүрт ямар хэрэглэгч хэрэгтэй (зөвхөн унших эрх хангалттай)
PRIV_USER = {
    "juniper_junos": "Use a user whose login class has the view and view-configuration permissions (e.g. super-user, "
                     "or a read-only class with view-configuration added)",
}
PARSER_STEPS = [
    "Command output was collected successfully — the only gap is parsing the output",
    "Add a parser for this platform in the parsers/ folder (e.g. parsers/<vendor>.py)",
    "Run the assessment again"]


def build(gaps: list[dict], meta: dict) -> dict:
    devices, replace, supported, na = [], [], [], []
    for g in gaps:
        d = {k: g.get(k) for k in ("mid", "name", "host", "vendor", "platform", "verdict",
                                    "reason", "detail", "counts", "data_incomplete", "current_state")}
        devices.append(d)
        if g["verdict"] == "Unsupported":
            replace.append({**d, "reasons": g.get("replace_reasons", [])})
        elif g["verdict"] == "Supported":
            supported.append(d)
        else:
            reason = g.get("reason") or "Not assessed"
            parser = reason.startswith("No parser")
            steps = PARSER_STEPS if parser else STEPS.get(reason, [])
            if reason == "Insufficient privilege" and g.get("platform") in PRIV_USER:
                steps = [PRIV_USER[g["platform"]], "Update username/pass in dev.yaml and run the assessment again"]
            detail = d.get("detail") or (f"Command output was collected, but there is no parser for the {g.get('platform') or 'this'} platform, "
                                         "so no facts could be extracted for comparison with RIPE-772."
                                         if parser else "")
            d["na_idx"] = len(na)
            na.append({**d, "detail": detail, "steps": steps, "action": "\n".join(steps)})
    totals = {"total": len(gaps),
              "Supported": len(supported), "Unsupported": len(replace), "Not assessed": len(na)}
    return {"meta": meta, "totals": totals, "devices": devices, "replace": replace,
            "supported": supported, "not_assessed": na}


# ------------------------------------------------------------------ Excel
HDR = PatternFill("solid", fgColor="1F2A44")
FILL = {"PASS": "E6F4EA", "FAIL · feature missing": "FDE2D8", "N/A": "EEF0F3",
        "Not checkable": "EEF0F3", "Insufficient data": "EEF0F3",
        "Supported": "E6F4EA", "Unsupported": "FDE2D8", "Not assessed": "EEF0F3"}
thin = Side(style="thin", color="C9D1DF")
BORDER = Border(left=thin, right=thin, top=thin, bottom=thin)


def _sheet(wb, title, header, rows, widths, fill_col=None):
    ws = wb.create_sheet(title)
    for i, (h, w) in enumerate(zip(header, widths), 1):
        c = ws.cell(row=1, column=i, value=h)
        c.font, c.fill, c.border = Font(bold=True, color="FFFFFF", name="Arial", size=10), HDR, BORDER
        c.alignment = Alignment(wrap_text=True, vertical="center")
        ws.column_dimensions[get_column_letter(i)].width = w
    for r, row in enumerate(rows, 2):
        for i, v in enumerate(row, 1):
            c = ws.cell(row=r, column=i, value=v)
            c.border, c.alignment = BORDER, Alignment(wrap_text=True, vertical="top")
            c.font = Font(name="Consolas" if isinstance(v, str) and v.startswith(("show ", "display ", "interface", "ipv6 ")) else "Arial", size=10)
        if fill_col is not None:
            key = row[fill_col]
            if key in FILL:
                ws.cell(row=r, column=fill_col + 1).fill = PatternFill("solid", fgColor=FILL[key])
    ws.freeze_panes = "A2"
    if rows:
        ws.auto_filter.ref = f"A1:{get_column_letter(len(header))}{len(rows) + 1}"
    return ws


def write_xlsx(rep: dict, gaps: list[dict], path):
    wb = Workbook()
    ws = wb.active
    ws.title = "Summary"
    m, t = rep["meta"], rep["totals"]
    lines = [("Basic IPv6 Deployment Tech Report", None), ("", None),
             ("Input", m.get("inventory")), ("Engine", m.get("engine")),
             ("Started", m.get("started")), ("Finished", m.get("finished")), ("", None),
             ("Total devices", t["total"]), ("Supported", t["Supported"]), ("Unsupported (replace)", t["Unsupported"]),
             ("Not assessed", t["Not assessed"]), ("", None),
             ("Basis", "RIPE-772 «Requirements for IPv6 in ICT Equipment», Mandatory and active Conditional requirements")]
    for i, (k, v) in enumerate(lines, 1):
        ws.cell(row=i, column=1, value=k).font = Font(bold=True, size=16 if i == 1 else 11, name="Arial")
        if v is not None:
            ws.cell(row=i, column=2, value=v).font = Font(name="Arial", size=11)
    ws.column_dimensions["A"].width, ws.column_dimensions["B"].width = 30, 70

    _sheet(wb, "You should replace",
           ["Device", "IP", "Vendor", "FAIL · feature missing", "Evidence: command", "Evidence: output"],
           [[d["name"], d["host"], d["vendor"], f'{r["id"]} {clean_req(r["requirement"])}',
             (r.get("evidence") or {}).get("command", ""), (r.get("evidence") or {}).get("line", "")]
            for d in rep["replace"] for r in d["reasons"]],
           [16, 15, 10, 50, 36, 40])

    _sheet(wb, "Supported", ["Device", "IP", "Vendor", "PASS", "Current state"],
           [[d["name"], d["host"], d["vendor"], (d.get("counts") or {}).get("PASS", 0), d.get("current_state") or ""]
            for d in rep["supported"]],
           [18, 15, 10, 8, 18])

    _sheet(wb, "Not assessed", ["Device", "IP", "Reason", "Details", "How to fix"],
           [[d["name"], d["host"], d.get("reason"), d.get("detail") or "", d.get("action")] for d in rep["not_assessed"]],
           [18, 15, 22, 50, 50])

    all_rows = []
    for g in gaps:
        for r in g.get("results", []):
            st = "FAIL · feature missing" if r["status"] == "FAIL" else r["status"]
            ev = r.get("evidence") or {}
            all_rows.append([g["name"], g["host"], g.get("verdict"), r["id"], r["level"], clean_req(r["requirement"]),
                             st, r.get("reason") or "", ev.get("command", ""), ev.get("line", "")])
    _sheet(wb, "All results (gap)", ["Device", "IP", "Verdict", "ID", "Level", "Requirement", "Status",
                                    "Reason", "Evidence: command", "Evidence: output"],
           all_rows, [16, 14, 13, 7, 11, 46, 15, 34, 30, 36], fill_col=6)
    wb.save(path)
