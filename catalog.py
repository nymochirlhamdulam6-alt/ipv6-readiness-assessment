"""Командын каталог: шаардлагын сангийн 'Цуглуулалт' ба 'Платформууд' хуудаснаас
вендор бүрт ажиллуулах командуудыг (үндсэн + нөөц) гаргана.

dev.yaml-ийн vendor  →  каталогийн платформ  →  Netmiko device_type
"""
from __future__ import annotations

import re
from openpyxl import load_workbook

from i18n import GROUP, tr

# inventory_loader-ийн (vendor, netmiko_hint)  →  (каталогийн платформ, Netmiko device_type)
# Хамрах хүрээ: RIPE-772 4.3 (L2 свитч) ба 4.4 (рутер / L3 свитч) — Cisco IOS/IOS-XE ба Juniper Junos
PLATFORM = {
    ("cisco", "cisco_ios"): ("cisco_ios", "cisco_ios"),
    ("cisco", "cisco_xe"):  ("cisco_ios", "cisco_xe"),
    ("juniper", "juniper_junos"): ("juniper_junos", "juniper_junos"),
}

# Эрхийн шалгалт: (команд, хангалттай эрхийн загвар). None = шалгахгүй (ш)
PRIVILEGE = {
    "cisco_ios": ("show privilege", r"level is 15"),
}

# Тохиргоо унших команд: танигдахгүй/эрхгүй бол бусад "танихгүй" нь эрхийн асуудал → Insufficient privilege
# (Junos class-д view-configuration алга, Cisco privilege < 15 г.м. — худал FAIL гаргахгүй)
CFG_BAD = ["unsupported", "cmd_error"]
CONFIG_CHECK = {
    "cisco_ios": ("show running-config", CFG_BAD),
    "juniper_junos": ("show configuration | display set", CFG_BAD),
}

# Нэвтэрсний дараа ">" байвал enable хийж "#" руу орох платформууд
ENABLE_MODE = {"cisco_ios"}

# show version-ийг шийдвэрт ашиглахгүй тул 'Таних' бүлгийг цуглуулахгүй
SKIP_GROUPS = {"Таних"}


def load_catalog(xlsx_path: str) -> dict:
    """{платформ: {"error_pattern": str, "privilege": (cmd, re)|None, "commands": [...]}}"""
    wb = load_workbook(xlsx_path, read_only=True)
    errors = {}
    for r in list(wb["Платформууд"].iter_rows(values_only=True))[1:]:
        if r[0] and r[3]:
            errors[r[0]] = re.escape(r[3]) if "|" not in r[3] else r[3]
    cat: dict = {}
    for r in list(wb["Цуглуулалт"].iter_rows(values_only=True))[1:]:
        plat, group, cmd, alt = r[0], r[1], r[2], r[3]
        if not plat or not cmd or group in SKIP_GROUPS:
            continue
        p = cat.setdefault(plat, {"error_pattern": errors.get(plat, r"(?!x)x"),
                                  "privilege": PRIVILEGE.get(plat), "config_check": CONFIG_CHECK.get(plat),
                                  "enable_mode": plat in ENABLE_MODE, "commands": []})
        tries = [str(cmd).strip()] + ([str(alt).strip()] if alt else [])
        facts = [f.strip() for f in str(r[7] or "").split(",") if f.strip()]
        p["commands"].append({"group": tr(GROUP, group), "try": tries, "facts": facts})
    return cat


def resolve(device) -> tuple[str, str] | tuple[None, None]:
    """Inventory-ийн төхөөрөмж → (каталогийн платформ, Netmiko device_type)."""
    return PLATFORM.get((device.vendor, device.netmiko_hint), (None, None))
