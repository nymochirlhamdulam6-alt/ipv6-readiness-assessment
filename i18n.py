"""Шаардлагын сан (RIPE-772_shaardlaguud.xlsx) монгол утгатай — системийн гаралтад англиар харуулна.

Сангийн файлыг өөрчлөхгүй; ачаалах үед утгыг энд хөрвүүлнэ.
"""
from __future__ import annotations

LEVEL = {"Заавал": "Mandatory", "Нөхцөлт": "Conditional", "Сонголтот": "Optional"}

CATEGORY = {                     # хамрах хүрээ: RIPE-772 4.3, 4.4
    "Байгууллага/ISP L2 свитч": "Enterprise/ISP L2 switch",
    "Рутер / L3 свитч": "Router / L3 switch",
}

PLANE = {"Удирдлага": "Management", "Дамжуулалт": "Forwarding"}

GROUP = {
    "ACL / бодлого": "ACL / policy", "Багц": "Package", "Бодлого": "Policy",
    "Бодлого (FortiOS ≤6.2)": "Policy (FortiOS ≤6.2)", "Бодлого (SRX)": "Policy (SRX)",
    "Бодлого (USG)": "Policy (USG)", "Интерфейс": "Interface", "Таних": "Identify",
    "Тохиргоо": "Configuration", "Удирдлага": "Management", "Урсгалын горим (SRX)": "Flow mode (SRX)",
    "Хөрш": "Neighbors", "Чиглүүлэлт": "Routing",
}


def tr(table: dict, value):
    """Хүснэгтэд байвал англи утга, үгүй бол байгаагаар нь."""
    return table.get(value, value) if isinstance(value, str) else value
