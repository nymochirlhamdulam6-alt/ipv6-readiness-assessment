"""Вендор бүрийн задлагч (багшийн зурган дээрх "Py" модулиуд).

parse(platform, collection) → {баримт: {"value", "from", "line"}}

Задлагч бүр тухайн платформын командын гаралтаас RIPE-772-ийн дүрмүүдэд хэрэгтэй баримтыг
гаргана. Команд ажиллаагүй бол түүнээс гарах баримт бичигдэхгүй (худал false гэж таамаглахгүй).
Хамрах хүрээ: RIPE-772 4.3 ба 4.4 — Cisco IOS/IOS-XE ба Juniper Junos.
"""
from . import cisco, juniper

PARSERS = {
    "cisco_ios": cisco.parse,
    "juniper_junos": juniper.parse,
}


def has_parser(platform: str) -> bool:
    return PARSERS.get(platform) is not None


def parse(platform: str, collection: dict) -> dict:
    fn = PARSERS.get(platform)
    return fn(collection) if fn else {}
