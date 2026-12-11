"""Ямар ч бүтэцтэй төхөөрөмжийн жагсаалтыг (dev.yaml, Ansible, Nornir, Netmiko …)
нэг стандарт хэлбэрт хөрвүүлэх уншигч.

Стандарт хэлбэр (төхөөрөмж бүр):
    name, host, port, username, password, vendor, netmiko_hint, role

Хэрхэн танидаг вэ:
  1. Түлхүүрийн нэрийг ижил утгатай нэрсийн жагсаалтаар (ALIASES) таана:
       ip / host / ansible_host / mgmt_ip  → host
       pass / password / pwd / secret      → password  гэх мэт
  2. Утгаар нь таана: IP хаяг шиг утга → host, тоо → port, "cisco" → vendor
  3. Бүтцийг рекурсив байдлаар (давхарга давхаргаар) гүйж, төхөөрөмжийг олно:
       - жагсаалт:            devices: [ {ip: …}, … ]
       - нэр → тохиргоо:      rtr1: {hostname: 10.0.0.1, …}      (Nornir)
       - бүлэг, удамшил:      all: {vars: …, children: {routers: {hosts: …}}} (Ansible)
       - зөвхөн IP:           hosts: {10.0.0.1: null}  эсвэл  - 10.0.0.1
     vendor заавал: show version ашиглахгүй тул Py модулийг зөвхөн vendor-оор сонгоно.
  4. Бүлгийн түвшний username/password/vendor-ийг доорх төхөөрөмжүүд өвлөнө.
  5. Асуудлыг хоёр төрөлд ангилна (den.yaml-ийн жишгээр):
       АЛДАА        — тухайн төхөөрөмжийг үнэлэх боломжгүй (IP буруу, нэвтрэх эрх алга)
       АНХААРУУЛГА  — ажиллана, гэхдээ шалгах хэрэгтэй (үл мэдэгдэх түлхүүр, давхардал)

Ашиглах:
    python inventory_loader.py dev.yaml            # жагсаалт + асуудлууд
    python inventory_loader.py dev.yaml --map mgmt_address=host
"""
from __future__ import annotations

import argparse
import difflib
import ipaddress
import os
import re
import sys
from dataclasses import dataclass, field, asdict

import yaml

# ------------------------------------------------------------------ толь бичиг
ALIASES = {
    "host":     ["host", "ip", "address", "ip_address", "ipaddr", "ipv4", "ipv6",
                 "primary_ip", "hostip", "mgmt", "management"],
    "port":     ["port", "ssh", "ssh_port", "sshport"],
    "username": ["username", "user", "usr", "login", "uname"],
    "password": ["password", "pass", "passwd", "pwd"],
    "enable_secret": ["enable_secret", "secret", "enable", "enable_password", "enable_pass", "secret_enable"],
    "password_env": ["password_env", "pass_env", "pwd_env"],
    "vendor":   ["vendor", "platform", "os", "network_os", "manufacturer", "make",
                 "type", "netmiko_type"],
    "name":     ["name", "hostname", "sysname", "devname"],
    "role":     ["role", "function", "category"],
}
# Хасах угтвар: ansible_host → host, mgmt_ip → ip, device_role → role
PREFIXES = ("ansible_", "netmiko_", "device_", "mgmt_", "management_")
# Бүлгийн нийтлэг тохиргоо (доорх төхөөрөмжүүд өвлөнө)
GROUP_VARS = {"vars", "defaults", "default", "common", "global", "settings", "group_vars"}
# Төхөөрөмжийн доторх дэд хэсэг (Nornir data, connection_options гэх мэт)
DEVICE_SUB = {"data", "vars", "attributes", "connection", "credentials", "auth", "ssh",
              "connection_options", "netmiko", "extras"}
# Мэдэгдэж байгаа ч системд хэрэггүй түлхүүр — анхааруулга өгөхгүй
IGNORE = {"description", "desc", "site", "location", "model", "serial", "tags", "groups",
          "group", "comment", "notes", "interfaces", "vlans", "children", "hosts", "devices",
          "inventory", "timeout", "become", "connection_type", "id"}

ROLE_WORDS = re.compile(r"router|switch|firewall|fw|cpe|balancer|lb|gateway|core|access|edge", re.I)

# (хайх загвар, вендор, Netmiko device_type) — дараалал чухал: asa, xe нь cisco-оос өмнө
# Хамрах хүрээ: RIPE-772 4.3 (L2 свитч) ба 4.4 (рутер / L3 свитч) — зөвхөн рутер, свитч
VENDORS = [
    (r"ios[-_ ]?xe|cisco_xe",              "cisco",    "cisco_xe"),
    (r"cisco|\bios\b|catalyst|isr",        "cisco",    "cisco_ios"),
    (r"juniper|junos|\bmx\b|\bex\b|qfx",   "juniper",  "juniper_junos"),
]

# Рутер/свитч биш төхөөрөмж (firewall, load balancer, CPE) — RIPE-772 4.5–4.7, хамрах хүрээнээс гадуур
OUT_OF_SCOPE = re.compile(r"\basa\b|cisco_asa|\bsrx\b|\busg\b|forti|\bf5\b|big[-_ ]?ip|tmsh|haproxy|"
                          r"openwrt|firewall|balancer|\bcpe\b", re.I)

SUPPORTED = ("allowed values: cisco, cisco_ios, cisco_xe, juniper "
             "(routers and switches — RIPE-772 4.3, 4.4)")

# ------------------------------------------------------------------ өгөгдөл
@dataclass
class Device:
    name: str | None = None
    host: str | None = None
    port: int = 22
    username: str | None = None
    password: str | None = field(default=None, repr=False)
    enable_secret: str | None = field(default=None, repr=False)   # Cisco: > → # (байхгүй бол password)
    vendor: str | None = None          # cisco, juniper … (вендорын гэр бүл)
    netmiko_hint: str | None = None    # cisco_ios … (show version-оор нарийвчилна)
    role: str | None = None
    ssh_enabled: bool = True
    source: str = ""                   # файл дахь байршил: devices[2], all.children…

    def public(self):
        d = asdict(self)
        d["password"] = "********" if self.password else None
        d["enable_secret"] = "********" if self.enable_secret else None
        return d


@dataclass
class Problem:
    level: str      # "ERROR" | "WARNING"
    where: str
    text: str
    hint: str = ""
    host: str = ""      # алдаатай мөрөөс уншигдсан IP / вендор (GUI-д харуулахад)
    vendor: str = ""


# ------------------------------------------------------------------ туслах
def _norm_key(k) -> str:
    k = str(k).strip().lower().replace("-", "_").replace(" ", "_")
    for p in PREFIXES:
        if k.startswith(p) and len(k) > len(p):
            k = k[len(p):]
            break
    return k


def _is_ip(v) -> bool:
    try:
        ipaddress.ip_address(str(v).split("/")[0])
        return True
    except ValueError:
        return False


IPISH = re.compile(r"^\d{1,3}(\.\d{1,3}){3}(/\d+)?$|^[0-9a-fA-F:]*:[0-9a-fA-F:.]*(/\d+)?$")


def _ipish(v) -> bool:
    """IP хаяг шиг харагдаж байна уу (буруу ч гэсэн) — алдааг илрүүлэхэд."""
    return v is not None and bool(IPISH.match(str(v).strip()))


def _vendor(v):
    s = str(v).lower()
    for pat, ven, hint in VENDORS:
        if re.search(pat, s):
            return ven, hint
    return None, None


def _password(v):
    """${VAR} эсвэл $VAR гэж бичсэн бол орчны хувьсагчаас уншина."""
    m = re.fullmatch(r"\$\{?(\w+)\}?", str(v).strip())
    return os.environ.get(m.group(1)) if m else str(v)


# ------------------------------------------------------------------ уншигч
class InventoryLoader:
    def __init__(self, extra_aliases: dict[str, str] | None = None):
        self.lookup = {a: canon for canon, al in ALIASES.items() for a in al}
        for src, canon in (extra_aliases or {}).items():
            self.lookup[_norm_key(src)] = canon
        self.devices: list[Device] = []
        self.problems: list[Problem] = []

    # --- нэг түвшний түлхүүрүүдийг ангилах
    def _fields(self, node: dict, where: str, warn: bool):
        fields, children = {}, {}
        for k, v in node.items():
            nk = _norm_key(k)
            canon = self.lookup.get(nk)
            if isinstance(v, (dict, list)) or (v is None and _ipish(k)):
                children[k] = v
            elif canon:
                fields[canon] = v
            elif warn and nk not in IGNORE and v is not None:
                close = difflib.get_close_matches(nk, list(self.lookup), n=1, cutoff=0.75)
                self.problems.append(Problem(
                    "WARNING", where, f'unknown key "{k}", ignored',
                    f'→ did you mean "{close[0]}"?' if close else ""))
        return fields, children

    @staticmethod
    def _looks_like_device(fields: dict) -> bool:
        return "host" in fields or any(_ipish(v) for v in fields.values())

    # --- рекурсив гүйлт
    def _walk(self, node, ctx: dict, name_hint, where: str):
        if isinstance(node, list):
            for i, x in enumerate(node):
                self._walk(x, ctx, None, f"{where}[{i}]")
            return
        if node is None or not isinstance(node, dict):
            # hosts: {10.0.0.1: null}  эсвэл  - 10.0.0.1
            val = name_hint if node is None else node
            if val is not None and _ipish(val):
                self._add({**ctx, "host": val}, name_hint, where)
            return

        fields, children = self._fields(node, where, warn=False)
        # бүлгийн нийтлэг тохиргоог (vars, defaults) эхэлж өвлүүлнэ
        local = dict(ctx)
        for k in [c for c in children if _norm_key(c) in GROUP_VARS and isinstance(children[c], dict)]:
            gf, _ = self._fields(children.pop(k), f"{where}.{k}", warn=True)
            local.update(gf)
        local.update(fields)

        if self._looks_like_device(fields) or _ipish(name_hint):
            self._fields(node, where, warn=True)            # үл мэдэгдэх түлхүүрийн анхааруулга
            for k, sub in children.items():                  # data:, connection_options: …
                if _norm_key(k) in DEVICE_SUB and isinstance(sub, dict):
                    sf, ss = self._fields(sub, f"{where}.{k}", warn=True)
                    local.update(sf)
                    for k2, sub2 in ss.items():              # connection_options.netmiko.extras …
                        if isinstance(sub2, dict):
                            local.update(self._fields(sub2, f"{where}.{k}.{k2}", warn=False)[0])
            self._add(local, name_hint, where)
        else:
            for k, v in children.items():
                self._walk(v, local, k, f"{where}.{k}" if where else str(k))

    # --- нэг төхөөрөмжийг стандарт хэлбэрт оруулах
    def _add(self, f: dict, name_hint, where: str):
        d = Device(source=where)
        # host: шууд, эсвэл нэр нь IP бол (Nornir-ийн hostname: 10.0.0.1)
        host = f.get("host")
        if host is None and _ipish(f.get("name")):
            host = f.pop("name")
        if host is None and _ipish(name_hint):
            host = name_hint
        d.host = str(host).split("/")[0].strip("[]") if host is not None else None
        d.name = str(f.get("name") or name_hint or d.host)

        # port / ssh: тоо → порт, тийм/үгүй → SSH боломжтой эсэх
        p = f.get("port")
        if isinstance(p, bool) or str(p).lower() in ("yes", "no", "true", "false", "on", "off"):
            d.ssh_enabled = str(p).lower() in ("true", "yes", "on")
        elif p is not None:
            if str(p).isdigit() and 0 < int(p) < 65536:
                d.port = int(p)
            else:
                self.problems.append(Problem("ERROR", where, f"invalid SSH port: {p!r}", "→ a number between 1 and 65535",
                                             host=d.host or "", vendor=str(f.get("vendor") or "")))
                return

        d.username = str(f["username"]) if f.get("username") is not None else None
        if f.get("password") is not None:
            d.password = _password(f["password"])
        elif f.get("password_env"):
            d.password = os.environ.get(str(f["password_env"]))

        if f.get("enable_secret") is not None:
            d.enable_secret = _password(f["enable_secret"])

        # vendor ба role: "type" гэх мэт хоёрдмол түлхүүрийг утгаар нь ялгана
        raw_v = f.get("vendor")
        errs_v = None
        if raw_v is None:
            errs_v = ("vendor is missing", "→ " + SUPPORTED)
        else:
            d.vendor, d.netmiko_hint = (None, None) if OUT_OF_SCOPE.search(str(raw_v)) else _vendor(raw_v)
            if OUT_OF_SCOPE.search(str(raw_v)):
                errs_v = (f'out of scope: "{raw_v}" is not a router or switch',
                          "→ the system assesses only RIPE-772 4.3 (L2 switch) and 4.4 (router / L3 switch)")
            elif d.vendor is None and ROLE_WORDS.search(str(raw_v)) and "role" not in f:
                f["role"] = raw_v
            elif d.vendor is None:
                errs_v = (f'unsupported vendor: "{raw_v}"', "→ " + SUPPORTED)
        d.role = str(f["role"]) if f.get("role") is not None else None

        # --- шалгалт
        errs = []
        if not d.host:
            errs.append(("IP address (host) is missing", "→ add an ip: or host: field"))
        elif not _is_ip(d.host):
            if re.fullmatch(r"[A-Za-z0-9.-]+", d.host) and not re.fullmatch(r"[\d.]+", d.host):
                self.problems.append(Problem("WARNING", where, f'"{d.host}" is not an IP, treated as a DNS name'))
            else:
                errs.append((f"invalid IP address: {d.host}", "→ e.g. 10.0.0.1 or 2001:db8::1"))
        if not d.username:
            errs.append(("username is missing", "→ add it to the device or to defaults/vars"))
        if not d.password:
            errs.append(("password is missing", "→ pass: or password_env: (environment variable)"))
        if errs_v:
            errs.append(errs_v)
        if not d.ssh_enabled:
            self.problems.append(Problem("WARNING", where, "SSH disabled", "→ will be marked 'Manual check'"))
        for text, hint in errs:
            self.problems.append(Problem("ERROR", where, text, hint, host=d.host or "", vendor=str(raw_v or "")))
        if errs:
            return
        if any(x.host == d.host and x.port == d.port for x in self.devices):
            self.problems.append(Problem("WARNING", where, f"{d.host}:{d.port} is duplicated, the first one is used"))
            return
        self.devices.append(d)

    # --- нийтийн функц
    def load(self, path: str) -> list[Device]:
        try:
            with open(path, encoding="utf-8") as fh:
                data = yaml.safe_load(fh)
        except yaml.YAMLError as e:
            mark = getattr(e, "problem_mark", None)
            line = f"line {mark.line + 1}" if mark else "file"
            self.problems.append(Problem("ERROR", line, "YAML could not be parsed", str(getattr(e, "problem", e))))
            return []
        self._walk(data, {}, None, "")
        if not self.devices and not any(p.level == "ERROR" for p in self.problems):
            self.problems.append(Problem("ERROR", "file", "no devices found",
                                         "→ check that the file contains entries with an IP address"))
        return self.devices


def report(loader: InventoryLoader, path: str):
    print(f"\n=== {path}: {len(loader.devices)} devices ===")
    for d in loader.devices:
        p = d.public()
        print(f"  {p['name']:<12} {p['host']:<16} :{p['port']:<5} {str(p['username']):<8} "
              f"{p['password'] or '-':<9} {str(p['vendor']):<9} {str(p['netmiko_hint']):<14} {p['role'] or '-'}")
    for pr in loader.problems:
        print(f"  [{pr.level}] {pr.where or 'root'}: {pr.text}" + (f"\n           {pr.hint}" if pr.hint else ""))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Device inventory reader")
    ap.add_argument("files", nargs="+")
    ap.add_argument("--map", action="append", default=[], help="field alias: mgmt_address=host")
    a = ap.parse_args()
    extra = dict(m.split("=", 1) for m in a.map)
    bad = False
    for f in a.files:
        L = InventoryLoader(extra)
        L.load(f)
        report(L, f)
        bad |= any(p.level == "ERROR" for p in L.problems)
    sys.exit(1 if bad else 0)
