"""NetBox-оос төхөөрөмжийн role (ангилал)-ийг унших — зөвхөн унших token хангалттай.

roles(url, token) → {"10.0.0.1": "core-router", "2001:db8::1": "core-router", …}
NetBox 3.x (device_role) ба 4.x (role) хоёуланг дэмжинэ. Нэмэлт сан шаардлагагүй (urllib).
"""
from __future__ import annotations

import json
import ssl
import urllib.request


def _get(url, token, verify=True):
    req = urllib.request.Request(url, headers={"Authorization": f"Token {token}", "Accept": "application/json"})
    ctx = None if verify else ssl._create_unverified_context()
    with urllib.request.urlopen(req, timeout=20, context=ctx) as r:
        return json.loads(r.read().decode())


def roles(base_url: str, token: str, verify_tls: bool = True) -> dict:
    url = base_url.rstrip("/") + "/api/dcim/devices/?status=active&limit=500&brief=0"
    out = {}
    while url:
        data = _get(url, token, verify_tls)
        for d in data.get("results", []):
            role = (d.get("role") or d.get("device_role") or {}).get("slug")
            for key in ("primary_ip4", "primary_ip6", "primary_ip"):
                ip = (d.get(key) or {}).get("address")
                if ip and role:
                    out[ip.split("/")[0]] = role
            if d.get("name") and role:
                out[d["name"]] = role
        url = data.get("next")
    return out
