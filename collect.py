"""1. CONFIG үе шат — dev.yaml-ийн төхөөрөмжүүдээс мэдээлэл цуглуулах.

    python collect.py dev.yaml                       # Salt (salt-sproxy) — үндсэн горим
    python collect.py dev.yaml --engine netmiko      # Salt-гүй, шууд SSH (лабд алдаа хайхад)
    python collect.py dev.yaml --engine replay --replay-dir samples/replay   # хадгалсан гаралтаар

Бусад модуль (pipeline.py, вэб GUI) prepare() → run_engine() → finalize()-ийг дуудна.
Гаралт:  <run_dir>/raw/<төхөөрөмж>.json  (түүхий гаралт = нотолгоо)
Нууц үг ямар ч гаралтын файлд бичигдэхгүй. Salt-ын pillar файлууд ажил дуусахад устна.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import shutil
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from inventory_loader import InventoryLoader, report
from catalog import load_catalog, resolve

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("ripe772", HERE / "salt/_modules/ripe772.py")
ripe772 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ripe772)


def hostname_from_prompt(prompt: str | None) -> str | None:
    """'core-rtr-1#', '<Huawei-AR1>', 'user@mx1>', '[root@lb:Active] ~ #' → төхөөрөмжийн нэр"""
    if not prompt:
        return None
    p = prompt.strip().splitlines()[-1]
    p = re.sub(r"^\[?[^@\s]+@", "", p)                    # user@
    m = re.match(r"^\(([^)]+)\)", p)                       # F5: (bigip1)(cfg-sync …)(tmos)#
    if m:
        return m.group(1)
    p = re.sub(r"^([\[<])[~*]", r"\1", p)                  # Huawei CE: [~HUAWEI-CE1] (commit хийгээгүй)
    p = re.sub(r"[:\s(].*$|[#>$\]]+\s*$", "", p)           # :Active] ~ #, (config)#, #, >
    return p.strip("<>[] ") or None


def minion_id(name: str, i: int) -> str:
    return re.sub(r"[^A-Za-z0-9_-]", "_", name)[:40] or f"dev{i}"


def _noop(*a, **k):
    pass


# ------------------------------------------------------------------ бэлтгэл
def prepare(loader: InventoryLoader, catalog: dict):
    """→ (jobs, pre)  jobs: [(mid, device, spec)], pre: цуглуулахгүй төхөөрөмжүүд (шалтгаантай)"""
    pre = []
    for pr in loader.problems:
        if pr.level == "ERROR" and pr.where != "file" and not pr.where.startswith("line "):
            m = re.search(r"\[(\d+)\]$", pr.where)
            pos = f"dev.yaml device #{int(m.group(1)) + 1}" if m else pr.where
            text = pr.text + (f" {pr.hint}" if pr.hint else "")
            same = next((x for x in pre if x.get("_where") == pr.where), None)
            if same:                                   # нэг мөрийн олон алдааг нэгтгэнэ
                same["error"] += "\n" + text
                continue
            pre.append({"mid": None, "_where": pr.where, "name": pr.host or pos, "host": pr.host,
                        "vendor": pr.vendor, "status": "input_error", "error": f"{pos}:\n{text}"})
    jobs, used = [], set()
    for i, dev in enumerate(loader.devices):
        plat, ntype = resolve(dev)
        if plat not in catalog:
            pre.append({"mid": None, "name": dev.name, "host": dev.host, "vendor": dev.vendor,
                        "status": "unsupported_vendor", "error": f"{dev.vendor} is not in the command catalog"})
            continue
        if not dev.ssh_enabled:
            pre.append({"mid": None, "name": dev.name, "host": dev.host, "vendor": dev.vendor,
                        "status": "manual", "error": "No SSH — check manually via the web interface"})
            continue
        mid = minion_id(dev.name, i)
        while mid in used:
            mid += "_"
        used.add(mid)
        jobs.append((mid, dev, {"platform": plat, "netmiko_type": ntype, **catalog[plat]}))
    return jobs, pre


def _tracked(send, mid, spec, on_event, delay=0.0):
    """send()-ийг ороож, команд бүрийн явцыг мэдээлнэ (ямар хэсгийг шалгаж байгаа — GUI-д)."""
    total = len(spec["commands"])
    state = {"n": 0}
    group = {c: e.get("group") for e in spec["commands"] for c in e.get("try", [])}
    priv = (spec.get("privilege") or [None])[0]

    def wrapped(cmd):
        if cmd == priv:
            on_event(mid, "phase", text="Checking privilege")
        else:
            on_event(mid, "phase", text=f"Checking {group.get(cmd) or 'data'}")
        if delay:
            time.sleep(delay)
        out = send(cmd)
        if cmd != priv:
            state["n"] += 1
            on_event(mid, "cmd", command=cmd, n=min(state["n"], total), total=total)
        return out
    return wrapped


def _phased(find_prompt, enable, mid, on_event):
    """prompt авах / enable хийх шатыг GUI-д мэдээлнэ."""
    def fp():
        p = find_prompt()
        on_event(mid, "phase", text=f"Connected · {(p or '').strip()}")
        return p

    def en():
        on_event(mid, "phase", text="Entering enable (#) mode")
        return enable()
    return fp, en


# ------------------------------------------------------------------ Salt горим
def run_salt(jobs, workdir: Path, batch: int, timeout: int, on_event=_noop):
    salt_dir = workdir / "_salt"
    (salt_dir / "pillar").mkdir(parents=True, exist_ok=True)
    os.chmod(salt_dir, 0o700)
    master = {
        "roster": "file",
        "roster_file": str(salt_dir / "roster"),
        "pillar_roots": {"base": [str(salt_dir / "pillar")]},
        "file_roots": {"base": [str(HERE / "salt")]},
        "cachedir": str(salt_dir / "cache"),
        "pki_dir": str(salt_dir / "pki"),
        "log_file": str(salt_dir / "salt.log"),
    }
    (salt_dir / "master").write_text(json.dumps(master, indent=2))
    roster, top = {}, {"base": {}}
    for mid, dev, spec in jobs:
        roster[mid] = {}
        top["base"][mid] = [mid]
        pillar = {
            "proxy": {"proxytype": "netmiko", "device_type": spec["netmiko_type"], "host": dev.host,
                      "port": dev.port, "username": dev.username, "password": dev.password,
                      "secret": dev.enable_secret or dev.password},
            "ripe772": spec,
        }
        f = salt_dir / "pillar" / f"{mid}.sls"
        f.write_text(json.dumps(pillar))          # JSON нь YAML-ийн дэд хэлбэр тул Salt уншина
        os.chmod(f, 0o600)
        on_event(mid, "start")
    (salt_dir / "roster").write_text(json.dumps(roster))
    (salt_dir / "pillar" / "top.sls").write_text(json.dumps(top))

    cmd = ["salt-sproxy", "-c", str(salt_dir), "*", "ripe772.collect",
           "--sync-modules", "--batch-size", str(batch), "--out=json", "--static"]
    on_event(None, "log", text="$ " + " ".join(cmd))
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        raw = json.loads(p.stdout or "{}")
    except FileNotFoundError:
        raise RuntimeError("salt-sproxy not found: pip install salt salt-sproxy netmiko")
    except (json.JSONDecodeError, subprocess.TimeoutExpired) as e:
        raw = {}
        on_event(None, "log", text=f"Could not parse Salt output: {e}")
    finally:
        shutil.rmtree(salt_dir / "pillar", ignore_errors=True)   # нууц үгтэй файлуудыг устгана
    out = {}
    for mid, _, _ in jobs:
        r = raw.get(mid)
        out[mid] = r if isinstance(r, dict) and "status" in r else \
            {"status": "unreachable", "error": str(r) if r is not None else "No response from Salt"}
        on_event(mid, "done", status=out[mid]["status"], errors=_errors(out[mid]))
    return out


# ------------------------------------------------------------------ Netmiko горим
def run_netmiko(jobs, workers: int, on_event=_noop):
    from netmiko import ConnectHandler
    from netmiko.exceptions import NetmikoAuthenticationException, NetmikoTimeoutException

    def one(job):
        mid, dev, spec = job
        on_event(mid, "start")
        try:
            with ConnectHandler(device_type=spec["netmiko_type"], host=dev.host, port=dev.port,
                                username=dev.username, password=dev.password,
                                secret=dev.enable_secret or dev.password, conn_timeout=20) as c:
                send = _tracked(lambda x: c.send_command(x, read_timeout=90), mid, spec, on_event)
                fp, en = _phased(c.find_prompt, c.enable, mid, on_event)
                return mid, ripe772.run_commands(send, fp, spec, en)
        except NetmikoAuthenticationException as e:
            return mid, {"status": "auth_failed", "error": str(e).splitlines()[0]}
        except (NetmikoTimeoutException, OSError) as e:
            return mid, {"status": "unreachable", "error": str(e).splitlines()[0]}

    with ThreadPoolExecutor(max_workers=workers) as ex:
        return dict(ex.map(_with_done(one, on_event), jobs))


def _errors(res: dict) -> int:
    """timeout / холболтын алдаагаар гаралт авч чадаагүй командын тоо"""
    return sum(1 for c in res.get("commands") or [] if c.get("status") == "error")


def _with_done(one, on_event):
    """Төхөөрөмж бүрийн цуглуулалт дуусахад "done" үйл явдал илгээнэ (эхэлсэн/дууссан цаг)."""
    def wrapped(job):
        mid, res = one(job)
        on_event(mid, "done", status=res.get("status"), errors=_errors(res))
        return mid, res
    return wrapped


# ------------------------------------------------------------------ Replay горим
UNSUP_TEXT = {"cisco_ios": "% Invalid input detected at '^' marker.",
              "juniper_junos": "syntax error."}


def run_replay(jobs, replay_dir: Path, on_event=_noop, delay=0.0, workers=3):
    """Хадгалсан гаралтаар тоглуулна: <replay_dir>/<нэр эсвэл IP>/<команд>.txt
    Файл байхгүй команд → тухайн платформын 'танихгүй' алдааг буцаана.
    Файлын агуулга __TIMEOUT__ бол timeout гэж үзнэ. Хавтас байхгүй бол холбогдоогүй."""
    def fname(cmd):
        return re.sub(r"[^A-Za-z0-9]+", "_", cmd).strip("_") + ".txt"

    def one(job):
        mid, dev, spec = job
        on_event(mid, "start")
        if delay:
            time.sleep(delay * 3)
        d = next((replay_dir / n for n in (dev.name, dev.host) if (replay_dir / n).is_dir()), None)
        if d is None:
            return mid, {"status": "unreachable", "error": "SSH connection timed out (no replay folder)"}
        unsup_text = UNSUP_TEXT.get(spec["platform"], "command not found")
        state = {"enabled": False}

        def send(cmd):
            if state["enabled"] and (d / ("_enabled_" + fname(cmd))).exists():
                return (d / ("_enabled_" + fname(cmd))).read_text(encoding="utf-8")
            f = d / fname(cmd)
            if not f.exists():
                return unsup_text
            t = f.read_text(encoding="utf-8")
            if t.strip() == "__TIMEOUT__":
                raise TimeoutError("Pattern not detected (timeout)")
            return t

        prompt = (d / "_prompt.txt").read_text().strip() if (d / "_prompt.txt").exists() else f"{dev.name}#"

        def find_prompt():
            return (d / "_enable.txt").read_text().strip() if state["enabled"] else prompt

        def enable():             # _enable.txt байвал enable амжилттай (доторх нь шинэ prompt)
            if not (d / "_enable.txt").exists():
                raise ValueError("Failed to enter enable mode. Please ensure you pass the 'secret' argument")
            state["enabled"] = True

        fp, en = _phased(find_prompt, enable, mid, on_event)
        return mid, ripe772.run_commands(_tracked(send, mid, spec, on_event, delay), fp, spec, en)

    with ThreadPoolExecutor(max_workers=workers) as ex:
        return dict(ex.map(_with_done(one, on_event), jobs))


def run_engine(engine, jobs, run_dir: Path, *, workers=3, timeout=1800, replay_dir=None,
               delay=0.0, on_event=_noop):
    if engine == "salt":
        return run_salt(jobs, run_dir, workers, timeout, on_event)
    if engine == "netmiko":
        return run_netmiko(jobs, workers, on_event)
    return run_replay(jobs, Path(replay_dir or HERE / "samples/replay"), on_event, delay, workers)


# ------------------------------------------------------------------ дүгнэх, хадгалах
def finalize(jobs, results, raw_dir: Path) -> list[dict]:
    raw_dir.mkdir(parents=True, exist_ok=True)
    out = []
    for mid, dev, spec in jobs:
        r = results[mid]
        hn = hostname_from_prompt(r.get("prompt"))
        if hn and dev.name == dev.host:            # dev.yaml-д нэр байгаагүй бол prompt-оос
            dev.name = hn
        r.update(mid=mid, name=dev.name, host=dev.host, port=dev.port, vendor=dev.vendor,
                 role=dev.role, platform=spec["platform"])
        if r["status"] == "low_privilege":
            r["error"] = ("enable failed: " + r["enable_error"]) if r.get("enable_error") else \
                "insufficient privilege: " + str(r.get("privilege_output", "")).strip()[:200]
        (raw_dir / f"{mid}.json").write_text(json.dumps(r, ensure_ascii=False, indent=2), encoding="utf-8")
        out.append(r)
    return out


# ------------------------------------------------------------------ CLI
def main():
    ap = argparse.ArgumentParser(description="RIPE-772: collect data from devices")
    ap.add_argument("inventory")
    ap.add_argument("--catalog", default=str(HERE / "RIPE-772_shaardlaguud.xlsx"))
    ap.add_argument("--engine", choices=["salt", "netmiko", "replay"], default="salt")
    ap.add_argument("--replay-dir", default=str(HERE / "samples/replay"))
    ap.add_argument("--out", default=str(HERE / "runs"))
    ap.add_argument("--workers", type=int, default=10, help="number of devices to connect to concurrently")
    ap.add_argument("--timeout", type=int, default=1800)
    ap.add_argument("--map", action="append", default=[])
    a = ap.parse_args()

    loader = InventoryLoader(dict(m.split("=", 1) for m in a.map))
    loader.load(a.inventory)
    report(loader, a.inventory)
    jobs, pre = prepare(loader, load_catalog(a.catalog))
    run_dir = Path(a.out) / time.strftime("%Y%m%d-%H%M%S")
    run_dir.mkdir(parents=True, exist_ok=True)
    print(f"\n  collecting from {len(jobs)} devices ({a.engine})…")
    results = run_engine(a.engine, jobs, run_dir, workers=a.workers, timeout=a.timeout, replay_dir=a.replay_dir)
    done = finalize(jobs, results, run_dir / "raw")
    print(f"\n=== Collection: {run_dir} ===")
    for d in pre + done:
        c = d.get("commands") or []
        extra = f"ok={sum(x['status'] == 'ok' for x in c)} unsupported={sum(x['status'] == 'unsupported' for x in c)}" \
            if d["status"] == "collected" else d.get("error", "")
        print(f"  {str(d.get('name')):<14} {str(d.get('host', '')):<14} {d['status']:<17} {extra}")


if __name__ == "__main__":
    main()
