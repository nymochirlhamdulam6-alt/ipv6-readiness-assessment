"""Бүх үе шатыг холбоно: 1. Config → 2. RIPE-772 Readiness → 3. Report.

Ажиллагааны явцыг <run_dir>/state.json-д бичнэ (вэб GUI үүнийг уншиж харуулна).

    runs/<id>/inventory.yaml   оролт (нууц үг тайланд гарахгүй)
    runs/<id>/raw/*.json       1. түүхий гаралт
    runs/<id>/current/*.json   2. баримт (Current)
    runs/<id>/gap/*.json       2. зөрүү (gap.json)
    runs/<id>/report.json      3. Tech Report
    runs/<id>/report.xlsx      3. Excel
"""
from __future__ import annotations

import json
import threading
import time
import traceback
from pathlib import Path

import collect
import rdb
import readiness
import report
from catalog import load_catalog
from inventory_loader import InventoryLoader

STATUS_TEXT = {"pending": "Queued", "collecting": "Loading", "collected": "Collected",
               "unreachable": "Unreachable", "auth_failed": "Authentication failed", "low_privilege": "Insufficient privilege",
               "input_error": "Input error", "unsupported_vendor": "Unsupported vendor",
               "manual": "Manual check"}

SECTION_SHORT = {"4.3": "4.3 L2 switch", "4.4": "4.4 Router"}
ACTIVE: set[str] = set()      # энэ процесст яг одоо явагдаж буй үнэлгээнүүд


def write_atomic(path: Path, text: str, tries: int = 40):
    """Windows дээр өөр урсгал файлыг уншиж байхад os.replace PermissionError өгдөг —
    хэдэн удаа дахин оролдоно."""
    tmp = path.with_name(path.name + f".{threading.get_ident()}.tmp")
    tmp.write_text(text, encoding="utf-8")
    for i in range(tries):
        try:
            tmp.replace(path)
            return True
        except PermissionError:
            time.sleep(0.025 * (i + 1))
    tmp.unlink(missing_ok=True)
    return False


def read_text(path: Path, tries: int = 20) -> str:
    for i in range(tries):
        try:
            return path.read_text(encoding="utf-8")
        except PermissionError:
            time.sleep(0.025 * (i + 1))
    return path.read_text(encoding="utf-8")


def effective_state(s: dict) -> dict:
    """Сервер унтарч/тасарсан үнэлгээ 'running' хэвээр гацахгүй."""
    if s.get("status") == "running" and s.get("id") not in ACTIVE:
        s = {**s, "status": "interrupted",
             "error": s.get("error") or "The assessment was interrupted (server stopped or an error occurred). Delete it and start again."}
    return s


class Run:
    def __init__(self, run_dir: Path, inventory: str, engine: str, **opts):
        self.dir = Path(run_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.lock = threading.Lock()
        self.opts = opts
        self.state = {"id": self.dir.name, "status": "running", "stage": "config", "engine": engine,
                      "inventory": Path(inventory).name, "started": time.strftime("%Y-%m-%d %H:%M:%S"),
                      "finished": None, "devices": {}, "error": None}
        self.inventory, self.engine = inventory, engine
        self.names: dict = {}
        self._dirty = False

    # --- төлөв
    def save(self):                                    # алдаа гарвал дараагийн save дахин бичнэ
        with self.lock:
            text = json.dumps(self.state, ensure_ascii=False)
            self._dirty = False
        try:
            if not write_atomic(self.dir / "state.json", text):
                self._dirty = True
        except OSError:
            self._dirty = True

    def _flusher(self):
        """Команд бүрт файл бичихгүй — 0.25 сек тутам нэг удаа (Windows антивирус бичилт бүрийг шалгадаг)."""
        while self.state["status"] == "running":
            time.sleep(0.25)
            if self._dirty:
                self.save()

    def log(self, text):                               # GUI-д харагдахгүй — зөвхөн runs/<id>/run.log
        try:
            with open(self.dir / "run.log", "a", encoding="utf-8") as fh:
                fh.write(f"{time.strftime('%H:%M:%S')} {text}\n")
        except OSError:
            pass

    def dev(self, key, **kw):
        with self.lock:
            d = self.state["devices"].setdefault(key, {})
            d.update(kw)
            if "status" in kw:
                d["status_text"] = STATUS_TEXT.get(kw["status"], kw["status"])
            self._dirty = True                         # _flusher бичнэ

    # --- Process: төхөөрөмж бүрийн алхам (GUI-ийн "Process" хэсэг)
    #     input → ssh → auth → collect → compare → verdict;  s: run | ok | fail | skip
    def step(self, key, name, s, d=None):
        with self.lock:
            st = self.state["devices"].setdefault(key, {}).setdefault("steps", {})
            cur = st.setdefault(name, {})
            cur.update(s=s, t=time.strftime("%H:%M:%S"))
            if d is not None:
                cur["d"] = d
            self._dirty = True

    def _steps(self, key):
        return self.state["devices"].get(key, {}).get("steps", {})

    def on_event(self, mid, kind, **data):
        if kind == "start":
            phase = "Connecting via Salt" if self.engine == "salt" else "Connecting via SSH"
            self.dev(mid, status="collecting", n=0, started=time.strftime("%H:%M:%S"), t0=time.time(), phase=phase)
            self.step(mid, "ssh", "run", phase)
        elif kind == "phase":
            text = data["text"]
            self.dev(mid, phase=text)
            if text.startswith("Connected"):
                self.step(mid, "ssh", "ok", text.split("·", 1)[-1].strip() or "connected")
                self.step(mid, "auth", "run", "Checking prompt")
            elif text.startswith(("Entering enable", "Checking privilege")):
                self.step(mid, "auth", "run", text)
        elif kind == "cmd":
            self.dev(mid, n=data["n"], total=data["total"])
            auth = self._steps(mid).get("auth", {})
            if auth.get("s") != "ok":
                self.step(mid, "ssh", "ok")
                priv = str(auth.get("d") or "").startswith(("Checking privilege", "Entering enable"))
                self.step(mid, "auth", "ok", "privileged mode" if priv else "logged in")
            self.step(mid, "collect", "run", f"{data['n']}/{data['total']} commands")
        elif kind == "done":
            t0 = self.state["devices"].get(mid, {}).get("t0") or time.time()
            self.dev(mid, finished=time.strftime("%H:%M:%S"), seconds=round(time.time() - t0, 1), phase=None)
            self._collect_done(mid, data.get("status"), data.get("errors") or 0)
        elif kind == "log":
            self.log(data["text"])

    def _collect_done(self, mid, status, errors=0):
        total = self.state["devices"].get(mid, {}).get("total") or 0
        if status == "collected":
            done = f"{total}/{total} commands" + (f" · {errors} no output (timeout)" if errors else "")
            for k, d in (("ssh", None), ("auth", None), ("collect", done)):
                if self._steps(mid).get(k, {}).get("s") != "ok" or d:
                    self.step(mid, k, "ok", d)
            return
        text = STATUS_TEXT.get(status, status or "failed")
        fail_at = {"unreachable": "ssh", "auth_failed": "ssh", "low_privilege": "auth"}.get(status)
        if not fail_at:                                # timeout г.м. — явагдаж байсан алхам дээр
            fail_at = next((k for k in ("collect", "auth", "ssh") if self._steps(mid).get(k, {}).get("s") == "run"), "ssh")
        order = ["ssh", "auth", "collect", "compare", "verdict"]
        for k in order[:order.index(fail_at)]:
            self.step(mid, k, "ok")
        self.step(mid, fail_at, "fail", text)
        for k in order[order.index(fail_at) + 1:]:
            self.step(mid, k, "skip")

    # --- үндсэн
    def run(self):
        ACTIVE.add(self.state["id"])
        threading.Thread(target=self._flusher, daemon=True).start()
        try:
            self._run()
        except Exception as e:                         # GUI-д алдааг харуулна
            self.state.update(status="error", error=f"{type(e).__name__}: {e}")
            (self.dir / "error.txt").write_text(traceback.format_exc(), encoding="utf-8")
            self.log("ERROR: " + self.state["error"])
        finally:
            if self.state["status"] == "running":      # ямар нэг шалтгаанаар дуусаагүй
                self.state.update(status="error", error=self.state.get("error") or "Assessment did not finish")
            self.save()
            ACTIVE.discard(self.state["id"])

    def _run(self):
        db_path = self.opts.get("db") or str(rdb.DEFAULT_DB)
        # ---------- 1. CONFIG
        self.state["now"] = "Reading dev.yaml"
        self.save()
        loader = InventoryLoader()
        loader.load(self.inventory)
        roles = self.opts.get("roles") or {}
        for d in loader.devices:
            if not d.role:
                d.role = roles.get(d.host) or roles.get(d.name)
        if self.opts.get("delete_inventory"):          # нууц үгтэй оролтыг дискэнд үлдээхгүй
            Path(self.inventory).unlink(missing_ok=True)
        self.log(f"Input: {len(loader.devices)} devices, "
                 f"{sum(p.level == 'ERROR' for p in loader.problems)} errors, "
                 f"{sum(p.level != 'ERROR' for p in loader.problems)} warnings")
        jobs, pre = collect.prepare(loader, load_catalog(db_path))
        self.names = {mid: dev.name for mid, dev, _ in jobs}
        for i, p in enumerate(pre):
            k = f"pre{i}"
            self.dev(k, name=p["name"], host=p.get("host", ""), vendor=p.get("vendor", ""),
                     status=p["status"], error=p["error"])
            if p["status"] == "manual":                 # dev.yaml зөв, гэхдээ ssh: no
                self.step(k, "input", "ok", "valid")
                self.step(k, "ssh", "skip", "ssh: no")
            else:
                self.step(k, "input", "fail", STATUS_TEXT.get(p["status"], p["status"]))
                self.step(k, "ssh", "skip")
            for n in ("auth", "collect", "compare"):
                self.step(k, n, "skip")
        for mid, dev, spec in jobs:
            self.dev(mid, name=dev.name, host=dev.host, vendor=dev.vendor, platform=spec["platform"],
                     status="pending", n=0, total=len(spec["commands"]))
            self.step(mid, "input", "ok", f"valid · {spec['platform']}")
        self.state["now"] = None
        self.log(f"1. Config: collecting from {len(jobs)} devices with {self.engine}")
        results = collect.run_engine(self.engine, jobs, self.dir, workers=self.opts.get("workers", 3),
                                     replay_dir=self.opts.get("replay_dir"), delay=self.opts.get("delay", 0.0),
                                     on_event=self.on_event)
        collected = collect.finalize(jobs, results, self.dir / "raw")
        for r in collected:
            self.dev(r["mid"], name=r["name"], status=r["status"], error=r.get("error"), prompt=r.get("prompt"))

        # ---------- 2. READINESS
        self.state["stage"] = "readiness"
        self.log("2. RIPE-772 Readiness: comparing Current and Required")
        db = rdb.load(db_path)
        (self.dir / "current").mkdir(exist_ok=True)
        (self.dir / "gap").mkdir(exist_ok=True)
        gaps = []
        for r in collected:
            with self.lock:
                self.state["now"] = f"{r['name']}: comparing Current ↔ Required"
                self._dirty = True
            ok = r["status"] == "collected"
            if ok:
                self.step(r["mid"], "compare", "run", "Current ↔ Required")
                if self.opts.get("delay"):              # туршилтын горимд алхам харагдах хугацаа
                    time.sleep(self.opts["delay"] * 6)
            cur, gap = readiness.assess_device(r, db)
            gap["mid"] = r["mid"]
            (self.dir / "current" / f"{r['mid']}.json").write_text(json.dumps(cur, ensure_ascii=False, indent=1), encoding="utf-8")
            (self.dir / "gap" / f"{r['mid']}.json").write_text(json.dumps(gap, ensure_ascii=False, indent=1), encoding="utf-8")
            self.dev(r["mid"], verdict=gap["verdict"])
            if ok and gap.get("parser") is False:
                self.step(r["mid"], "compare", "fail", gap.get("reason") or "No parser")
            elif ok:
                secs = " + ".join(SECTION_SHORT.get(x, x) for x in gap.get("sections", []))
                self.step(r["mid"], "compare", "ok", f"{secs} · {len(gap.get('results', []))} requirements")
            self.step(r["mid"], "verdict", "ok", gap["verdict"])
            gaps.append(gap)
        for i, p in enumerate(pre):
            reason = readiness.NOT_ASSESSED.get(p["status"], p["status"])
            gaps.append({"mid": None, "name": p["name"], "host": p.get("host", ""), "vendor": p.get("vendor"),
                         "verdict": "Not assessed", "reason": reason, "detail": p["error"], "results": [], "counts": {}})
            self.dev(f"pre{i}", verdict="Not assessed")
            self.step(f"pre{i}", "verdict", "ok", "Not assessed")

        # ---------- 3. REPORT
        self.state.update(stage="report", now="Generating the Basic IPv6 Deployment Tech Report")
        self.log("3. Report: generating the Basic IPv6 Deployment Tech Report")
        meta = {"inventory": self.state["inventory"], "engine": self.engine, "started": self.state["started"],
                "finished": time.strftime("%Y-%m-%d %H:%M:%S"), "run": self.state["id"]}
        rep = report.build(gaps, meta)
        (self.dir / "report.json").write_text(json.dumps(rep, ensure_ascii=False, indent=1), encoding="utf-8")
        report.write_xlsx(rep, gaps, self.dir / "report.xlsx")
        t = rep["totals"]
        self.log(f"Done: Supported {t['Supported']} · Unsupported {t['Unsupported']} · Not assessed {t['Not assessed']}")
        self.state.update(status="done", stage="done", finished=meta["finished"], totals=t, now=None)
        self.save()


def start(run_dir, inventory, engine, background=True, **opts) -> Run:
    r = Run(run_dir, inventory, engine, **opts)
    ACTIVE.add(r.state["id"])                          # thread эхлэхээс өмнө "явагдаж байна"
    r.save()
    if background:
        threading.Thread(target=r.run, daemon=True).start()
    else:
        r.run()
    return r


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="Full IPv6 readiness assessment (no GUI)")
    ap.add_argument("inventory")
    ap.add_argument("--engine", choices=["salt", "netmiko", "replay"], default="salt")
    ap.add_argument("--replay-dir")
    ap.add_argument("--out", default=str(Path(__file__).resolve().parent / "runs"))
    a = ap.parse_args()
    run = start(Path(a.out) / time.strftime("%Y%m%d-%H%M%S"), a.inventory, a.engine,
                background=False, replay_dir=a.replay_dir)
    print(json.dumps(run.state.get("totals"), ensure_ascii=False), "→", run.dir)
