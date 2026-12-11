"""Вэб GUI — нэмэлт сангүй (Python стандарт сан).

    IPv6-Readiness.bat               # Windows: давхар товшино → сервер далд асаж, браузер нээгдэнэ
    python server.py                 # http://127.0.0.1:8080
    python server.py --open          # асаад браузерт нээнэ (аль хэдийн ажиллаж байвал зөвхөн нээнэ)
    python server.py --host 0.0.0.0 --port 8080

API:
    POST /api/validate            {"yaml": "..."}                  → жагсаалтын шалгалт
    POST /api/runs                {"yaml", "engine", "workers", "netbox_url", "netbox_token"} → {"id"}
    GET  /api/runs                                                 → өмнөх үнэлгээнүүд
    GET  /api/runs/<id>/state                                      → явц
    GET  /api/runs/<id>/report                                     → Tech Report
    GET  /api/runs/<id>/devices/<mid>                              → Deep config check (+ түүхий гаралт)
    GET  /api/runs/<id>/files/report.xlsx | gap.json               → татах
    GET  /api/sample                                               → жишээ dev.yaml
    DELETE /api/runs/<id>                                          → үнэлгээг устгах
    POST /api/shutdown                                             → серверийг зогсоох (зөвхөн энэ компьютерээс)
"""
from __future__ import annotations

import argparse
import shutil
import json
import mimetypes
import os
import re
import sys
import tempfile
import threading
import time
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent

# pyw (консолгүй) горимд stdout/stderr байхгүй → мэдээлэл, алдааг server.log-д бичнэ
WINDOWED = sys.stdout is None or sys.stderr is None
if WINDOWED:
    _log = open(HERE / "server.log", "a", encoding="utf-8", buffering=1)
    sys.stdout = sys.stdout or _log
    sys.stderr = sys.stderr or _log


def fatal(msg: str):
    """Консолгүй үед алдааг Windows-ийн цонхоор харуулна (консолтой бол зүгээр хэвлэнэ)."""
    print(msg, file=sys.stderr)
    if WINDOWED and os.name == "nt":
        import ctypes
        ctypes.windll.user32.MessageBoxW(0, msg, "IPv6 Readiness", 0x10)
    raise SystemExit(1)


try:
    import pipeline
    from inventory_loader import InventoryLoader
except ImportError as e:
    fatal(f"Missing Python package: {e.name}\n\nInstall it once:\n    py -3.12 -m pip install pyyaml openpyxl")

WEB = HERE / "web"
RUNS = HERE / "runs"
SAMPLE = HERE / "samples" / "7_replay_dev.yaml"
SAFE = re.compile(r"^[A-Za-z0-9_.-]+$")
MAX_BODY = 2 * 1024 * 1024


class Handler(BaseHTTPRequestHandler):
    server_version = "IPv6Readiness/1.0"

    # ---------------------------------------------------------------- туслах
    def _send(self, code, body, ctype="application/json; charset=utf-8", extra=None):
        data = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _json(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > MAX_BODY:
            raise ValueError("file too large")
        return json.loads(self.rfile.read(n) or b"{}")

    def _run_dir(self, rid):
        if not SAFE.match(rid):
            return None
        d = RUNS / rid
        return d if d.is_dir() else None

    def log_message(self, fmt, *args):         # нууц мэдээлэл агуулж болох тул URL-аас өөрийг бичихгүй
        pass

    # ---------------------------------------------------------------- GET
    def do_GET(self):
        path = self.path.split("?")[0]
        if path in ("/", "/index.html"):
            return self._file(WEB / "index.html")
        if path.startswith("/static/"):
            name = path[len("/static/"):]
            return self._file(WEB / name) if SAFE.match(name) else self._send(404, {"error": "not found"})
        if path == "/api/sample":
            return self._send(200, {"name": SAMPLE.name, "yaml": SAMPLE.read_text(encoding="utf-8")})
        if path == "/api/runs":
            return self._send(200, self._list_runs())
        m = re.match(r"^/api/runs/([^/]+)/(state|report)$", path)
        if m:
            d = self._run_dir(m.group(1))
            f = d and d / ("state.json" if m.group(2) == "state" else "report.json")
            if not f or not f.exists():
                return self._send(404, {"error": "not found"})
            text = pipeline.read_text(f)
            if m.group(2) == "state":
                return self._send(200, pipeline.effective_state(json.loads(text)))
            return self._send(200, text.encode("utf-8"))
        m = re.match(r"^/api/runs/([^/]+)/devices/([^/]+)$", path)
        if m:
            d = self._run_dir(m.group(1))
            mid = m.group(2)
            if not d or not SAFE.match(mid) or not (d / "gap" / f"{mid}.json").exists():
                return self._send(404, {"error": "not found"})
            gap = json.loads(pipeline.read_text(d / "gap" / f"{mid}.json"))
            raw = json.loads(pipeline.read_text(d / "raw" / f"{mid}.json"))
            gap["raw"] = [{"group": c.get("group"), "command": c.get("command") or c["tried"][-1]["command"],
                           "status": c["status"], "output": c.get("output"), "tried": c.get("tried")}
                          for c in raw.get("commands", [])]
            return self._send(200, gap)
        m = re.match(r"^/api/runs/([^/]+)/files/(report\.xlsx|gap\.json)$", path)
        if m:
            d = self._run_dir(m.group(1))
            if not d:
                return self._send(404, {"error": "not found"})
            if m.group(2) == "report.xlsx" and (d / "report.xlsx").exists():
                return self._send(200, (d / "report.xlsx").read_bytes(),
                                  "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                                  {"Content-Disposition": f'attachment; filename="ipv6-report-{d.name}.xlsx"'})
            gaps = [json.loads(p.read_text(encoding="utf-8")) for p in sorted((d / "gap").glob("*.json"))]
            return self._send(200, json.dumps(gaps, ensure_ascii=False, indent=1).encode(),
                              extra={"Content-Disposition": f'attachment; filename="gap-{d.name}.json"'})
        self._send(404, {"error": "not found"})

    def _file(self, f: Path):
        if not f.is_file():
            return self._send(404, {"error": "not found"})
        ctype = mimetypes.guess_type(f.name)[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype in ("application/javascript",):
            ctype += "; charset=utf-8"
        self._send(200, f.read_bytes(), ctype)

    def _list_runs(self):
        out = []
        for d in sorted(RUNS.glob("*/state.json"), reverse=True)[:30]:
            try:
                s = pipeline.effective_state(json.loads(pipeline.read_text(d)))
                out.append({k: s.get(k) for k in ("id", "status", "stage", "engine", "inventory",
                                                  "started", "finished", "totals")})
            except (OSError, json.JSONDecodeError):
                continue
        return out

    # ---------------------------------------------------------------- POST
    def do_POST(self):
        try:
            body = self._json()
        except (ValueError, json.JSONDecodeError) as e:
            return self._send(400, {"error": f"bad request: {e}"})
        if self.path == "/api/validate":
            return self._send(200, self._validate(body.get("yaml", "")))
        if self.path == "/api/runs":
            return self._start(body)
        if self.path == "/api/shutdown":
            return self._shutdown()
        self._send(404, {"error": "not found"})

    def _shutdown(self):
        # Зөвхөн энэ компьютерээс, JSON хүсэлтээр (өөр сайт далд хүсэлтээр зогсоож чадахгүй)
        if self.client_address[0] not in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
            return self._send(403, {"error": "the server can only be stopped from this computer"})
        if not (self.headers.get("Content-Type") or "").startswith("application/json"):
            return self._send(415, {"error": "expected application/json"})
        if pipeline.ACTIVE:
            return self._send(409, {"error": "an assessment is running — stop the server after it finishes"})
        self._send(200, {"stopped": True})
        threading.Thread(target=self.server.shutdown, daemon=True).start()

    # ---------------------------------------------------------------- DELETE
    def do_DELETE(self):
        m = re.match(r"^/api/runs/([^/]+)$", self.path.split("?")[0])
        d = m and self._run_dir(m.group(1))
        if not d:
            return self._send(404, {"error": "not found"})
        if d.name in pipeline.ACTIVE:                 # зөвхөн яг одоо явагдаж буйг хориглоно
            return self._send(409, {"error": "assessment is running — it cannot be deleted before it finishes"})
        for i in range(10):                            # Windows: файл түр түгжигдсэн байж болно
            shutil.rmtree(d, ignore_errors=True)
            if not d.exists():
                return self._send(200, {"deleted": d.name})
            time.sleep(0.1 * (i + 1))
        self._send(500, {"error": "could not delete the folder — stop the server and delete runs\\" + d.name + " manually"})

    def _validate(self, text):
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as fh:
            fh.write(text)
        try:
            L = InventoryLoader()
            L.load(fh.name)
        finally:
            os.unlink(fh.name)
        return {"devices": [d.public() for d in L.devices],
                "problems": [{"level": p.level, "where": p.where, "text": p.text, "hint": p.hint} for p in L.problems],
                "ok": not any(p.level == "ERROR" and (p.where.startswith("line ") or p.where == "file") for p in L.problems)}

    def _start(self, body):
        engine = body.get("engine", "salt")
        if engine not in ("salt", "netmiko", "replay"):
            return self._send(400, {"error": "invalid engine"})
        roles = {}
        if body.get("netbox_url") and body.get("netbox_token"):
            try:
                import netbox
                roles = netbox.roles(body["netbox_url"], body["netbox_token"], not body.get("netbox_insecure"))
            except Exception as e:                     # NetBox алдааг харуулна, үнэлгээг зогсооно
                return self._send(400, {"error": f"could not read from NetBox: {e}"})
        rid = time.strftime("%Y%m%d-%H%M%S")
        d = RUNS / rid
        d.mkdir(parents=True, exist_ok=True)
        inv = d / "inventory.yaml"
        inv.write_text(body.get("yaml", ""), encoding="utf-8")
        os.chmod(inv, 0o600)
        pipeline.start(d, str(inv), engine, roles=roles, workers=int(body.get("workers") or 3),
                       replay_dir=str(HERE / "samples" / "replay"),
                       delay=0.03 if engine == "replay" else 0.0, delete_inventory=True)
        self._send(200, {"id": rid})


def cleanup_stale() -> int:
    """Сервер асахад явагдаж буй үнэлгээ байхгүй — 'running' хэвээр (эсвэл state.json-гүй)
    үлдсэн хавтас бол өмнө тасарсан тул устгана. Дууссан үнэлгээнд хүрэхгүй."""
    n = 0
    for d in RUNS.iterdir() if RUNS.is_dir() else []:
        if not d.is_dir() or not SAFE.match(d.name):
            continue
        f = d / "state.json"
        try:
            stale = not f.exists() or json.loads(pipeline.read_text(f)).get("status") == "running"
        except (OSError, json.JSONDecodeError):
            stale = not (d / "report.json").exists()
        if stale:
            shutil.rmtree(d, ignore_errors=True)
            n += not d.exists()
    return n


class Server(ThreadingHTTPServer):
    # Windows дээр SO_REUSEADDR нь өөр процессын эзэлсэн портыг давхар эзлэхийг зөвшөөрдөг → унтраана
    allow_reuse_address = os.name != "nt"


def gui_url(host: str, port: int) -> str:
    h = "127.0.0.1" if host in ("", "0.0.0.0", "::") else host
    return f"http://{'[' + h + ']' if ':' in h else h}:{port}/"


def already_running(url: str) -> bool:
    """Энэ порт дээр манай сервер аль хэдийн ажиллаж байна уу (давхар товшсон үед)."""
    try:
        with urllib.request.urlopen(url + "api/runs", timeout=1.5) as r:
            return r.headers.get("Server", "").startswith(Handler.server_version)
    except OSError:
        return False


def main():
    ap = argparse.ArgumentParser(description="IPv6 Readiness — web GUI")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--open", action="store_true", help="open the GUI in the default browser")
    a = ap.parse_args()

    url = gui_url(a.host, a.port)
    if already_running(url):                       # 2 дахь удаа асаахад шинэ сервер биш, нээлттэйг нь харуулна
        print(f"IPv6 Readiness GUI is already running: {url}")
        if a.open:
            webbrowser.open(url)
        return

    RUNS.mkdir(exist_ok=True)
    n = cleanup_stale()
    if n:
        print(f"Deleted {n} interrupted assessment(s) (stuck in running state)")

    srv = None
    for port in range(a.port, a.port + 10):        # 8080 өөр программд эзлэгдсэн бол дараагийн сул портыг авна
        try:
            srv = Server((a.host, port), Handler)
            break
        except OSError:
            continue
    if srv is None:
        fatal(f"Could not start the server: ports {a.port}–{a.port + 9} are all in use.")
    url = gui_url(a.host, srv.server_address[1])
    print(f"{time.strftime('%Y-%m-%d %H:%M:%S')}  IPv6 Readiness GUI: {url}")
    if a.open:
        threading.Timer(0.4, webbrowser.open, (url,)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
        print(f"{time.strftime('%Y-%m-%d %H:%M:%S')}  server stopped")


if __name__ == "__main__":
    main()
