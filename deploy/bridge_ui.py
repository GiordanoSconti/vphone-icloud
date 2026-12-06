#!/usr/bin/env python3
"""Local control panel for the bridge stack.

Starts/stops each bridge (mint, agent, absinthe, store) and shows its status
and recent log, in a small web page on 127.0.0.1. Stdlib only. Controls the
same scripts as run_all.sh and, like it, never sets SPOOF_*/POC_*.

  deploy/bridge_ui.py            # then open http://127.0.0.1:8765
  PORT=9000 GUEST_FRIDA=... PHONE_FRIDA=... deploy/bridge_ui.py

Hosts via env: GUEST_FRIDA (192.168.64.10:27042), PHONE_FRIDA
(192.168.0.216:27042), MINT_URL (http://127.0.0.1:6972), STORE_PROCS.
Bound to localhost only; it manages local processes, so don't expose it.
"""
from __future__ import annotations
import json, os, re, signal, subprocess, threading, time, collections, html
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = os.environ.get("PYTHON", "/Library/Frameworks/Python.framework/Versions/3.13/bin/python3")
GUEST = os.environ.get("GUEST_FRIDA", "192.168.64.10:27042")
PHONE = os.environ.get("PHONE_FRIDA", "192.168.0.216:27042")
MINT = os.environ.get("MINT_URL", "http://127.0.0.1:6972")
STORE_PROCS = os.environ.get("STORE_PROCS", "accountsd,appstored,amsengagementd,AppStore")
PORT = int(os.environ.get("PORT", "8765"))

COMPONENTS = [
    {"key": "mint", "label": "Mint bridge", "needs": "",
     "argv": [os.path.join(ROOT, "deploy/run_bridge.sh")],
     "ready": r"listening|serving|Started|bridge up|6972"},
    {"key": "agent", "label": "Agent (iCloud, akd)", "needs": "mint",
     "argv": [os.path.join(ROOT, "deploy/run_agent.sh"), GUEST, MINT, PHONE],
     "ready": r"resident agent|hooks installed"},
    {"key": "absinthe", "label": "Absinthe (Preferences↔phone)", "needs": "",
     "argv": [os.path.join(ROOT, "deploy/absinthe_bridge.sh"), "--guest", GUEST, "--phone", PHONE],
     "ready": r"bridge|ready|installed"},
    {"key": "store", "label": "Store bridge (Mescal + type-2 Anisette)", "needs": "",
     "argv": [PY, "-u", os.path.join(ROOT, "deploy/fp_sap_bridge.py"),
              "--guest", GUEST, "--phone", PHONE, "--processes", STORE_PROCS],
     "ready": r"bridging|hooks"},
]
CFG = {c["key"]: c for c in COMPONENTS}


class Proc:
    def __init__(self, cfg):
        self.cfg = cfg
        self.p = None
        self.lines = collections.deque(maxlen=200)
        self.ready_re = re.compile(cfg["ready"])
        self.ready = False
        self.started = None
        self.lock = threading.Lock()

    def running(self):
        return self.p is not None and self.p.poll() is None

    def start(self):
        if self.running():
            return "already running"
        self.lines.clear(); self.ready = False; self.started = time.time()
        logdir = os.path.join(ROOT, "deploy/diag/run_all"); os.makedirs(logdir, exist_ok=True)
        self.logpath = os.path.join(logdir, self.cfg["key"] + ".log")
        try:
            self.p = subprocess.Popen(
                self.cfg["argv"], cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                bufsize=1, universal_newlines=True, start_new_session=True)
        except Exception as e:
            self.lines.append(f"[ui] failed to start: {e}")
            self.p = None
            return str(e)
        threading.Thread(target=self._pump, daemon=True).start()
        return "started"

    def _pump(self):
        f = open(self.logpath, "a", buffering=1)
        try:
            for line in self.p.stdout:
                line = line.rstrip("\n")
                with self.lock:
                    self.lines.append(line)
                    if not self.ready and self.ready_re.search(line):
                        self.ready = True
                f.write(line + "\n")
        except Exception:
            pass
        finally:
            f.close()

    def stop(self):
        if not self.running():
            self.p = None
            return "not running"
        try:
            os.killpg(os.getpgid(self.p.pid), signal.SIGTERM)
        except Exception:
            try:
                self.p.terminate()
            except Exception:
                pass
        return "stopping"

    def status(self):
        with self.lock:
            tail = list(self.lines)[-18:]
        if self.running():
            state = "ready" if self.ready else "starting"
        elif self.p is not None:
            state = "exited(%s)" % self.p.poll()
        else:
            state = "stopped"
        return {"key": self.cfg["key"], "label": self.cfg["label"], "needs": self.cfg["needs"],
                "state": state, "pid": self.p.pid if self.running() else None,
                "tail": "\n".join(tail)}


PROCS = {c["key"]: Proc(c) for c in COMPONENTS}

PAGE = """<!doctype html><html><head><meta charset=utf-8><title>vphone bridges</title>
<style>
body{font:13px -apple-system,Menlo,monospace;margin:18px;background:#111;color:#ddd}
h1{font-size:15px;color:#fff}.row{border:1px solid #333;border-radius:8px;padding:10px 12px;margin:8px 0;background:#181818}
.hd{display:flex;align-items:center;gap:10px}.nm{font-weight:600;color:#fff;flex:1}
.dot{width:10px;height:10px;border-radius:50%;display:inline-block}
.stopped{background:#666}.starting{background:#d9a52b}.ready{background:#2ecc71}.exited{background:#e74c3c}
button{font:inherit;background:#2a2a2a;color:#ddd;border:1px solid #444;border-radius:6px;padding:4px 10px;cursor:pointer}
button:hover{background:#333}.needs{color:#888;font-size:11px}
pre{background:#0c0c0c;border:1px solid #222;border-radius:6px;padding:8px;margin:8px 0 0;max-height:150px;overflow:auto;white-space:pre-wrap;color:#9fe}
.bar{margin:6px 0 14px}.st{color:#aaa;font-size:11px;min-width:70px}
</style></head><body>
<h1>vphone bridge control &nbsp;<span class=needs>guest %GUEST% · phone %PHONE%</span></h1>
<div class=bar><button onclick=allseq()>Start all (in sequence)</button> <button onclick=stopall()>Stop all</button></div>
<div id=app></div>
<script>
async function j(u,m){const r=await fetch(u,{method:m||'GET'});return r.json()}
function esc(s){return (s||'').replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]))}
async function refresh(){
 const s=await j('/api/status');const a=document.getElementById('app');let h='';
 for(const c of s){const cls=c.state.startsWith('exited')?'exited':c.state;
  h+=`<div class=row><div class=hd><span class="dot ${cls}"></span><span class=nm>${c.label}`+
     (c.needs?` <span class=needs>(needs ${c.needs})</span>`:'')+`</span>`+
     `<span class=st>${c.state}${c.pid?' · '+c.pid:''}</span>`+
     `<button onclick="st('${c.key}','start')">Start</button>`+
     `<button onclick="st('${c.key}','stop')">Stop</button></div>`+
     `<pre>${esc(c.tail)}</pre></div>`}
 a.innerHTML=h}
async function st(k,a){await j('/api/'+a+'?c='+k,'POST');setTimeout(refresh,300)}
async function allseq(){await j('/api/start_all','POST');setTimeout(refresh,300)}
async function stopall(){await j('/api/stop_all','POST');setTimeout(refresh,300)}
refresh();setInterval(refresh,1500)
</script></body></html>"""


def start_all_seq():
    def run():
        for c in COMPONENTS:
            p = PROCS[c["key"]]
            if p.running():
                continue
            p.start()
            # wait up to 25s for ready before moving on
            for _ in range(50):
                if p.ready or not p.running():
                    break
                time.sleep(0.5)
    threading.Thread(target=run, daemon=True).start()


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json"):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        u = urlparse(self.path)
        if u.path == "/":
            self._send(200, PAGE.replace("%GUEST%", html.escape(GUEST)).replace("%PHONE%", html.escape(PHONE)), "text/html; charset=utf-8")
        elif u.path == "/api/status":
            self._send(200, json.dumps([PROCS[c["key"]].status() for c in COMPONENTS]))
        else:
            self._send(404, "{}")

    def do_POST(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        key = (q.get("c") or [""])[0]
        if u.path == "/api/start" and key in PROCS:
            self._send(200, json.dumps({"r": PROCS[key].start()}))
        elif u.path == "/api/stop" and key in PROCS:
            self._send(200, json.dumps({"r": PROCS[key].stop()}))
        elif u.path == "/api/start_all":
            start_all_seq(); self._send(200, json.dumps({"r": "sequencing"}))
        elif u.path == "/api/stop_all":
            for p in PROCS.values():
                p.stop()
            self._send(200, json.dumps({"r": "stopping all"}))
        else:
            self._send(404, "{}")


def main():
    srv = ThreadingHTTPServer(("127.0.0.1", PORT), H)
    print(f"[bridge-ui] http://127.0.0.1:{PORT}  (guest={GUEST} phone={PHONE})")
    print("[bridge-ui] Ctrl-C to stop the panel; stop running bridges from the page first.")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        for p in PROCS.values():
            p.stop()
        print("\n[bridge-ui] stopped bridges and exiting.")


if __name__ == "__main__":
    main()
