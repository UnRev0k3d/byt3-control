#!/usr/bin/env python3
"""byt3-control backend: local JSON API and static files for the malware lab.

Everything read from logs, captures and sockets is attacker-controlled: it is
only parsed and returned as JSON, never executed or used to build a command.
"""
import ipaddress
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

E = os.environ.get
PORT = int(E("LAB_PORT", "8088"))
IFACE = E("LAB_IF", "enp0s3")
LAB_IP = E("LAB_IP", "10.10.10.1")
LAB_NET = ipaddress.ip_network(E("LAB_NET", "10.10.10.0/24"))
WEB = Path(E("LAB_WEB", "/opt/byt3-control/web"))
CAPDIR = Path(E("LAB_CAPDIR", "/var/lib/lab/captures"))
DNS_LOG = Path(E("LAB_DNS_LOG", "/var/log/dnsmasq-lab.log"))
HTTP_LOG = Path(E("LAB_HTTP_LOG", "/var/log/inetsim/service.log"))
SESSION = Path(E("LAB_SESSION", "/var/lib/lab/session.json"))
RULES = Path(E("LAB_RULES", "/etc/dnsmasq.d/lab-rules.conf"))
LAB_CMD = E("LAB_CMD", "/usr/local/sbin/lab")

NAME_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")
CAP_RE = re.compile(r"[A-Za-z0-9._-]{1,128}\.pcap")
LABEL_RE = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?")
MAX_EVENTS = 20000
MAX_BATCH = 1000
LISTENER_KEEP = 16384
MAX_LISTENERS = 20
MAX_CONNS = 50
MIME = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8",
        ".js": "text/javascript; charset=utf-8", ".svg": "image/svg+xml"}


class ApiError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def iso(ts):
    return datetime.fromtimestamp(ts).astimezone().isoformat(timespec="seconds")


def run(*cmd, timeout=60):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return subprocess.CompletedProcess(cmd, 1, "", str(exc))


# ---------------------------------------------------------------- log parsers

class Tail:
    """Reads complete lines appended to a file since the last call."""
    CHUNK = 4 << 20

    def __init__(self, path, offset=0):
        self.path, self.offset = path, offset

    def lines(self):
        try:
            with open(self.path, "rb") as f:
                if os.fstat(f.fileno()).st_size < self.offset:
                    self.offset = 0
                f.seek(self.offset)
                data = f.read(self.CHUNK)
        except OSError:
            return []
        end = data.rfind(b"\n") + 1
        if not end and len(data) == self.CHUNK:
            end = len(data)          # one absurdly long line: do not get stuck
        self.offset += end
        return data[:end].decode("utf-8", "replace").split("\n")[:-1] if end else []


class DnsParser:
    LINE = re.compile(r"^(\w{3}) +(\d+) (\d\d:\d\d:\d\d) dnsmasq\[\d+\]: (.*)$")
    QUERY = re.compile(r"^query\[([^\]]+)\] (.*) from (\S+)$")
    ANSWER = re.compile(r"^(?:config|reply|cached|/\S+) (.*) is (.*)$")
    MONTHS = {m: i for i, m in enumerate(
        "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}

    def __init__(self):
        self.pending = None

    def stamp(self, mon, day, clock):
        now = datetime.now()
        try:
            h, m, s = map(int, clock.split(":"))
            t = datetime(now.year, self.MONTHS[mon], int(day), h, m, s)
            if (t - now).days > 1:   # log written in December, read in January
                t = t.replace(year=now.year - 1)
            return t.timestamp()
        except (KeyError, ValueError):
            return now.timestamp()

    def flush(self):
        p, self.pending = self.pending, None
        return [p] if p else []

    def feed(self, line):
        m = self.LINE.match(line)
        if not m:
            return []
        body = m.group(4)
        q = self.QUERY.match(body)
        if q:
            out = self.flush()
            qtype, name, src = q.groups()
            self.pending = (self.stamp(*m.group(1, 2, 3)), "dns", src, f"{qtype} {name}",
                            {"name": name, "qtype": qtype, "answer": ""})
            return out
        a = self.ANSWER.match(body)
        if a and self.pending and a.group(1) == self.pending[4]["name"]:
            self.pending[4]["answer"] = a.group(2)
            return self.flush()
        return []


class HttpParser:
    LINE = re.compile(r"^\[([^\]]+)\] \[\d+\] \[(https?)_\d+_tcp \d+\] \[(.+?):(\d+)\] (.*)$")

    def __init__(self):
        self.conns = {}

    def feed(self, line):
        m = self.LINE.match(line)
        if not m:
            return []
        when, _, src, sport, body = m.groups()
        key = (src, sport)
        if body == "connect":
            if len(self.conns) > 2000:
                self.conns.clear()
            self.conns[key] = {}
        elif body == "disconnect":
            self.conns.pop(key, None)
        elif body.startswith("recv: "):
            c, text = self.conns.setdefault(key, {}), body[6:]
            req = re.match(r"^([A-Z]{3,10}) \S+ HTTP/\d", text)
            if req:
                c["method"], c["ua"] = req.group(1), ""
            elif text.lower().startswith("user-agent:"):
                c["ua"] = text[11:].strip()
        elif body.startswith("info: Request URL: "):
            c, url = self.conns.get(key, {}), body[19:]
            try:
                ts = datetime.strptime(when, "%Y-%m-%d %H:%M:%S").timestamp()
            except ValueError:
                ts = datetime.now().timestamp()
            method = c.get("method", "GET")
            return [(ts, "http", src, f"{method} {url}",
                     {"method": method, "url": url, "user_agent": c.get("ua", "")})]
        return []


class PcapTail:
    """Follows a growing pcap file and reports each new outgoing connection."""

    def __init__(self, path):
        self.path, self.offset, self.order, self.seen = path, 0, None, {}
        self.nano = False

    def read(self):
        out = []
        try:
            with open(self.path, "rb") as f:
                if self.order is None:
                    head = f.read(24)
                    if len(head) < 24:
                        return out
                    magic = head[:4]
                    kinds = {b"\xd4\xc3\xb2\xa1": ("<", False), b"\xa1\xb2\xc3\xd4": (">", False),
                             b"\x4d\x3c\xb2\xa1": ("<", True), b"\xa1\xb2\x3c\x4d": (">", True)}
                    if magic not in kinds:
                        return out
                    self.order, self.nano = kinds[magic]
                    self.offset = 24
                f.seek(self.offset)
                data = f.read(16 << 20)
        except OSError:
            return out
        pos = 0
        while pos + 16 <= len(data):
            sec, sub, size, _ = struct.unpack_from(self.order + "IIII", data, pos)
            if size > 1 << 20:       # corrupt record: stop following this file
                self.offset = 1 << 62
                return out
            if pos + 16 + size > len(data):
                break
            ev = self.packet(sec + sub / (1e9 if self.nano else 1e6),
                             data[pos + 16:pos + 16 + size])
            if ev:
                out.append(ev)
            pos += 16 + size
        self.offset += pos
        return out

    def packet(self, ts, p):
        if len(p) < 34 or p[12:14] != b"\x08\x00" or p[14] >> 4 != 4:
            return None
        ihl = (p[14] & 15) * 4
        proto, l4 = p[23], 14 + ihl
        if ihl < 20 or struct.unpack_from(">H", p, 20)[0] & 0x1FFF:
            return None              # malformed, or not the first fragment
        src, dst = (str(ipaddress.ip_address(p[i:i + 4])) for i in (26, 30))
        if src == LAB_IP or ipaddress.ip_address(src) not in LAB_NET:
            return None
        if proto == 1:
            if len(p) <= l4 or p[l4] != 8:
                return None
            name, sport, dport = "icmp", 0, 0
        elif proto in (6, 17):
            if len(p) < l4 + (14 if proto == 6 else 4):
                return None
            sport, dport = struct.unpack_from(">HH", p, l4)
            if proto == 6 and p[l4 + 13] & 0x12 != 0x02:
                return None          # only a SYN without ACK opens a connection
            if proto == 17 and dport == 53 and dst == LAB_IP:
                return None          # already reported as a DNS event
            name = "tcp" if proto == 6 else "udp"
        else:
            name, sport, dport = f"ip-{proto}", 0, 0
        key = (name, src, sport, dst, dport)
        last = self.seen.get(key)
        if len(self.seen) > 50000:
            self.seen.clear()
        self.seen[key] = ts
        if last is not None and ts - last < 60:
            return None              # retransmission or the same flow
        where = f"{dst}:{dport}" if dport else dst
        return (ts, "conn", src, f"{name.upper()} {where}",
                {"proto": name, "dst_ip": dst, "dst_port": dport})


# --------------------------------------------------------------- event store

class Events:
    def __init__(self):
        self.lock = threading.Lock()
        self.key, self.next_id = None, 1
        self.reset({})

    def reset(self, s):
        self.items = []
        self.domains, self.ips, self.urls = {}, {}, {}
        self.dns, self.http = DnsParser(), HttpParser()
        self.dns_tail = Tail(DNS_LOG, int(s.get("dns_offset", 0)))
        self.http_tail = Tail(HTTP_LOG, int(s.get("http_offset", 0)))
        cap = s.get("capture")
        self.pcap = PcapTail(cap) if cap else None

    def refresh(self):
        s = load_session()
        key = s.get("started_at")
        if key != self.key:
            self.key = key
            self.reset(s)
        if not key:
            return
        found = []
        for line in self.dns_tail.lines():
            found += self.dns.feed(line)
        found += self.dns.flush()
        for line in self.http_tail.lines():
            found += self.http.feed(line)
        if self.pcap:
            found += self.pcap.read()
        for ts, kind, src, summary, detail in sorted(found, key=lambda e: e[0]):
            self.items.append({"id": self.next_id, "time": iso(ts), "type": kind, "src": src,
                               "summary": summary[:2000], "detail": detail})
            self.next_id += 1
            if kind == "dns":
                self.keep(self.domains, detail["name"].lower())
            elif kind == "http":
                self.keep(self.urls, detail["url"])
            elif ipaddress.ip_address(detail["dst_ip"]).is_global:
                self.keep(self.ips, detail["dst_ip"])
        del self.items[:-MAX_EVENTS]

    @staticmethod
    def keep(store, value):
        if value and len(store) < MAX_EVENTS:
            store.setdefault(value)

    def after(self, last):
        with self.lock:
            self.refresh()
            newest = self.next_id - 1
            batch = [e for e in self.items if e["id"] > last][:MAX_BATCH]
            if last > newest:        # the backend restarted: the UI starts over
                return {"last_id": newest, "events": []}
            return {"last_id": batch[-1]["id"] if batch else newest, "events": batch}

    def iocs(self):
        with self.lock:
            self.refresh()
            return {"domains": list(self.domains), "ips": list(self.ips), "urls": list(self.urls)}


def load_session():
    try:
        s = json.loads(SESSION.read_text())
        return s if isinstance(s, dict) else {}
    except (OSError, ValueError):
        return {}


# ----------------------------------------------------------------- listeners

class Listener:
    def __init__(self, port):
        self.port, self.total, self.data = port, 0, bytearray()
        self.lock, self.closed = threading.Lock(), False
        self.conns = set()
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            self.sock.bind((LAB_IP, port))
            self.sock.listen(16)
        except OSError:
            self.sock.close()
            raise
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            with self.lock:
                if self.closed or len(self.conns) >= MAX_CONNS:
                    c.close()
                    continue
                self.conns.add(c)
            threading.Thread(target=self.read, args=(c,), daemon=True).start()

    def read(self, c):
        try:
            c.settimeout(600)
            while chunk := c.recv(4096):
                with self.lock:
                    self.total += len(chunk)
                    self.data += chunk[:max(0, LISTENER_KEEP - len(self.data))]
        except OSError:
            pass
        finally:
            with self.lock:
                self.conns.discard(c)
            c.close()

    def close(self):
        with self.lock:
            self.closed = True
            conns = list(self.conns)
        for s in [self.sock, *conns]:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            s.close()

    def view(self):
        with self.lock:
            data, total = bytes(self.data), self.total
        return {"port": self.port, "bytes": total, "hex": data.hex(" "),
                "text": "".join(chr(b) if 32 <= b < 127 or b in (9, 10) else "." for b in data)}


# -------------------------------------------------------------------- system

def interface():
    """(lab address or None, isolated). Isolated: no other address on any card, no default route."""
    try:
        info = json.loads(run("ip", "-j", "-4", "addr", "show", "up").stdout or "[]")
        routes = json.loads(run("ip", "-j", "-4", "route", "show", "default").stdout or "[]")
    except ValueError:
        return None, False
    addrs = [a["local"] for i in info if i.get("ifname") == IFACE for a in i.get("addr_info", [])]
    others = [a for i in info if i.get("ifname") not in (IFACE, "lo") for a in i.get("addr_info", [])]
    ip = LAB_IP if LAB_IP in addrs else (addrs[0] if addrs else None)
    return ip, addrs == [LAB_IP] and not routes and not others


def redirect_packets():
    try:
        rules = json.loads(run("nft", "-j", "list", "table", "ip", "lab").stdout or "{}")
    except ValueError:
        return 0
    return sum(x["counter"]["packets"] for r in rules.get("nftables", [])
               for x in r.get("rule", {}).get("expr", []) if isinstance(x.get("counter"), dict))


def services():
    units = {"dnsmasq": "dnsmasq", "inetsim": "inetsim", "capture": "lab-capture"}
    states = run("systemctl", "is-active", *units.values()).stdout.split()
    states += ["inactive"] * (len(units) - len(states))
    return {k: s if s in ("active", "failed") else "inactive" for k, s in zip(units, states)}


def status():
    ip, isolated = interface()
    svc, s = services(), load_session()
    running = svc["capture"] == "active"
    return {"running": running, "isolated": isolated,
            "sample": s.get("sample") if running else None,
            "started_at": s.get("started_at") if running else None,
            "interface": IFACE, "ip": ip,
            "redirect_packets": redirect_packets() if running else 0, "services": svc}


def lab(*args):
    r = run(LAB_CMD, *args)
    if r.returncode:
        text = (r.stdout + r.stderr).strip().splitlines()
        raise ApiError(409, text[-1][:300] if text else "lab command failed")


def check_domain(value):
    d = value.strip().lower().rstrip(".") if isinstance(value, str) else ""
    if not d or len(d) > 253 or not all(LABEL_RE.fullmatch(x) for x in d.split(".")):
        raise ApiError(400, "invalid domain")
    return d


def read_rules():
    out = []
    try:
        lines = RULES.read_text().splitlines()
    except OSError:
        return out
    for line in lines:
        m = re.fullmatch(r"address=/([^/]+)/(.*)", line)
        if m:
            out.append({"domain": m.group(1), "action": "ip" if m.group(2) else "nxdomain",
                        "ip": m.group(2) or None})
    return out


def write_rules(body):
    rules = body.get("rules")
    if not isinstance(rules, list) or len(rules) > 500:
        raise ApiError(400, "rules must be a list of at most 500")
    lines, seen = ["# Written by byt3-control"], set()
    for r in rules:
        if not isinstance(r, dict):
            raise ApiError(400, "invalid rule")
        d, ip = check_domain(r.get("domain")), ""
        if d in seen:
            raise ApiError(400, f"duplicate domain: {d}")
        seen.add(d)
        if r.get("action") == "ip":
            try:
                ip = str(ipaddress.ip_address(str(r.get("ip"))))
            except ValueError:
                raise ApiError(400, f"invalid IP for {d}") from None
        elif r.get("action") != "nxdomain":
            raise ApiError(400, "action must be nxdomain or ip")
        lines.append(f"address=/{d}/{ip}")
    fd, tmp = tempfile.mkstemp(dir=RULES.parent, prefix=".lab-rules")
    with os.fdopen(fd, "w") as f:
        f.write("\n".join(lines) + "\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, RULES)
    if services()["dnsmasq"] == "active":
        r = run("systemctl", "restart", "dnsmasq")
        if r.returncode:
            raise ApiError(500, "rules saved, but dnsmasq did not restart")
    return {"rules": read_rules()}


def captures():
    out = []
    try:
        entries = list(os.scandir(CAPDIR))
    except OSError:
        entries = []
    for e in entries:
        if CAP_RE.fullmatch(e.name) and e.is_file(follow_symlinks=False):
            st = e.stat(follow_symlinks=False)
            out.append((st.st_mtime, {"file": e.name, "size": st.st_size, "modified": iso(st.st_mtime)}))
    return {"captures": [c for _, c in sorted(out, key=lambda x: x[0], reverse=True)]}


# ---------------------------------------------------------------------- HTTP

EVENTS = Events()
LISTENERS, LISTENERS_LOCK, SESSION_LOCK = {}, threading.Lock(), threading.Lock()
RULES_LOCK = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    server_version, sys_version = "byt3-control", ""
    timeout = 30

    def log_message(self, *args):
        pass

    def head(self, code, ctype, length, extra=()):
        self.send_response(code)
        for k, v in (("Content-Type", ctype), ("Content-Length", str(length)),
                     ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
                     ("X-Content-Type-Options", "nosniff"), ("Cache-Control", "no-store"), *extra):
            self.send_header(k, v)
        self.end_headers()

    def reply(self, data, code=200):
        raw = json.dumps(data).encode()
        self.head(code, "application/json", len(raw))
        if self.command != "HEAD":
            self.wfile.write(raw)

    def body(self):
        try:
            size = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise ApiError(400, "bad Content-Length") from None
        if not 0 <= size <= 1 << 20:
            raise ApiError(413, "body too large")
        try:
            data = json.loads(self.rfile.read(size) or b"{}")
        except ValueError:
            raise ApiError(400, "invalid JSON") from None
        if not isinstance(data, dict):
            raise ApiError(400, "expected a JSON object")
        return data

    def handle_any(self):
        try:
            allowed = {f"127.0.0.1:{PORT}", f"localhost:{PORT}"}
            if self.headers.get("Host") not in allowed:
                raise ApiError(403, "bad Host header")
            if self.command != "GET":
                origin = self.headers.get("Origin")
                if self.headers.get("X-Lab") != "1" or (
                        origin and origin not in {f"http://{h}" for h in allowed}):
                    raise ApiError(403, "request not allowed")
            url = urlsplit(self.path)
            path = unquote(url.path)
            if path.startswith("/api/"):
                self.api(self.command, path[4:], parse_qs(url.query))
            elif self.command == "GET":
                self.static(path)
            else:
                raise ApiError(404, "not found")
        except ApiError as exc:
            self.close_connection = True
            self.reply({"error": str(exc)}, exc.status)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            self.close_connection = True
        except Exception as exc:     # keep serving; the UI shows the message
            self.close_connection = True
            print("error:", self.command, type(exc).__name__, exc, flush=True)
            self.reply({"error": "internal error, see: journalctl -u byt3-control"}, 500)

    do_GET = do_POST = do_PUT = do_DELETE = handle_any

    def static(self, path):
        name = "index.html" if path == "/" else path[1:]
        target = WEB / name
        if "/" in name or target.suffix not in MIME or not target.is_file():
            raise ApiError(404, "not found")
        raw = target.read_bytes()
        self.head(200, MIME[target.suffix], len(raw))
        self.wfile.write(raw)

    def api(self, method, path, query):
        route = (method, path)
        if route == ("GET", "/status"):
            return self.reply(status())
        if route == ("GET", "/events"):
            try:
                last = max(0, int(query.get("after", ["0"])[0]))
            except ValueError:
                raise ApiError(400, "after must be a number") from None
            return self.reply(EVENTS.after(last))
        if route == ("GET", "/iocs"):
            return self.reply(EVENTS.iocs())
        if route == ("GET", "/captures"):
            return self.reply(captures())
        if route == ("GET", "/dns/rules"):
            return self.reply({"rules": read_rules()})
        if route == ("PUT", "/dns/rules"):
            with RULES_LOCK:
                return self.reply(write_rules(self.body()))
        if route == ("GET", "/listeners"):
            with LISTENERS_LOCK:
                return self.reply({"listeners": [LISTENERS[p].view() for p in sorted(LISTENERS)]})
        if route == ("POST", "/listeners"):
            return self.open_listener(self.body().get("port"))
        if route == ("POST", "/session/start"):
            name = self.body().get("name")
            if not isinstance(name, str) or not NAME_RE.fullmatch(name):
                raise ApiError(400, "invalid sample name")
            with SESSION_LOCK:
                lab("start", name)
            return self.reply(status())
        if route == ("POST", "/session/stop"):
            with SESSION_LOCK:
                lab("stop")
            return self.reply(status())
        m = re.fullmatch(r"/listeners/(\d{1,5})", path)
        if method == "DELETE" and m:
            with LISTENERS_LOCK:
                item = LISTENERS.pop(int(m.group(1)), None)
            if not item:
                raise ApiError(404, "no listener on this port")
            item.close()
            return self.reply({})
        m = re.fullmatch(r"/captures/([^/]+)", path)
        if method == "GET" and m:
            return self.download(m.group(1))
        raise ApiError(404, "not found")

    def open_listener(self, port):
        if type(port) is not int or not 1 <= port <= 65535:
            raise ApiError(400, "port must be 1-65535")
        with LISTENERS_LOCK:
            if port in LISTENERS:
                raise ApiError(409, "already listening on this port")
            if len(LISTENERS) >= MAX_LISTENERS:
                raise ApiError(409, f"at most {MAX_LISTENERS} listeners")
            try:
                LISTENERS[port] = Listener(port)
            except OSError as exc:
                hint = "lab network is not up" if exc.errno == 99 else exc.strerror
                raise ApiError(409, f"cannot listen on {port}: {hint}") from None
        self.reply({"port": port}, 201)

    def download(self, name):
        if not CAP_RE.fullmatch(name):
            raise ApiError(404, "not found")
        try:
            fd = os.open(CAPDIR / name, os.O_RDONLY | os.O_NOFOLLOW)
        except OSError:
            raise ApiError(404, "not found") from None
        with os.fdopen(fd, "rb") as f:
            size = os.fstat(fd).st_size
            self.head(200, "application/vnd.tcpdump.pcap", size,
                      (("Content-Disposition", f'attachment; filename="{name}"'),))
            left = size              # the file may still be growing
            while left and (chunk := f.read(min(65536, left))):
                self.wfile.write(chunk)
                left -= len(chunk)


if __name__ == "__main__":
    if not shutil.which("ip"):
        raise SystemExit("ip command not found")
    server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    server.daemon_threads = True
    print(f"byt3-control on http://127.0.0.1:{PORT}", flush=True)
    server.serve_forever()
