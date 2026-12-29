"""Run: python3 test_lab_server.py   (no root, no network, no lab tools needed)"""
import http.client, json, os, pathlib, socket, struct, tempfile, threading, time, unittest

T = pathlib.Path(tempfile.mkdtemp())
probe = socket.socket(); probe.bind(("127.0.0.1", 0)); PORT = probe.getsockname()[1]; probe.close()
(T / "web").mkdir(); (T / "caps").mkdir(); (T / "web/index.html").write_text("<p>ok</p>")
(T / "secret.pcap").write_text("secret"); (T / "caps/link.pcap").symlink_to(T / "secret.pcap")
(T / "lab").write_text('#!/bin/sh\n[ "$2" = fail ] && { echo "no lab net"; exit 1; }\nexit 0\n'); (T / "lab").chmod(0o755)
os.environ.update(LAB_PORT=str(PORT), LAB_IF="lo", LAB_WEB=str(T / "web"), LAB_CAPDIR=str(T / "caps"),
                  LAB_DNS_LOG=str(T / "dns.log"), LAB_HTTP_LOG=str(T / "http.log"), LAB_SESSION=str(T / "s.json"),
                  LAB_RULES=str(T / "rules.conf"), LAB_CMD=str(T / "lab"))
import lab_server as L


def pkt(dst, dport, proto=6, flags=2, src="10.10.10.10", sport=1000):
    l4 = struct.pack(">HHIIBBHHH", sport, dport, 0, 0, 80, flags, 0, 0, 0) if proto == 6 else struct.pack(">HHHH", sport, dport, 8, 0)
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 0, 0, 64, proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return b"\0" * 12 + b"\x08\x00" + ip + l4


def rec(p, t=1e9):
    return struct.pack("<IIII", int(t), 0, len(p), len(p)) + p


def call(method, path, body=None, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=10)
    h = {"X-Lab": "1"} if method != "GET" else {}
    h.update(headers or {})
    c.request(method, path, None if body is None else json.dumps(body), h)
    r = c.getresponse(); raw = r.read(); c.close()
    try: return r.status, json.loads(raw)
    except ValueError: return r.status, raw


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = L.ThreadingHTTPServer(("127.0.0.1", PORT), L.Handler); cls.srv.daemon_threads = True
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    def test_events_flow(self):
        (T / "dns.log").write_text("Dec 28 10:00:00 dnsmasq[1]: query[A] old.test from 10.10.10.10\n"); off = (T / "dns.log").stat().st_size
        cap = T / "caps/s1.pcap"
        syn = rec(pkt("45.33.32.156", 4444))
        cap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\0" * 20 + syn + syn + rec(pkt("10.10.10.1", 80)) + rec(pkt("9.9.9.9", 1, flags=0x12))
                        + rec(pkt("10.10.10.10", 80, src="10.10.10.1")) + rec(b"\xff" * 7) + rec(pkt("8.8.8.8", 53, 17)) + syn[:20])
        (T / "s.json").write_text(json.dumps({"sample": "s1", "started_at": "A", "dns_offset": off, "http_offset": 0, "capture": str(cap)}))
        with open(T / "dns.log", "a") as f:
            f.write("Dec 28 10:00:01 dnsmasq[1]: query[A] <img src=x> y.test from 10.10.10.10\nDec 28 10:00:01 dnsmasq[1]: config <img src=x> y.test is 10.10.10.1\n"
                    "Dec 28 10:00:02 dnsmasq[1]: query[A] C2.test from 10.10.10.10\nDec 28 10:00:02 dnsmasq[1]: config C2.test is NXDOMAIN\nDec 28 10:00:03 dnsmasq[1]: query[A] part")
        p = "[2026-12-28 10:00:02] [1] [http_80_tcp 2] [10.10.10.10:5] "
        (T / "http.log").write_bytes((p + "connect\n" + p + "recv: POST /g HTTP/1.1\n" + p + "recv: User-Agent: evil/1\n"
                                      + p + "info: Request URL: http://c2.test/g?<script>\n" + p + "disconnect\n").encode() + b"\xff\xfe garbage\n")
        code, d = call("GET", "/api/events?after=0"); self.assertEqual(code, 200)
        kinds = [e["type"] for e in d["events"]]
        self.assertEqual((kinds.count("dns"), kinds.count("http"), kinds.count("conn")), (2, 1, 3))
        by = {e["type"] + e["summary"]: e["detail"] for e in d["events"]}
        self.assertEqual(by["dnsA C2.test"]["answer"], "NXDOMAIN")
        self.assertEqual(by["httpPOST http://c2.test/g?<script>"], {"method": "POST", "url": "http://c2.test/g?<script>", "user_agent": "evil/1"})
        self.assertIn("connTCP 45.33.32.156:4444", by)
        self.assertEqual([e["id"] for e in d["events"]], list(range(1, 7)))
        self.assertEqual(call("GET", f"/api/events?after={d['last_id']}")[1], {"last_id": 6, "events": []})
        with open(T / "dns.log", "a") as f: f.write("ial.test from 10.10.10.10\n")
        with open(cap, "ab") as f: f.write(syn[20:] + rec(pkt("1.2.3.4", 99), 1e9 + 100))
        e = call("GET", "/api/events?after=6")[1]["events"]
        self.assertEqual(sorted(x["summary"] for x in e), ["A partial.test", "TCP 1.2.3.4:99"])
        i = call("GET", "/api/iocs")[1]
        self.assertEqual(i["domains"], ["<img src=x> y.test", "c2.test", "partial.test"])
        self.assertEqual(sorted(i["ips"]), ["1.2.3.4", "45.33.32.156", "8.8.8.8"])
        self.assertEqual(call("GET", "/api/events?after=999")[1]["last_id"], 8)
        self.assertEqual(call("GET", "/api/events?after=x")[0], 400)

    def test_pcap_fuzz(self):
        f = T / "fuzz"
        for i in range(400):
            f.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\0" * 20 + rec(pkt("1.1.1.1", 5)[:i % 60]) + rec(os.urandom(i % 90)) + os.urandom(i % 40)); L.PcapTail(f).read()

    def test_guards(self):
        self.assertEqual(call("GET", "/api/status", headers={"Host": "evil.test"})[0], 403)
        self.assertEqual(call("POST", "/api/session/stop", headers={"X-Lab": "0"})[0], 403)
        self.assertEqual(call("POST", "/api/session/stop", headers={"Origin": "http://evil.test"})[0], 403)
        self.assertEqual(call("POST", "/api/session/start", {"name": "a;id"})[0], 400)
        self.assertEqual(call("POST", "/api/session/start", {"name": "fail"}), (409, {"error": "no lab net"}))
        self.assertEqual(call("GET", "/")[0], 200)
        for p in ("/../secret.pcap", "/%2e%2e/secret.pcap", "/api/captures/..%2fsecret.pcap", "/api/captures/link.pcap", "/api/nope"):
            self.assertEqual(call("GET", p)[0], 404, p)
        self.assertNotIn("link.pcap", str(call("GET", "/api/captures")[1]))

    def test_rules(self):
        good = {"rules": [{"domain": "Kill.test", "action": "nxdomain", "ip": None}, {"domain": "u.test", "action": "ip", "ip": "10.10.10.50"}]}
        code, d = call("PUT", "/api/dns/rules", good); self.assertEqual((code, d["rules"][0]["domain"]), (200, "kill.test"))
        self.assertEqual((T / "rules.conf").read_text().splitlines()[1:], ["address=/kill.test/", "address=/u.test/10.10.10.50"])
        for bad in ("a/b", "a\nserver=1.1.1.1", "", "*.x", "x" * 64):
            self.assertEqual(call("PUT", "/api/dns/rules", {"rules": [{"domain": bad, "action": "nxdomain"}]})[0], 400, bad)
        self.assertEqual(call("PUT", "/api/dns/rules", {"rules": [{"domain": "a.b", "action": "ip", "ip": "1.1.1.1\nx"}]})[0], 400)
        self.assertEqual(call("GET", "/api/dns/rules")[1], d)

    def test_listeners(self):
        L.LAB_IP, old = "127.0.0.1", L.LAB_IP
        s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
        try:
            self.assertEqual(call("POST", "/api/listeners", {"port": port})[0], 201)
            self.assertEqual(call("POST", "/api/listeners", {"port": port})[0], 409)
            with socket.create_connection(("127.0.0.1", port)) as c:
                c.sendall(b"\x00hi" + b"A" * 40000); time.sleep(0.3)
                v = call("GET", "/api/listeners")[1]["listeners"][0]
                self.assertEqual((v["bytes"], v["text"][:4], v["hex"][:8], len(v["text"])), (40003, ".hiA", "00 68 69", L.LISTENER_KEEP))
                self.assertEqual(call("DELETE", f"/api/listeners/{port}")[0], 200)
            self.assertEqual(call("DELETE", f"/api/listeners/{port}")[0], 404)
            self.assertRaises(OSError, socket.create_connection, ("127.0.0.1", port), 1)
            for bad in (0, 70000, "80", True, None): self.assertEqual(call("POST", "/api/listeners", {"port": bad})[0], 400)
        finally: L.LAB_IP = old


unittest.main(verbosity=1)
