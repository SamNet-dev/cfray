"""Offline tests. Run from the project folder: python3 -m unittest discover -s tests

Set XRAY_BIN=/path/to/xray to also let a real xray check the generated configs.
"""
import asyncio
import base64
import contextlib
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import scanner as cf  # noqa: E402

UID = "11111111-2222-3333-4444-555555555555"
PBK = "mUcqk7YYnTEQpN3VHhBnsAjsYTWMJcXTgmPLEGmL_Hs"
XRAY = os.environ.get("XRAY_BIN", "")


def vmess(**fields) -> str:
    return "vmess://" + base64.b64encode(json.dumps(fields).encode()).decode()


WS = f"vless://{UID}@a.example:8443?type=ws&security=tls&sni=s.example&host=h.example&path=%2Fx%3Fed%3D2560#n%201"
GOOD = [
    WS,
    f"vless://{UID}@[2606:4700::1]:443?type=raw&security=reality&pbk={PBK}&sid=ab&sni=x.example&fp=chrome&flow=xtls-rprx-vision#r",
    f"vless://{UID}@1.1.1.1:443?type=splithttp&security=tls&sni=q.example&mode=packet-up&path=%2Fp#x",
    f"vless://{UID}@1.1.1.1?type=grpc&security=tls&sni=q.example&serviceName=svc#g",
    vmess(add="v.example", port="2053", id=UID, net="ws", tls="tls", ps="é", path="/p", host="h.example"),
    vmess(add="v.example", port=80, id=UID, net="tcp"),
]
BAD = [
    "", "hello", "trojan://x@y:1", "vless://a.example:443", "vmess://!!!",
    f"vless://{UID}@a.example:99999", f"vless://{UID}@a.example:abc", f"vless://{UID}@[::1:443",
    vmess(add=None, id=UID), vmess(add="a.example"), "vmess://" + base64.b64encode(b"[" * 90000).decode(),
]


class Uris(unittest.TestCase):
    def test_round_trip(self):
        for uri in GOOD:
            with self.subTest(uri=uri):
                p = cf.parse_full(uri)
                q = cf.parse_full(cf._build_uri(p, p["sni"], p["name"]))
                for key in ("protocol", "uuid", "address", "port", "type", "security", "sni", "path", "name"):
                    self.assertEqual(p[key], q[key], key)

    def test_details(self):
        p = cf.parse_full(WS)
        self.assertEqual((p["address"], p["port"], p["path"], p["name"]), ("a.example", 8443, "/x?ed=2560", "n 1"))
        self.assertEqual(cf.parse_full(GOOD[1])["address"], "2606:4700::1")
        self.assertEqual([cf.parse_full(u)["type"] for u in GOOD[1:3]], ["tcp", "xhttp"])

    def test_bad_input(self):
        for uri in BAD:
            with self.subTest(uri=uri[:40]):
                self.assertIsNone(cf.parse_full(uri))
                self.assertIsNone(cf.parse_config(uri))
                self.assertFalse(cf.inspect_uri(uri)[0])

    def test_inspect(self):
        for uri in GOOD:
            self.assertTrue(cf.inspect_uri(uri)[0], uri)
        self.assertFalse(cf.inspect_uri(WS.replace("type=ws", "type=h2"))[0])
        self.assertNotIn("\x1b]0;", cf.inspect_uri(WS.replace("s.example", "%1b]0;evil%07"))[1])

    def test_short_user_id(self):
        self.assertEqual(cf._vless_id_bytes(UID).hex(), UID.replace("-", ""))
        self.assertEqual(len(cf._vless_id_bytes("my id")), 16)
        self.assertRaises(ValueError, cf._vless_id_bytes, "x" * 31)


class Exports(unittest.TestCase):
    def test_client_profiles(self):
        results = [cf.Result(ip="1.1.1.1", domains=["a"], uris=GOOD + [WS], alive=True)]
        tags = [o["tag"] for o in json.loads(cf.export_singbox_json(results, 0))["outbounds"]]
        self.assertEqual(len(tags), len(set(tags)))
        rows = [json.loads(ln[4:]) for ln in cf.export_clash_meta_yaml(results, 0).splitlines()[1:]]
        self.assertEqual(len(rows), len(GOOD) + 1)
        self.assertEqual(rows[0]["ws-opts"]["headers"]["Host"], "h.example")
        self.assertEqual(cf.export_clash_meta_yaml([], 5), "proxies: []\n")

    def test_no_token_in_names(self):
        for source in ("https://x.example/sub?token=SECRET", "https://x.example/SECRET/sub"):
            self.assertNotIn("SECRET", cf._export_stem(source))
            self.assertNotIn("SECRET", cf._url_label(source))


class Inputs(unittest.TestCase):
    def load(self, data: bytes):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "in.txt")
            with open(path, "wb") as f:
                f.write(data)
            with contextlib.redirect_stdout(io.StringIO()):
                return cf.load_input(path)

    def test_encodings(self):
        text = "\n".join(GOOD)
        for data in (text.encode(), text.encode("utf-8-sig"), text.encode("utf-16"),
                     text.replace("\n", "\r\n").encode(), b"\xff\n" + text.encode()):
            self.assertEqual(len(self.load(data)), len(GOOD))

    def test_odd_files(self):
        for data in (b"", b"\0" * 100, b"{}", b"[]", b"null", b'{"data": null}', b'{"data": [1, null, {"domain": 5}]}'):
            self.assertEqual(self.load(data), [], data)

    def test_numbers(self):
        self.assertEqual(cf.parse_size("1.5MB"), 1_500_000)
        self.assertEqual([(r.size, r.keep) for r in cf.parse_rounds_str("1MB:200, 500KB:5")], [(1_000_000, 200), (500_000, 5)])
        for bad in ("", "1MB", "1MB:x", "0MB:5", "1MB:0", "-1MB:5"):
            self.assertRaises(ValueError, cf.parse_rounds_str, bad)

    def test_custom_ips(self):
        ips, _ = cf.expand_custom_ips("1.1.1.1, 1.0.0.0/30 # note")
        self.assertIn("1.1.1.1", ips)
        self.assertEqual(cf.expand_custom_ips("nonsense")[0], [])

    def test_template(self):
        self.assertEqual(cf.template_error(WS), "")
        self.assertTrue(cf.template_error("nonsense"))
        for template in (WS, GOOD[4]):
            got = [(c.address, c.port) for c in cf.generate_from_template(template, ["1.2.3.4", "1.2.3.5:2053"])]
            self.assertEqual(got, [("1.2.3.4", cf.parse_full(template)["port"]), ("1.2.3.5", 2053)])

    def test_cloudflare_ranges(self):
        for ip in ("104.16.0.1", "131.0.72.5", "2606:4700::1111"):
            self.assertTrue(cf._is_cf_address(ip))
        self.assertFalse(cf._is_cf_address("8.8.8.8"))
        ips = cf.generate_cf_ips(["104.16.0.0/23", "104.16.0.0/24"], 0)
        self.assertEqual(len(ips), len(set(ips)))
        self.assertEqual(len(ips), 508)


class Text(unittest.TestCase):
    def test_width(self):
        self.assertEqual(cf._vl("\x1b[1mab\x1b[0m"), 2)
        self.assertEqual(cf._vl("⚡"), 2)
        for text in ("hello world", "⚙️⚙️⚙️⚙️⚙️", "日本語日本語", "\x1b[31mred text here\x1b[0m"):
            for width in range(1, 12):
                self.assertLessEqual(cf._vl(cf._clip(text, width)), width)

    def test_clean(self):
        self.assertNotIn("\x1b", cf._clean("a\x1b]0;x\x07b"))


class Keys(unittest.TestCase):
    def test_x25519(self):
        # RFC 7748, section 5.2: first iteration with k = u = 9
        self.assertEqual(cf._x25519_public(b"\x09" + bytes(31)).hex(),
                         "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079")
        one, one_public = cf._x25519_keypair()
        self.assertEqual(cf._x25519_public(one), one_public)

    def test_reality_keys(self):
        private, public = cf.deploy_generate_reality_keys()
        self.assertEqual(cf.deploy_reality_public(private), public)
        self.assertEqual(cf.deploy_reality_public("nonsense"), "")


class Worker(unittest.TestCase):
    def test_host(self):
        self.assertEqual(cf._clean_worker_host("HTTPS://2024-Vpn.User.workers.dev:443/ws"), "2024-vpn.user.workers.dev")
        for bad in ("", "https://", "1.2.3.4", 'a.example"+evil', "a b.example"):
            self.assertEqual(cf._clean_worker_host(bad), "", bad)

    def test_script_cannot_be_injected(self):
        self.assertIn(json.dumps('https://x"+evil()+"'), cf._worker_proxy_generate_script('https://x"+evil()+"'))


class SubServer(unittest.TestCase):
    def test_port_in_use(self):
        with socket.socket() as s, contextlib.redirect_stdout(io.StringIO()):
            s.bind(("127.0.0.1", 0))
            s.listen()
            self.assertFalse(cf.run_sub_server([WS], s.getsockname()[1]))

    def test_serves_links(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "links.txt")
            with open(path, "w") as f:
                f.write(WS + "\n")
            proc = subprocess.Popen([sys.executable, cf.__file__, "--serve-sub", str(port), "-i", path],
                                    stdout=subprocess.DEVNULL)
            try:
                for _ in range(100):
                    try:
                        url = f"http://127.0.0.1:{port}"
                        self.assertEqual(urllib.request.urlopen(url, timeout=5).read().decode().strip(), WS)
                        break
                    except OSError:
                        time.sleep(0.1)
                else:
                    self.fail("the server did not start")
                self.assertEqual(base64.b64decode(urllib.request.urlopen(url + "/b64", timeout=5).read()).decode().strip(), WS)
            finally:
                proc.terminate()
                proc.wait(10)


class Latency(unittest.TestCase):
    def test_dead_endpoint(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]  # bound but not listening: refused
            st = cf.State()
            entry = cf.ConfigEntry(address="127.0.0.1", ip="127.0.0.1", port=port)
            label = f"127.0.0.1:{port}"
            st.ips, st.ip_map[label] = [label], [entry]
            st.res[label] = cf.Result(ip=label, addr="127.0.0.1", port=port)
            asyncio.run(cf.phase1(st, 5, 1.0))
        self.assertFalse(st.res[label].alive)
        self.assertEqual(st.dead_n, 1)


class CommandLine(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, cf.__file__, *args], stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)

    def test_exit_codes(self):
        for args, code in ((["--help"], 0), (["--inspect", WS], 0), (["--inspect", "x"], 1), ([], 2),
                           (["--no-tui"], 2), (["--no-tui", "-i", "/does/not/exist"], 1), (["--rounds", "x"], 2),
                           (["--workers", "0"], 2), (["--udp"], 2), (["--serve-sub", "99999"], 2)):
            with self.subTest(args=args):
                r = self.run_cli(*args)
                self.assertEqual(r.returncode, code, r.stdout.decode("utf-8", "replace"))
                self.assertNotIn(b"Traceback", r.stdout)


@unittest.skipUnless(XRAY, "XRAY_BIN is not set")
class RealXray(unittest.TestCase):
    def test_client_configs(self):
        for uri in GOOD:
            p = cf.parse_full(uri)
            cfg = cf.build_xray_config(p, p["sni"], None, 10808)
            if cf._xray_version(XRAY) >= (25, 12):
                cf._flatten_outbounds(cfg)
            with self.subTest(uri=uri), tempfile.TemporaryDirectory() as d:
                path = os.path.join(d, "c.json")
                with open(path, "w") as f:
                    json.dump(cfg, f)
                r = subprocess.run([XRAY, "run", "-test", "-c", path], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                self.assertEqual(r.returncode, 0, r.stdout.decode())


if __name__ == "__main__":
    unittest.main()
