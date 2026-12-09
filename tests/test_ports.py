import http.server
import json
import shutil
import signal
import socket
import socketserver
import ssl
import subprocess
import sys
import threading
import urllib.request
from pathlib import Path

import pytest

APP = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(APP))
import netaudit as na
import server as srv

WEB = APP / "web"


@pytest.fixture(autouse=True)
def sigpipe_ignored():
    # As in "netaudit run": other tests call netaudit's main for reports, which restores SIGPIPE's default.
    previous = signal.signal(signal.SIGPIPE, signal.SIG_IGN)
    yield
    signal.signal(signal.SIGPIPE, previous)


# ---------------------------------------------------------------- ports.txt

@pytest.mark.parametrize("token, parsed", [
    ("pi.lan:22", ("pi.lan", 22, "ssh")),
    ("192.168.1.10:8883", ("192.168.1.10", 8883, "tls")),
    ("192.168.1.10:8080", ("192.168.1.10", 8080, "http")),
    ("example.com:443", ("example.com", 443, "https")),
    ("10.0.0.1:5432", ("10.0.0.1", 5432, "tcp")),
    ("10.0.0.1:443/tcp", ("10.0.0.1", 443, "tcp")),
    ("[::1]:8883", ("::1", 8883, "tls")),
    ("[fe80::1%eth0]:22/tcp", ("fe80::1%eth0", 22, "tcp")),
])
def test_port_targets_and_their_default_probes(token, parsed):
    assert na.parse_port_target(token) == parsed


@pytest.mark.parametrize("token, message", [
    ("pi.lan", "is not host:port"),
    ("::1:22", "is not host:port"),
    ("[10.0.0.1]:22", "is not an IPv6 address"),
    ("-oProxyCommand=x:22", "is not an IP address or host name"),
    ("pi.lan:0", "is not between 1 and 65535"),
    ("pi.lan:65536", "is not between 1 and 65535"),
    ("pi.lan:21/ftp", "probe 'ftp' is not one of"),
    ("pi.lan:22/SSH", "is not host:port"),
])
def test_bad_port_targets_say_why(token, message):
    with pytest.raises(ValueError, match=message):
        na.parse_port_target(token)


def test_ports_list_is_checked_like_the_host_lists():
    text = "# ports\npi.lan:22  ssh\nPI.LAN:22/ssh  same\n[::1]:8883\npi.lan\n"
    assert na.check_hosts(text, ports=True) == [(3, "PI.LAN:22/ssh is already on line 2"),
                                                (5, "'pi.lan' is not host:port or host:port/probe")]
    assert na.ports_in("pi.lan:22 pi ssh\n[::1]:8883\n") == [
        ("pi.lan:22/ssh", "pi.lan", 22, "ssh", "pi ssh"), ("[::1]:8883/tls", "::1", 8883, "tls", "")]
    assert na.entries_in("a  b c\nx\ty z\n#c\n  q\n") == [("a", "b c"), ("x", "y z"), ("q", "")]


def test_monitor_problem_checks_the_ports_list(tmp_path, monkeypatch):
    monkeypatch.setattr(na.shutil, "which", lambda c: f"/usr/bin/{c}")
    (tmp_path / "targets.txt").write_text("1.1.1.1\n")
    (tmp_path / "ports.txt").write_text("pi.lan:22\npi.lan:99999\n")
    assert na.monitor_problem(tmp_path / "targets.txt", None, tmp_path / "ports.txt") == (
        "ports.txt line 2: port 99999 is not between 1 and 65535")


# ---------------------------------------------------------------- probes

def serve_thread(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class Quiet(http.server.BaseHTTPRequestHandler):
    status = 200

    def do_GET(self):
        self.send_response(self.status)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


class Broken(Quiet):
    status = 503


class Banner(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3\r\n")


@pytest.fixture
def servers(tmp_path):
    made = []

    def start(server):
        made.append(serve_thread(server))
        return server.server_address[1]

    yield start
    for s in made:
        s.shutdown()
        s.server_close()


@pytest.fixture(scope="module")
def cert(tmp_path_factory):
    if not shutil.which("openssl"):
        pytest.skip("openssl is not installed")
    d = tmp_path_factory.mktemp("cert")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", d / "key.pem",
                    "-out", d / "cert.pem", "-days", "2", "-subj", "/CN=localhost"], check=True, capture_output=True)
    return d / "cert.pem", d / "key.pem"


def tls_server(handler, cert):
    server = http.server.HTTPServer(("127.0.0.1", 0), handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(*cert)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    return server


def closed_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_probes_that_succeed(servers, cert):
    web = servers(http.server.HTTPServer(("127.0.0.1", 0), Quiet))
    ssh = servers(socketserver.TCPServer(("127.0.0.1", 0), Banner))
    tls = servers(tls_server(Quiet, cert))
    for port, probe, detail in ((web, "tcp", ""), (web, "http", "HTTP 200"), (ssh, "ssh", "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3"),
                                (tls, "tls", "TLSv1.3"), (tls, "https", "TLSv1.3, HTTP 200")):
        result, connect_ms, check_ms, got = na.check_port("127.0.0.1", port, probe, timeout=3)
        assert (result, got) == ("up", detail), probe
        assert 0 <= connect_ms <= check_ms


def test_probes_that_fail_say_how(servers, cert, monkeypatch):
    web = servers(http.server.HTTPServer(("127.0.0.1", 0), Quiet))
    broken = servers(http.server.HTTPServer(("127.0.0.1", 0), Broken))
    tls = servers(tls_server(Quiet, cert))
    assert na.check_port("127.0.0.1", broken, "http", 3)[::3] == ("error", "HTTP 503")
    assert na.check_port("127.0.0.1", web, "ssh", 0.5)[::3] == ("error", "connected, then no answer in 0.5 s")
    assert na.check_port("127.0.0.1", tls, "http", 2)[0] == "error"
    assert na.check_port("127.0.0.1", web, "tls", 2)[0] == "error"
    refused = na.check_port("127.0.0.1", closed_port(), "tcp", 2)
    assert refused[0] == "refused" and refused[1] is not None and refused[2] is None
    assert na.check_port("no-such-host.invalid", 22, "ssh", 2)[0] == "unreachable"

    def never(*args, **kwargs):
        raise TimeoutError

    monkeypatch.setattr(na.socket, "create_connection", never)
    assert na.check_port("10.255.255.1", 80, "tcp", 5) == ("timeout", None, None, "no answer in 5 s")


# ---------------------------------------------------------------- database and reports

PORTS = ("pi.lan:22/ssh", "pi.lan:8080/http")


def port_db(path, minutes=12, end="2026-10-05T21:11:00Z"):
    conn = na.open_db(path)
    conn.execute("INSERT INTO Audits (auditDate, source) VALUES ('2026-10-05T21:00:00Z', 'test')")
    for m in range(minutes):
        ts = f"2026-10-05T21:{m:02d}:00Z"
        conn.execute(na.FPING_INSERT, (1, ts, "10.0.0.1", 60, 60 if m != 5 else 30, 0 if m != 5 else 50, 1, 2, 3))
        for target in PORTS:
            host, port, probe = na.parse_port_target(target)
            result, detail = "up", "ok"
            if probe == "http" and 3 <= m <= 5:
                result, detail = "refused", "connection refused"
            if probe == "http" and m == 6:
                result, detail = "error", "HTTP 503"
            if probe == "ssh" and m >= minutes - 2:
                result, detail = "timeout", "no answer in 5 s"
            ok = result == "up"
            conn.execute(na.PORT_INSERT, (1, ts, target, host, port, probe, result,
                                          float(m + 1) if ok or result == "refused" else None, float(m + 2) if ok else None, detail))
    conn.commit()
    conn.close()
    return path


def run_report(db, name, **params):
    conn = na.add_sqrt(__import__("sqlite3").connect(db))
    text = na.read_report(na.SQL_DIR / f"{name}.sql")[0]
    cur = conn.execute(text, {"audit": None, "host": None, "since": None, "until": None, **params})
    cols = [d[0] for d in cur.description]
    rows = [dict(zip(cols, r)) for r in cur.fetchall()]
    conn.close()
    return rows


def test_port_reports(tmp_path):
    db = port_db(tmp_path / "DataAudit.db")
    ports = {r["target"]: r for r in run_report(db, "ports")}
    assert ports["pi.lan:8080/http"]["up_pct"] == round(100 * 8 / 12, 2)
    assert ports["pi.lan:8080/http"]["refused"] == 3 and ports["pi.lan:8080/http"]["errors"] == 1
    assert ports["pi.lan:22/ssh"]["timeouts"] == 2 and ports["pi.lan:22/ssh"]["last_result"] == "timeout: no answer in 5 s"
    assert ports["pi.lan:22/ssh"]["connect_p50_ms"] == 5.0

    outages = run_report(db, "port_outages")
    assert [(o["target"], o["start_utc"], o["checks"], o["results"], o["still_down_at_end"]) for o in outages] == [
        ("pi.lan:8080/http", "2026-10-05T21:03:00Z", 4, "refused,error", ""),
        ("pi.lan:22/ssh", "2026-10-05T21:10:00Z", 2, "timeout", "yes")]

    assert len(run_report(db, "port_timeline", host="pi.lan")) == 24
    assert len(run_report(db, "port_timeline", host="pi.lan:22/ssh")) == 12


# ---------------------------------------------------------------- web

def serve(db, control=None):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), srv.make_handler(Path(db), WEB, "utc", quiet=True,
                                                                                 control=control))
    serve_thread(server)
    return server


def get_json(url):
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


@pytest.fixture
def web(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    db = port_db(home / "DataAudit.db")
    server = serve(db, control=(home, tmp_path))
    yield f"http://127.0.0.1:{server.server_address[1]}/", home, db
    server.shutdown()
    server.server_close()


def test_board_has_a_tile_per_host_and_port(web):
    base, home, _ = web
    (home / "targets.txt").write_text("10.0.0.1  gateway\n")
    (home / "ports.txt").write_text("pi.lan:8080  web ui\npi.lan:22   ssh\n")
    status, board = get_json(base + "api/board?tz=utc")
    assert status == 200 and board["audit"] == 1 and board["minutes"] == srv.BOARD_MINUTES
    assert board["end"] == "2026-10-05T21:11:00Z" and board["live"] is False
    (ping,) = board["ping"]
    assert (ping["id"], ping["label"], ping["probe"], ping["state"]) == ("10.0.0.1", "gateway", "ping", "ok")
    assert ping["cells"][-12 + 5][0] == "warn" and ping["cells"][0] is None
    assert [t["id"] for t in board["ports"]] == ["pi.lan:8080/http", "pi.lan:22/ssh"]
    web_ui, ssh = board["ports"]
    assert web_ui["label"] == "web ui" and web_ui["up_pct"] == round(100 * 8 / 12, 1)
    assert [c[0] for c in web_ui["cells"][-12:]] == ["ok"] * 3 + ["down"] * 3 + ["warn"] + ["ok"] * 5
    assert web_ui["cells"][-9][1] is None, "a refused check has no latency to draw"
    assert (ssh["state"], ssh["note"], ssh["value"]) == ("down", "timeout: no answer in 5 s", None)


def test_board_keeps_the_worst_state_of_a_minute():
    end = na.parse_datetime("2026-10-05T21:10:00Z")
    tile = srv.board_target([("2026-10-05T21:09:10Z", "ok", 1.0, ""), ("2026-10-05T21:09:40Z", "down", None, "x"),
                             ("2026-10-05T21:09:50Z", "ok", 2.0, "")], end, "utc", 3)
    assert tile["cells"][2][0] == "down" and tile["cells"][1] is None
    assert tile["state"] == "ok" and tile["value"] == 2.0


def test_a_database_from_before_port_checks_still_works(tmp_path):
    db = port_db(tmp_path / "DataAudit.db")
    with __import__("sqlite3").connect(db) as c:
        c.execute("DROP VIEW PortAuditBR")
        c.execute("DROP TABLE PortAudit")
    server = serve(db)
    base = f"http://127.0.0.1:{server.server_address[1]}/"
    try:
        status, board = get_json(base + "api/board")
        assert status == 200 and board["ports"] == [] and len(board["ping"]) == 1
        assert get_json(base + "api/audits")[1]["audits"][0]["port_rows"] == 0
        assert get_json(base + "api/status")[1]["ports"] == 0
        status, body = get_json(base + "api/report?name=ports")
        assert status == 404 and "no port checks" in body["error"]
    finally:
        server.shutdown()
        server.server_close()


def test_the_page_lists_port_targets_and_counts_them(web):
    base, _, _ = web
    assert get_json(base + "api/status")[1]["ports"] == 2
    assert get_json(base + "api/audits")[1]["audits"][0]["port_rows"] == 24
    assert set(PORTS) <= set(get_json(base + "api/hosts?audit=1")[1]["hosts"])


def test_the_ports_list_is_edited_and_checked_on_the_page(web):
    base, home, _ = web
    (home / "targets.txt").write_text("10.0.0.1\n")
    _, view = get_json(base + "api/targets")
    assert view["ports"]["file"] == "ports.txt" and view["ports"]["text"] == ""
    versions = {k: view[k]["version"] for k in ("fping", "mtr", "ports")}

    def post(ports):
        body = json.dumps({"fping": "10.0.0.1\n", "mtr": "", "ports": ports, "base": versions}).encode()
        req = urllib.request.Request(base + "api/targets", body, {"Content-Type": "application/json"}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.load(r)
        except urllib.error.HTTPError as e:
            return e.code, json.load(e)

    status, body = post("pi.lan:22\npi.lan:8883/ftp\n")
    assert status == 400 and body["problems"] == [
        {"list": "ports", "line": 2, "message": "probe 'ftp' is not one of tcp, ssh, tls, http, https"}]
    assert not (home / "ports.txt").exists()
    status, body = post("pi.lan:22  pi ssh\n[::1]:8883\n")
    assert status == 200 and body["ports"]["hosts"] == 2
    assert (home / "ports.txt").read_text() == "pi.lan:22  pi ssh\n[::1]:8883\n"


@pytest.mark.skipif(not shutil.which("fping"), reason="fping is not installed")
def test_run_records_port_checks(tmp_path, servers):
    web_port = servers(http.server.HTTPServer(("127.0.0.1", 0), Quiet))
    home = tmp_path
    (home / "targets.txt").write_text("127.0.0.1\n")
    (home / "ports.txt").write_text(f"127.0.0.1:{web_port}/http  web\n127.0.0.1:{closed_port()}/tcp  closed\n")
    env = {"NW_INHIBITED": "1", "PATH": __import__("os").environ["PATH"]}
    p = subprocess.Popen([sys.executable, str(APP / "netaudit.py"), "--home", str(home), "run", "--port-every", "1",
                          "--port-timeout", "1", "--fping-report", "1"], env=env,
                         stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    try:
        import time
        deadline = time.monotonic() + 20
        folder = None
        while time.monotonic() < deadline:
            folder = next((home / "audits").glob("*_audit1"), None) if (home / "audits").exists() else None
            if folder and (folder / "ports.csv").is_file() and len((folder / "ports.csv").read_text().splitlines()) >= 5:
                break
            time.sleep(0.2)
    finally:
        p.terminate()
        p.wait(timeout=30)
    assert p.returncode == 0, p.stderr.read()
    assert (folder / "ports.txt").is_file() and "ports: 2 checks every 1 s" in (folder / "meta.txt").read_text()
    with __import__("sqlite3").connect(home / "DataAudit.db") as c:
        results = dict(c.execute("SELECT probe, result FROM PortAudit GROUP BY probe").fetchall())
    assert results == {"http": "up", "tcp": "refused"}


@pytest.mark.parametrize("cmd, expected", [("run", signal.SIG_IGN), ("supervise", signal.SIG_IGN), ("audits", signal.SIG_DFL)])
def test_run_keeps_sigpipe_ignored_so_a_closed_socket_cannot_kill_it(monkeypatch, tmp_path, cmd, expected):
    seen = {}
    for name in ("cmd_run", "cmd_supervise", "cmd_audits"):
        monkeypatch.setattr(na, name, lambda args: seen.setdefault("sigpipe", signal.getsignal(signal.SIGPIPE)))
    na.main(["--home", str(tmp_path), cmd])
    assert seen["sigpipe"] == expected
