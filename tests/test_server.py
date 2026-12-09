import json
import os
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

APP = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(APP))
import netaudit as na
import server as srv

WEB = APP / "web"
HOSTS = ("192.168.1.1", "192.168.1.243")


def make_db(path, audits=2, minutes=30):
    conn = na.open_db(path)
    for a in range(audits):
        conn.execute("INSERT INTO Audits (auditDate, source, folder) VALUES (?, ?, ?)",
                     (f"2026-10-0{5 + a}T21:00:00Z", f"/home/someone/netaudit/fping{a}.csv", f"audits/2026_audit{a + 1}"))
        audit = conn.execute("SELECT max(auditId) FROM Audits").fetchone()[0]
        for m in range(minutes):
            ts = f"2026-10-0{5 + a}T21:{m:02d}:00Z"
            for host in HOSTS:
                down = host.endswith(".243") and 10 <= m < 13
                conn.execute(na.FPING_INSERT, (audit, ts, host, 60, 0 if down else 60, 100 if down else 0,
                                               None if down else 1.0, None if down else 2.0, None if down else 3.0))
    conn.commit()
    conn.close()
    return path


@pytest.fixture
def db(tmp_path):
    return make_db(tmp_path / "DataAudit.db")


def serve(db_path, control=None):
    server = ThreadingHTTPServer(("127.0.0.1", 0), srv.make_handler(Path(db_path), WEB, "br", quiet=True, control=control))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.fixture
def base(db):
    server = serve(db)
    yield f"http://127.0.0.1:{server.server_address[1]}/"
    server.shutdown()
    server.server_close()


def get(url, method="GET", body=None, headers=None):
    req = urllib.request.Request(url, method=method, data=body, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=10) as res:
            return res.status, dict(res.headers), res.read()
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers), err.read()


def get_json(url):
    status, _, body = get(url)
    return status, json.loads(body)


# ---------------------------------------------------------------- api

def test_status_counts_the_database(base):
    status, body = get_json(base + "api/status?tz=utc")
    assert status == 200
    assert body["database"] == "ok" and body["audits"] == 2 and body["hosts"] == 2
    assert body["last_sample"] == "2026-10-06T21:29:00Z"
    assert body["version"] == na.VERSION


def test_status_without_a_database_still_answers(tmp_path):
    server = serve(tmp_path / "missing.db")
    try:
        status, body = get_json(f"http://127.0.0.1:{server.server_address[1]}/api/status")
        assert status == 200 and body["database"] == "missing" and "missing.db" in body["error"]
        status, body = get_json(f"http://127.0.0.1:{server.server_address[1]}/api/audits")
        assert status == 503
    finally:
        server.shutdown()
        server.server_close()


def test_audits_newest_first_in_the_chosen_zone(base):
    status, body = get_json(base + "api/audits?tz=br")
    assert status == 200
    first = body["audits"][0]
    assert [a["id"] for a in body["audits"]] == [2, 1]
    assert first["created"] == "06/10/2026 18:00:00"
    assert first["rows"] == 60 and first["hosts"] == 2 and first["mtr_rows"] == 0
    # Only the last part of the import path and of the folder leaves the server.
    assert first["source"] == "import fping1.csv" and first["folder"] == "2026_audit2"


def test_hosts_of_one_audit(base):
    assert get_json(base + "api/hosts?audit=1") == (200, {"hosts": list(HOSTS)})


def test_reports_list_matches_the_sql_folder(base):
    status, body = get_json(base + "api/reports")
    assert status == 200
    assert [r["name"] for r in body["reports"]] == [p.stem for p in na.available_reports()]
    assert next(r for r in body["reports"] if r["name"] == "host_timeline")["requires"] == ["host"]


def test_report_formats_utc_columns_and_types_them(base):
    status, body = get_json(base + "api/report?name=outages&audit=latest&tz=br")
    assert status == 200 and body["audit"] == 2
    names = [c["name"] for c in body["columns"]]
    assert "start" in names and not any(n.endswith("_utc") for n in names)
    start = body["rows"][0][names.index("start")]
    assert start == "06/10/2026 18:10:00"
    kinds = {c["name"]: c["kind"] for c in body["columns"]}
    assert kinds["start"] == "time" and kinds["host"] == "text"


def test_report_matches_the_command_line(base, db):
    _, body = get_json(base + "api/report?name=availability&tz=utc")
    cli = subprocess.run([sys.executable, str(APP / "netaudit.py"), "--db", str(db), "--tz", "utc",
                          "report", "availability", "--format", "csv"], capture_output=True, text=True, check=True)
    lines = cli.stdout.strip().splitlines()
    assert len(lines) - 1 == len(body["rows"])
    assert lines[0].split(",") == [c["name"] for c in body["columns"]]


def test_host_timeline_needs_a_host_and_honours_the_period(base):
    status, body = get_json(base + "api/report?name=host_timeline")
    assert status == 400 and "host" in body["error"]
    q = "api/report?name=host_timeline&host=192.168.1.243&since=05/10/2026%2018:05&until=05/10/2026%2018:15&tz=br"
    status, body = get_json(base + q)
    assert status == 200 and len(body["rows"]) == 10


@pytest.mark.parametrize("query, code", [
    ("name=../netaudit", 404),
    ("name=nope", 404),
    ("name=availability&tz=est", 400),
    ("name=availability&audit=x", 400),
    ("name=availability&audit=99", 404),
    ("name=outages&since=yesterday", 400),
    ("name=latency&spike_ms=1;DROP", 400),
])
def test_report_rejects_bad_parameters(base, query, code):
    status, body = get_json(base + "api/report?" + query)
    assert status == code and body["error"]


def test_report_caps_the_rows(base, monkeypatch):
    monkeypatch.setattr(srv, "MAX_ROWS", 5)
    _, body = get_json(base + "api/report?name=host_timeline&host=192.168.1.1")
    assert len(body["rows"]) == 5 and body["truncated"] and body["max_rows"] == 5


def test_report_gives_up_after_the_time_limit(base, monkeypatch):
    monkeypatch.setattr(srv, "QUERY_SECONDS", -1)
    status, body = get_json(base + "api/report?name=availability")
    assert status == 503 and "took more than" in body["error"]


def test_nothing_is_written(base, db):
    before = db.read_bytes()
    for q in ("api/status", "api/audits", "api/report?name=availability", "api/report?name=correlated_events"):
        get(base + q)
    assert get(base + "api/report?name=availability", method="POST")[0] == 405
    assert get(base + "api/report", method="DELETE")[0] == 405
    assert db.read_bytes() == before
    assert sorted(p.name for p in db.parent.iterdir()) == ["DataAudit.db"]


def test_refuses_a_database_with_local_times(tmp_path):
    path = tmp_path / "old.db"
    conn = sqlite3.connect(path)
    conn.executescript("CREATE TABLE Audits (auditId INTEGER PRIMARY KEY, auditDate TEXT, source TEXT, folder TEXT);"
                       "CREATE TABLE RedeAudit (id INTEGER PRIMARY KEY, auditId INT, dateTime TEXT, host TEXT);"
                       "CREATE TABLE MtrAudit (id INTEGER PRIMARY KEY, auditId INT, dateTime TEXT);"
                       "INSERT INTO Audits VALUES (1, '2026-10-02T14:25:38-03:00', NULL, NULL);")
    conn.close()
    with pytest.raises(srv.ApiError, match="migrate"):
        srv.connect(path)


def test_refuses_a_file_that_is_not_netaudit(tmp_path):
    path = tmp_path / "other.db"
    sqlite3.connect(path).execute("CREATE TABLE t (x)").connection.close()
    with pytest.raises(srv.ApiError, match="not a current netaudit database"):
        srv.connect(path)


# ---------------------------------------------------------------- static files

def test_page_is_served_with_security_headers(base):
    status, headers, body = get(base)
    assert status == 200 and b"netaudit" in body
    assert headers["Content-Type"].startswith("text/html")
    assert "default-src 'none'" in headers["Content-Security-Policy"]
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Server"] == f"{srv.PROG}/{na.VERSION}"


@pytest.mark.parametrize("path", ["../server.py", "..%2fserver.py", "%2e%2e/netaudit.py", "api/nothing", "css/none.css"])
def test_only_web_files_are_served(base, path):
    assert get(base + path)[0] == 404


def test_page_references_exist_and_are_relative():
    html = (WEB / "index.html").read_text(encoding="utf-8")
    refs = re.findall(r'(?:href|src)="([^"#]+)"', html)
    local = [r for r in refs if "://" not in r and not r.startswith("data:")]
    assert {"css/sprawl-tokens.css", "css/netaudit.css", "js/netaudit.js"} <= set(local)
    for ref in local:
        # A leading slash would ignore the /netaudit/ prefix the hub serves it under.
        assert not ref.startswith("/"), ref
        if not ref.endswith("/"):
            assert (WEB / ref).is_file(), ref


def test_script_uses_relative_api_urls_and_existing_reports():
    js = (WEB / "js" / "netaudit.js").read_text(encoding="utf-8")
    assert "fetch(`api/" in js
    assert not re.search(r"fetch\(\s*['`\"]/", js)
    for name in set(re.findall(r"'(availability|latency|correlated_events|mtr_hops|host_timeline)'", js)):
        assert (na.SQL_DIR / f"{name}.sql").is_file(), name


def test_css_uses_only_defined_tokens():
    tokens = set(re.findall(r"^\s*(--[\w-]+):", (WEB / "css" / "sprawl-tokens.css").read_text(encoding="utf-8"), re.MULTILINE))
    css = (WEB / "css" / "netaudit.css").read_text(encoding="utf-8")
    used = set(re.findall(r"var\((--[\w-]+)", css)) - {"--glyph"}
    assert used <= tokens, used - tokens


# ---------------------------------------------------------------- deploy

def test_unit_and_installer_agree_on_the_port_and_data_folder():
    unit = (APP / "deploy" / "netaudit.service").read_text(encoding="utf-8")
    install = (APP / "deploy" / "install.sh").read_text(encoding="utf-8")
    assert f"Environment=NW_WEB_PORT={srv.DEFAULT_PORT}" in unit
    assert f"DEFAULT_PORT={srv.DEFAULT_PORT}" in install
    assert "Environment=NW_WEB_HOST=127.0.0.1" in unit
    assert "Environment=NW_DB=/home/pi/netaudit/data/DataAudit.db" in unit
    assert "ReadWritePaths=/home/pi/netaudit/data" in unit
    assert "Type=notify" in unit and "CapabilityBoundingSet=\n" in unit


def test_data_folder_is_ignored_by_git():
    assert "/data/" in (APP / ".gitignore").read_text(encoding="utf-8").splitlines()


def test_monitor_unit_keeps_only_raw_sockets_and_shares_the_data_folder():
    unit = (APP / "deploy" / "netaudit-monitor.service").read_text(encoding="utf-8")
    viewer = (APP / "deploy" / "netaudit.service").read_text(encoding="utf-8")
    assert "AmbientCapabilities=CAP_NET_RAW\n" in unit and "CapabilityBoundingSet=CAP_NET_RAW\n" in unit
    assert "NoNewPrivileges=yes" in unit
    # Its database is the one the viewer reads.
    assert "Environment=NW_HOME=/home/pi/netaudit/data" in unit
    assert "Environment=NW_DB=/home/pi/netaudit/data/DataAudit.db" in viewer
    assert "ReadWritePaths=/home/pi/netaudit/data" in unit
    # A service has no login session to ask for a sleep inhibitor.
    assert "Environment=NW_INHIBITED=1" in unit
    assert "ExecStart=/usr/bin/python3 /home/pi/netaudit/netaudit.py supervise" in unit
    # The heartbeat lives in memory, and both services look for it in the same place.
    assert "RuntimeDirectory=netaudit" in unit
    assert "Environment=NW_RUN_DIR=/run/netaudit" in unit and "Environment=NW_RUN_DIR=/run/netaudit" in viewer
    assert "Environment=NW_HOME=/home/pi/netaudit/data" in viewer
    # mtr-packet calls setuid(), which ~@privileged would kill.
    filters = [line for line in unit.splitlines() if line.startswith("SystemCallFilter=")]
    assert filters == ["SystemCallFilter=@system-service"] and "SystemCallErrorNumber=EPERM" in unit
    assert "AF_NETLINK" in unit
    # The monitor serves nothing; the page keeps no capability.
    assert "IPAddressAllow" not in unit and "CapabilityBoundingSet=\n" in viewer


def test_installer_seeds_the_host_lists_from_examples_that_exist():
    install = (APP / "deploy" / "install.sh").read_text(encoding="utf-8")
    for name in ("targets.txt", "mtr_targets.txt", "ports.txt"):
        assert f"copy_example {name}" in install
        assert (APP / name.replace(".txt", ".example.txt")).is_file()


# ---------------------------------------------------------------- monitor control

def heartbeat(run_dir, **fields):
    status = {"state": "stopped", "want": "stop", "audit": None, "since_utc": None, "hosts": 2, "message": "",
              "updated_utc": na.now_utc().strftime(na.UTC_FMT), **fields}
    (run_dir / na.MONITOR_STATUS).write_text(json.dumps(status))


@pytest.fixture
def monitored(db, tmp_path):
    home, run = tmp_path / "home", tmp_path / "run"
    home.mkdir()
    run.mkdir()
    server = serve(db, control=(home, run))
    yield f"http://127.0.0.1:{server.server_address[1]}/", home, run
    server.shutdown()
    server.server_close()


def post_monitor(base, action, **headers):
    body = json.dumps({"action": action}).encode()
    return get(base + "api/monitor", "POST", body, {"Content-Type": "application/json", **headers})


def test_want_file_round_trip(tmp_path):
    assert na.read_want(tmp_path) == "stop"
    na.set_want(tmp_path, "run")
    assert na.read_want(tmp_path) == "run" and (tmp_path / na.MONITOR_WANT).read_text() == "run\n"
    (tmp_path / na.MONITOR_WANT).write_text("please run\n")
    assert na.read_want(tmp_path) == "stop"


def test_heartbeat_missing_old_or_broken_is_offline(tmp_path):
    assert na.read_monitor_status(tmp_path)["state"] == "offline"
    heartbeat(tmp_path, state="recording", updated_utc="2026-01-01T00:00:00Z")
    assert na.read_monitor_status(tmp_path)["state"] == "offline"
    (tmp_path / na.MONITOR_STATUS).write_text("{not json")
    assert na.read_monitor_status(tmp_path)["state"] == "offline"
    heartbeat(tmp_path, state="recording", audit=3)
    assert na.read_monitor_status(tmp_path)["state"] == "recording"


def test_monitor_api_without_a_supervisor(monitored):
    base, home, _ = monitored
    status, body = get_json(base + "api/monitor")
    assert status == 200 and body["state"] == "offline" and not body["available"]
    status, _, raw = post_monitor(base, "start")
    assert status == 409 and b"not running" in raw
    assert not (home / na.MONITOR_WANT).exists()


def test_monitor_api_start_and_stop_write_the_wish(monitored):
    base, home, run = monitored
    heartbeat(run, state="recording", want="run", audit=2, since_utc="2026-10-06T21:00:00Z")
    status, body = get_json(base + "api/monitor?tz=br")
    assert status == 200 and body["available"] and body["audit"] == 2 and body["since"] == "06/10/2026 18:00:00"
    status, _, raw = post_monitor(base, "stop", Origin=base.rstrip("/"), **{"Sec-Fetch-Site": "same-origin"})
    assert status == 202 and json.loads(raw)["want"] == "stop"
    assert na.read_want(home) == "stop"
    assert post_monitor(base, "start")[0] == 202 and na.read_want(home) == "run"


@pytest.mark.parametrize("headers, code", [
    ({"Origin": "http://evil.example"}, 403),
    ({"Origin": "http://127.0.0.1.evil.example"}, 403),
    ({"Origin": "null"}, 403),
    ({"Sec-Fetch-Site": "cross-site"}, 403),
    ({"Sec-Fetch-Site": "same-site"}, 403),
    ({"Content-Type": "text/plain"}, 415),
    ({"Content-Type": "application/x-www-form-urlencoded"}, 415),
])
def test_monitor_api_refuses_cross_site_and_form_posts(monitored, headers, code):
    base, home, run = monitored
    heartbeat(run)
    assert post_monitor(base, "start", **headers)[0] == code
    assert not (home / na.MONITOR_WANT).exists()


@pytest.mark.parametrize("body", [b"{}", b'{"action": "reboot"}', b"[]", b"not json", b"x" * 2000])
def test_monitor_api_rejects_bad_bodies(monitored, body):
    base, home, run = monitored
    heartbeat(run)
    assert get(base + "api/monitor", "POST", body, {"Content-Type": "application/json"})[0] == 400
    assert not (home / na.MONITOR_WANT).exists()


def test_only_the_monitor_and_the_host_lists_accept_post(monitored):
    base, _, run = monitored
    heartbeat(run)
    assert get(base + "api/report", "POST", b"{}", {"Content-Type": "application/json"})[0] == 405


def wait_for(predicate, timeout=20):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        value = predicate()
        if value:
            return value
        time.sleep(0.2)
    raise AssertionError("timed out")


@pytest.mark.skipif(not (shutil.which("fping") and shutil.which("mtr")), reason="fping and mtr are not installed")
def test_supervisor_starts_stops_and_shuts_down_cleanly(tmp_path):
    home, run = tmp_path / "home", tmp_path / "run"
    home.mkdir()
    (home / "targets.txt").write_text("127.0.0.1\n")
    env = {**os.environ, "NW_RUN_DIR": str(run), "NW_FPING_REPORT": "1", "NW_FPING_PERIOD": "200"}
    sup = subprocess.Popen([sys.executable, str(APP / "netaudit.py"), "--home", str(home), "supervise"], env=env,
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    state = lambda: na.read_monitor_status(run)
    db = home / "DataAudit.db"
    try:
        wait_for(lambda: state()["state"] == "stopped")
        na.set_want(home, "run")
        first = wait_for(lambda: state().get("audit"))
        assert state()["state"] == "recording" and first == 1
        wait_for(lambda: db.is_file() and sqlite3.connect(db).execute(
            "SELECT count(*) FROM RedeAudit WHERE auditId = 1").fetchone()[0] >= 2)
        na.set_want(home, "stop")
        wait_for(lambda: state()["state"] == "stopped")
        meta = next((home / "audits").glob("*_audit1")) / "meta.txt"
        assert "stop:" in meta.read_text()
        na.set_want(home, "run")
        assert wait_for(lambda: state().get("audit")) == 2
    finally:
        sup.terminate()
        sup.wait(timeout=45)
    assert sup.returncode == 0, sup.stderr.read()
    assert not (run / na.MONITOR_STATUS).exists()
    assert "stop:" in (next((home / "audits").glob("*_audit2")) / "meta.txt").read_text()


def test_supervisor_reports_missing_hosts_instead_of_starting(tmp_path):
    home, run = tmp_path / "home", tmp_path / "run"
    home.mkdir()
    na.set_want(home, "run")
    env = {**os.environ, "NW_RUN_DIR": str(run), "PATH": os.environ["PATH"]}
    sup = subprocess.Popen([sys.executable, str(APP / "netaudit.py"), "--home", str(home), "supervise"], env=env,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        status = wait_for(lambda: na.read_monitor_status(run).get("message") and na.read_monitor_status(run))
        assert status["state"] == "error" and status["audit"] is None
        assert "targets.txt" in status["message"] or "missing" in status["message"]
    finally:
        sup.terminate()
        sup.wait(timeout=20)
    assert not (home / "audits").exists()


def test_same_origin_ignores_the_port_nginx_drops():
    # Behind the hub's nginx, Host is $host (no port) while the browser's Origin keeps it.
    assert srv.same_origin({"Host": "pi.lan", "Origin": "http://pi.lan:8080", "Sec-Fetch-Site": "same-origin"})
    assert srv.same_origin({"Host": "127.0.0.1:8766", "Origin": "http://127.0.0.1:8766"})
    assert not srv.same_origin({"Host": "pi.lan", "Origin": "http://other.lan"})
    assert not srv.same_origin({"Host": "pi.lan", "Sec-Fetch-Site": "cross-site"})


# ---------------------------------------------------------------- host lists

@pytest.mark.parametrize("host", ["192.168.1.1", "1.1.1.1", "::1", "2001:4860:4860::8888", "fe80::1%eth0",
                                  "gateway", "pi.lan", "dns.google.", "a-b.example.com", "xn--bcher-kva.example"])
def test_host_ok_takes_addresses_and_names(host):
    assert na.host_ok(host)


@pytest.mark.parametrize("host", ["-x", "--help", "-c100", "1.2.3", "300.1.1.1", "a..b", "-gateway", "gateway-",
                                  "host;reboot", "$(id)", "a/b", "x" * 64, ("a." * 127) + "bc", "under_score"])
def test_host_ok_refuses_options_and_junk(host):
    assert not na.host_ok(host)


def test_check_hosts_points_at_the_lines():
    text = "# comment\n\n192.168.1.1  gateway\n-x\nGATEWAY.lan\ngateway.lan dup\nbad\x07\n"
    assert na.check_hosts(text) == [(4, "'-x' is not an IP address or host name"),
                                    (6, "gateway.lan is already on line 5"), (7, "control character")]
    assert na.check_hosts("# only comments\n", required=True) == [(0, "needs at least one host")]
    assert na.check_hosts("") == []
    many = "".join(f"10.0.0.{i}\n" for i in range(na.MAX_HOSTS + 1))
    assert na.check_hosts(many)[0][0] == 0
    assert na.hosts_in("8.8.8.8  google\n  # x\n1.1.1.1\n") == ["8.8.8.8", "1.1.1.1"]


def test_monitor_problem_names_a_bad_hand_edited_line(tmp_path, monkeypatch):
    monkeypatch.setattr(na.shutil, "which", lambda c: f"/usr/bin/{c}")
    (tmp_path / "targets.txt").write_text("1.1.1.1\n")
    (tmp_path / "mtr_targets.txt").write_text("8.8.8.8\n--report-wide\n")
    assert na.monitor_problem(tmp_path / "targets.txt") is None
    assert na.monitor_problem(tmp_path / "targets.txt", tmp_path / "mtr_targets.txt") == (
        "mtr_targets.txt line 2: '--report-wide' is not an IP address or host name")


def get_hosts(base):
    status, body = get_json(base + "api/targets")
    assert status == 200
    return body


def post_hosts(base, fping, mtr, versions, ports="", **headers):
    body = json.dumps({"fping": fping, "mtr": mtr, "ports": ports, "base": versions}).encode()
    return get(base + "api/targets", "POST", body, {"Content-Type": "application/json", **headers})


def versions(view):
    return {key: view[key]["version"] for key in ("fping", "mtr", "ports")}


def test_host_lists_are_read_from_home(monitored):
    base, home, _ = monitored
    (home / "targets.txt").write_text("# fping\n192.168.1.1 gateway\n1.1.1.1\n")
    view = get_hosts(base)
    assert view["fping"]["file"] == "targets.txt" and view["fping"]["hosts"] == 2
    assert view["fping"]["text"].startswith("# fping")
    assert view["mtr"] == {**view["mtr"], "file": "mtr_targets.txt", "text": "", "hosts": 0}
    assert view["max_hosts"] == na.MAX_HOSTS


def test_saving_host_lists_writes_both_files(monitored):
    base, home, _ = monitored
    (home / "targets.txt").write_text("1.1.1.1\n")
    os.chmod(home / "targets.txt", 0o640)
    view = get_hosts(base)
    status, _, raw = post_hosts(base, "# lan\r\n192.168.1.1  gateway\r\n8.8.8.8", "8.8.8.8", versions(view),
                                Origin=base.rstrip("/"), **{"Sec-Fetch-Site": "same-origin"})
    assert status == 200, raw
    saved = json.loads(raw)
    assert (home / "targets.txt").read_text() == "# lan\n192.168.1.1  gateway\n8.8.8.8\n"
    assert (home / "mtr_targets.txt").read_text() == "8.8.8.8\n"
    assert stat.S_IMODE((home / "targets.txt").stat().st_mode) == 0o640
    assert na.hosts_of(home / "targets.txt") == ["192.168.1.1", "8.8.8.8"]
    assert saved["fping"]["hosts"] == 2 and saved["fping"]["version"] != view["fping"]["version"]
    assert not list(home.glob(".*.tmp"))


def test_bad_hosts_save_nothing_and_say_where(monitored):
    base, home, _ = monitored
    (home / "targets.txt").write_text("1.1.1.1\n")
    view = get_hosts(base)
    status, _, raw = post_hosts(base, "1.1.1.1\n-f /etc/shadow\n", "8.8.8.8 ; reboot\n$(reboot)\n", versions(view))
    body = json.loads(raw)
    assert status == 400 and body["error"].startswith("nothing saved")
    assert body["problems"] == [
        {"list": "fping", "line": 2, "message": "'-f' is not an IP address or host name"},
        {"list": "mtr", "line": 2, "message": "'$(reboot)' is not an IP address or host name"}]
    assert (home / "targets.txt").read_text() == "1.1.1.1\n" and not (home / "mtr_targets.txt").exists()
    status, _, raw = post_hosts(base, "# nothing\n", "", versions(view))
    assert status == 400 and json.loads(raw)["problems"][0]["message"] == "needs at least one host"


def test_a_list_changed_since_loading_is_not_overwritten(monitored):
    base, home, _ = monitored
    (home / "targets.txt").write_text("1.1.1.1\n")
    view = get_hosts(base)
    (home / "targets.txt").write_text("1.1.1.1\n9.9.9.9 edited over ssh\n")
    status, _, raw = post_hosts(base, "1.1.1.1\n8.8.8.8\n", "", versions(view))
    assert status == 409 and "targets.txt changed" in json.loads(raw)["error"]
    assert "9.9.9.9" in (home / "targets.txt").read_text()


@pytest.mark.parametrize("headers, code", [
    ({"Origin": "http://evil.example"}, 403),
    ({"Sec-Fetch-Site": "cross-site"}, 403),
    ({"Content-Type": "text/plain"}, 415),
])
def test_host_lists_refuse_cross_site_posts(monitored, headers, code):
    base, home, _ = monitored
    (home / "targets.txt").write_text("1.1.1.1\n")
    view = get_hosts(base)
    assert post_hosts(base, "8.8.8.8\n", "", versions(view), **headers)[0] == code
    assert (home / "targets.txt").read_text() == "1.1.1.1\n"


@pytest.mark.parametrize("body", [b'{"fping": "1.1.1.1"}', b'{"fping": 1, "mtr": "", "base": {}}',
                                  b'{"fping": "1.1.1.1", "mtr": "", "base": "x"}', b"[]",
                                  b"x" * (srv.HOSTS_POST + 1)])
def test_host_lists_reject_bad_bodies(monitored, body):
    base, home, _ = monitored
    assert get(base + "api/targets", "POST", body, {"Content-Type": "application/json"})[0] == 400
    assert not (home / "targets.txt").exists()


def test_host_files_follow_the_netaudit_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("NW_TARGETS", str(tmp_path / "elsewhere.txt"))
    monkeypatch.delenv("NW_MTR_TARGETS", raising=False)
    files = srv.host_files(tmp_path / "home")
    assert files == {"fping": tmp_path / "elsewhere.txt", "mtr": tmp_path / "home" / "mtr_targets.txt",
                     "ports": tmp_path / "home" / "ports.txt"}


def test_host_lists_are_not_offered_without_a_home(base):
    assert get(base + "api/targets")[0] == 404
