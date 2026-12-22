import json
import sqlite3
import sys
import threading
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

APP = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(APP))
import netaudit as na
import server as srv

HELP = json.loads((APP / "web" / "help.json").read_text(encoding="utf-8"))
REPORTS = {p.stem: p for p in na.available_reports()}


def shown_columns(path, tmp_path):
    conn = na.open_db(tmp_path / "empty.db")
    params = {"audit": None, "host": "x", "since": None, "until": None, "spike_ms": None, "min_share": None}
    try:
        cur = conn.execute(na.read_report(path)[0], params)
    finally:
        conn.close()
    return [d[0].removesuffix("_utc") for d in cur.description]


def test_every_report_has_a_use_and_a_group():
    grouped = [name for _, names in HELP["groups"] for name in names]
    assert sorted(grouped) == sorted(REPORTS)
    assert sorted(HELP["reports"]) == sorted(REPORTS)
    assert all(HELP["reports"][name]["use"] for name in REPORTS)


@pytest.mark.parametrize("name", sorted(REPORTS))
def test_every_column_is_explained_in_the_order_shown(name, tmp_path):
    columns = shown_columns(REPORTS[name], tmp_path)
    assert list(HELP["columns"][name]) == columns
    assert all(HELP["columns"][name].values())


def test_parameters_name_the_ones_the_reports_read():
    keys = {key for _, _, key in HELP["parameters"] if key}
    assert keys == {"host", "spike_ms", "min_share"}
    for name, path in REPORTS.items():
        text = na.read_report(path)[0]
        for key in ("spike_ms", "min_share"):
            assert (f":{key}" in text) == (name in {"spike_ms": ["latency", "correlated_events"], "min_share": ["correlated_events"]}[key])


def test_port_results_match_the_checker():
    assert [r for r, _ in HELP["results"]] == list(na.PORT_RESULTS)
    assert sorted(p for p, _, _ in HELP["probes"]) == sorted(na.PORT_PROBES)


def test_help_is_served(tmp_path):
    sqlite3.connect(tmp_path / "db.db").close()
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), srv.make_handler(tmp_path / "db.db", APP / "web", "br", quiet=True))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{httpd.server_address[1]}/help.json") as res:
            assert res.headers["Content-Type"].startswith("application/json")
            assert json.loads(res.read()) == HELP
    finally:
        httpd.shutdown()
        httpd.server_close()
