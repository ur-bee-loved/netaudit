#!/usr/bin/env python3
"""netaudit web viewer: the audits and SQL reports of a netaudit database, read-only,
plus start and stop of the supervised monitor and its host lists.

Standard library only. It never writes to the database: every request opens
its own read-only connection, runs one of the reports in sql/ with bound
parameters, and closes it. There is no way to send SQL from the page. What it
writes is the word in monitor.want that the supervisor ("netaudit supervise")
acts on, and the three host lists (targets.txt, mtr_targets.txt, ports.txt),
only after every host in them is checked to be an IP address or a host name.

All URLs are relative, so it works at / and under a path prefix behind a
reverse proxy (the Pi hub serves it at /netaudit/). Under systemd
(deploy/netaudit.service, Type=notify) it reports when it is listening and
stops cleanly on SIGTERM.
"""

import argparse
import datetime as dt
import hashlib
import json
import mimetypes
import os
import re
import signal
import socket
import sqlite3
import stat
import sys
import threading
import time
import urllib.parse
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import netaudit as na

PROG = "netaudit-web"
APP_DIR = Path(__file__).resolve().parent
WEB_DIR = APP_DIR / "web"
DEFAULT_PORT = 8766
MAX_ROWS = 5000
QUERY_SECONDS = 15
REPORT_NAME = re.compile(r"[a-z0-9_]{1,64}")
NUMBER = re.compile(r"-?\d{1,9}(\.\d{1,6})?")
NUMERIC_PARAMS = ("spike_ms", "min_share")
MAX_POST = 1024
HOSTS_POST = 2 * na.MAX_HOSTS_TEXT + 1024
HOST_LISTS = {"fping": ("targets.txt", "NW_TARGETS"), "mtr": ("mtr_targets.txt", "NW_MTR_TARGETS"),
              "ports": ("ports.txt", "NW_PORTS")}
BOARD_MINUTES = 60
LIVE_S = 180

CSP = ("default-src 'none'; script-src 'self'; connect-src 'self'; img-src 'self' data:; "
       "style-src 'self' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; "
       "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")

mimetypes.add_type("text/javascript", ".js")


class ApiError(Exception):
    def __init__(self, status, message, **extra):
        super().__init__(message)
        self.status = status
        self.extra = extra

    def payload(self):
        return {"error": str(self), **self.extra}


def die(msg, code=1):
    print(f"{PROG}: error: {msg}", file=sys.stderr)
    sys.exit(code)


def sd_notify(state):
    """Send state lines ("READY=1", "STATUS=...") to systemd when it started us
    with Type=notify. Does nothing otherwise."""
    addr = os.environ.get("NOTIFY_SOCKET", "")
    if not addr.startswith(("/", "@")):
        return
    if addr[0] == "@":
        addr = "\0" + addr[1:]
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.connect(addr)
            sock.sendall(state.encode("utf-8"))
    except OSError as exc:
        print(f"{PROG}: warning: cannot notify systemd: {exc}", file=sys.stderr)


class Terminated(Exception):
    """Raised in the main thread on SIGTERM, which is how systemd stops a service."""


def raise_terminated(signum, frame):
    raise Terminated


# ---------------------------------------------------------------- database

def connect(db):
    """A read-only connection that gives up after QUERY_SECONDS."""
    path = Path(db)
    if not path.is_file():
        raise ApiError(HTTPStatus.SERVICE_UNAVAILABLE, f"no database at {path.name}; copy one into the data folder")
    try:
        conn = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=5)
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        if not {"Audits", "RedeAudit", "MtrAudit"} <= tables:
            conn.close()
            raise ApiError(HTTPStatus.SERVICE_UNAVAILABLE,
                           f"{path.name} is not a current netaudit database; run 'netaudit migrate' on a copy first")
        if conn.execute("PRAGMA user_version").fetchone()[0] < 1 and na.unsanitized_count(conn):
            conn.close()
            raise ApiError(HTTPStatus.SERVICE_UNAVAILABLE,
                           f"{path.name} has datetimes not yet in UTC; run 'netaudit migrate' on a copy first")
    except sqlite3.Error as exc:
        raise ApiError(HTTPStatus.SERVICE_UNAVAILABLE, f"cannot open {path.name}: {exc}") from None
    deadline = time.monotonic() + QUERY_SECONDS
    conn.set_progress_handler(lambda: time.monotonic() > deadline, 10000)
    return na.add_sqrt(conn)


def tz_of(query, default):
    tz = query.get("tz", default)
    if tz not in ("utc", "br"):
        raise ApiError(HTTPStatus.BAD_REQUEST, "tz must be utc or br")
    return tz


def show_time(value, tz):
    if not value:
        return value
    try:
        return na.fmt_dt(value, tz)
    except ValueError:
        return value


def audit_of(conn, value):
    """'' or 'all' is every audit, 'latest' the newest, otherwise an id that must exist."""
    if value in (None, "", "all"):
        return None
    if value == "latest":
        audit = conn.execute("SELECT max(auditId) FROM Audits").fetchone()[0]
        if audit is None:
            raise ApiError(HTTPStatus.NOT_FOUND, "the database has no audits yet")
        return audit
    if not value.isdigit() or int(value) < 1:
        raise ApiError(HTTPStatus.BAD_REQUEST, "audit must be an id, 'latest' or 'all'")
    if conn.execute("SELECT 1 FROM Audits WHERE auditId = ?", (int(value),)).fetchone() is None:
        raise ApiError(HTTPStatus.NOT_FOUND, f"no audit {value} in the database")
    return int(value)


def tables(conn):
    return {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}


def short_source(source):
    """Imports store the absolute path they came from; the page shows only its last part."""
    if source and "/" in source:
        return f"import {Path(source).name}"
    return source or ""


def reports():
    out = []
    for path in na.available_reports():
        _, desc, requires = na.read_report(path)
        out.append({"name": path.stem, "description": desc, "requires": requires})
    return out


# ---------------------------------------------------------------- api

def api_status(db, query, default_tz):
    body = {"name": "netaudit", "version": na.VERSION, "tz": default_tz,
            "tz_labels": {"utc": na.tz_label("utc"), "br": na.tz_label("br")}}
    try:
        conn = connect(db)
    except ApiError as exc:
        return {**body, "database": "missing", "error": str(exc)}
    try:
        n, last = conn.execute("SELECT count(*), max(auditId) FROM Audits").fetchone()
        hosts = conn.execute("SELECT count(DISTINCT host) FROM RedeAudit").fetchone()[0]
        latest = conn.execute("SELECT max(dateTime) FROM RedeAudit").fetchone()[0]
        ports = (conn.execute("SELECT count(DISTINCT target) FROM PortAudit").fetchone()[0]
                 if "PortAudit" in tables(conn) else 0)
    except sqlite3.Error as exc:
        return {**body, "database": "error", "error": str(exc)}
    finally:
        conn.close()
    tz = tz_of(query, default_tz)
    return {**body, "database": "ok", "audits": n, "latest_audit": last, "hosts": hosts, "ports": ports,
            "last_sample": show_time(latest, tz)}


def api_audits(db, query, default_tz):
    tz = tz_of(query, default_tz)
    conn = connect(db)
    try:
        ports = ("(SELECT count(*) FROM PortAudit p WHERE p.auditId = a.auditId)"
                 if "PortAudit" in tables(conn) else "0")
        rows = conn.execute(
            "SELECT a.auditId, a.auditDate, a.source, a.folder, "
            "(SELECT count(*) FROM RedeAudit r WHERE r.auditId = a.auditId), "
            "(SELECT count(DISTINCT host) FROM RedeAudit r WHERE r.auditId = a.auditId), "
            "(SELECT min(dateTime) FROM RedeAudit r WHERE r.auditId = a.auditId), "
            "(SELECT max(dateTime) FROM RedeAudit r WHERE r.auditId = a.auditId), "
            "(SELECT count(*) FROM MtrAudit m WHERE m.auditId = a.auditId), "
            f"{ports} FROM Audits a ORDER BY a.auditId DESC").fetchall()
    except sqlite3.Error as exc:
        raise ApiError(HTTPStatus.INTERNAL_SERVER_ERROR, f"cannot list audits: {exc}") from None
    finally:
        conn.close()
    audits = [{"id": r[0], "created": show_time(r[1], tz), "source": short_source(r[2]),
               "folder": Path(r[3]).name if r[3] else "", "rows": r[4], "hosts": r[5],
               "first": show_time(r[6], tz), "last": show_time(r[7], tz), "mtr_rows": r[8], "port_rows": r[9]}
              for r in rows]
    return {"tz": tz, "tz_label": na.tz_label(tz), "audits": audits}


def api_hosts(db, query, default_tz):
    conn = connect(db)
    try:
        audit = audit_of(conn, query.get("audit"))
        ports = " UNION SELECT target FROM PortAudit WHERE (:a IS NULL OR auditId = :a)" if "PortAudit" in tables(conn) else ""
        hosts = [r[0] for r in conn.execute(
            "SELECT host FROM RedeAudit WHERE (:a IS NULL OR auditId = :a) UNION "
            f"SELECT target FROM MtrAudit WHERE (:a IS NULL OR auditId = :a){ports} ORDER BY 1", {"a": audit})]
    finally:
        conn.close()
    return {"hosts": hosts}


def api_reports(db, query, default_tz):
    return {"reports": reports()}


def api_report(db, query, default_tz):
    name = query.get("name", "")
    if not REPORT_NAME.fullmatch(name) or not (na.SQL_DIR / f"{name}.sql").is_file():
        raise ApiError(HTTPStatus.NOT_FOUND, f"no report named {name!r}")
    text, desc, requires = na.read_report(na.SQL_DIR / f"{name}.sql")
    tz = tz_of(query, default_tz)
    params = {"audit": None, "host": query.get("host") or None, "spike_ms": None, "min_share": None}
    try:
        params["since"] = na.bound(query.get("since") or None, tz)
        params["until"] = na.bound(query.get("until") or None, tz, end=True)
    except ValueError as exc:
        raise ApiError(HTTPStatus.BAD_REQUEST, str(exc)) from None
    for key in NUMERIC_PARAMS:
        value = query.get(key, "")
        if value:
            if not NUMBER.fullmatch(value):
                raise ApiError(HTTPStatus.BAD_REQUEST, f"{key} must be a number")
            params[key] = float(value)
    missing = [r for r in requires if params.get(r) is None]
    if missing:
        raise ApiError(HTTPStatus.BAD_REQUEST, f"report {name} needs {missing[0]}")

    conn = connect(db)
    try:
        params["audit"] = audit_of(conn, query.get("audit"))
        cur = conn.execute(text, params)
        rows = cur.fetchmany(MAX_ROWS + 1)
        headers = [d[0] for d in cur.description]
    except sqlite3.OperationalError as exc:
        if "interrupted" in str(exc):
            raise ApiError(HTTPStatus.SERVICE_UNAVAILABLE,
                           f"the report took more than {QUERY_SECONDS} s; narrow it to one audit, host or period") from None
        if "no such table: PortAudit" in str(exc):
            raise ApiError(HTTPStatus.NOT_FOUND, "no port checks in this database yet: they start with the "
                                                 "first audit recorded with a ports.txt") from None
        raise ApiError(HTTPStatus.INTERNAL_SERVER_ERROR, f"{name}.sql: {exc}") from None
    except sqlite3.Error as exc:
        raise ApiError(HTTPStatus.INTERNAL_SERVER_ERROR, f"{name}.sql: {exc}") from None
    finally:
        conn.close()

    truncated = len(rows) > MAX_ROWS
    rows = rows[:MAX_ROWS]
    times = [h.endswith("_utc") for h in headers]
    columns = []
    for i, h in enumerate(headers):
        if times[i]:
            kind = "time"
        elif rows and all(isinstance(r[i], (int, float)) or r[i] is None for r in rows):
            kind = "number"
        else:
            kind = "text"
        columns.append({"name": h[:-4] if times[i] else h, "kind": kind})
    out_rows = [[show_time(v, tz) if t else v for v, t in zip(r, times)] for r in rows]
    return {"report": name, "description": desc, "tz": tz, "tz_label": na.tz_label(tz), "audit": params["audit"],
            "columns": columns, "rows": out_rows, "truncated": truncated, "max_rows": MAX_ROWS}


# ---------------------------------------------------------------- board

SEVERITY = {"none": 0, "ok": 1, "warn": 2, "down": 3}


def ping_state(loss):
    if loss is None:
        return "none"
    return "ok" if loss == 0 else "down" if loss >= 100 else "warn"


def port_state(result):
    return {"up": "ok", "error": "warn"}.get(result, "down")


def list_labels(control):
    """Labels written after the hosts in the current lists, by host and by port target."""
    if control is None:
        return {}, {}
    files = host_files(control[0])
    texts = {}
    for key in ("fping", "ports"):
        try:
            texts[key] = files[key].read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            texts[key] = ""
    hosts = {h: label for h, label in na.entries_in(texts["fping"])}
    ports = {}
    for token, label in na.entries_in(texts["ports"]):
        try:
            ports[na.port_target(*na.parse_port_target(token))] = label
        except ValueError:
            pass
    return hosts, ports


def board_target(samples, end, tz, minutes):
    """samples: [(time_utc, state, value, note)] oldest first. One cell per minute ending at end,
    the worst state of the minute; None where nothing was recorded."""
    cells = [None] * minutes
    for t, state, value, note in samples:
        age = (end - na.parse_datetime(t)).total_seconds()
        i = minutes - 1 - int(age // 60)
        if 0 <= i < minutes and (cells[i] is None or SEVERITY[state] > SEVERITY[cells[i][0]]):
            cells[i] = [state, value, show_time(t, tz), note]
    seen = [c for c in cells if c]
    last = samples[-1] if samples else None
    return {"state": last[1] if last else "none", "value": last[2] if last else None,
            "note": last[3] if last else "", "time": show_time(last[0], tz) if last else None,
            "up_pct": round(100 * sum(c[0] == "ok" for c in seen) / len(seen), 1) if seen else None,
            "cells": cells}


def api_board(db, query, default_tz, control=None):
    """The last BOARD_MINUTES of one audit (default the latest), per fping host and per port check."""
    tz = tz_of(query, default_tz)
    conn = connect(db)
    try:
        audit = audit_of(conn, query.get("audit") or "latest")
        has_ports = "PortAudit" in tables(conn)
        ends = [conn.execute("SELECT max(dateTime) FROM RedeAudit WHERE auditId = ?", (audit,)).fetchone()[0]]
        if has_ports:
            ends.append(conn.execute("SELECT max(dateTime) FROM PortAudit WHERE auditId = ?", (audit,)).fetchone()[0])
        end_text = max((e for e in ends if e), default=None)
        if end_text is None:
            return {"audit": audit, "tz_label": na.tz_label(tz), "minutes": BOARD_MINUTES, "end": None,
                    "live": False, "ping": [], "ports": []}
        end = na.parse_datetime(end_text)
        since = (end - dt.timedelta(minutes=BOARD_MINUTES)).strftime(na.UTC_FMT)
        ping_rows = conn.execute(
            "SELECT host, dateTime, loss_pct, avg_ms FROM RedeAudit WHERE auditId = ? AND dateTime > ? "
            "ORDER BY dateTime, id", (audit, since)).fetchall()
        port_rows = conn.execute(
            "SELECT target, dateTime, result, connect_ms, detail, probe FROM PortAudit "
            "WHERE auditId = ? AND dateTime > ? ORDER BY dateTime, id", (audit, since)).fetchall() if has_ports else []
    except sqlite3.Error as exc:
        raise ApiError(HTTPStatus.INTERNAL_SERVER_ERROR, f"cannot read the board: {exc}") from None
    finally:
        conn.close()

    host_labels, port_labels = list_labels(control)
    pings, ports, probes = {}, {}, {}
    for host, t, loss, avg in ping_rows:
        state = ping_state(loss)
        note = "" if loss is None else f"{loss:g}% loss"
        pings.setdefault(host, []).append((t, state, None if avg is None else round(avg, 2), note))
    for target, t, result, connect_ms, detail, probe in port_rows:
        note = result if not detail else f"{result}: {detail}"
        ports.setdefault(target, []).append((t, port_state(result), connect_ms if result == "up" else None, note))
        probes[target] = probe

    def ordered(found, labels):
        return [k for k in labels if k in found] + sorted(k for k in found if k not in labels)

    return {
        "audit": audit, "tz_label": na.tz_label(tz), "minutes": BOARD_MINUTES,
        "end": show_time(end_text, tz),
        "live": (na.now_utc() - end).total_seconds() <= LIVE_S,
        "ping": [{"id": h, "label": host_labels.get(h, ""), "probe": "ping",
                  **board_target(pings[h], end, tz, BOARD_MINUTES)} for h in ordered(pings, host_labels)],
        "ports": [{"id": t, "label": port_labels.get(t, ""), "probe": probes[t],
                   **board_target(ports[t], end, tz, BOARD_MINUTES)} for t in ordered(ports, port_labels)],
    }


ROUTES = {
    "/api/status": api_status,
    "/api/audits": api_audits,
    "/api/hosts": api_hosts,
    "/api/reports": api_reports,
    "/api/report": api_report,
}


# ---------------------------------------------------------------- monitor

def monitor_view(control, tz):
    """What the page shows about the supervised monitor; control is (home, run_dir) or None."""
    if control is None:
        return {"state": "offline", "want": "stop", "available": False}
    home, run_dir = control
    st = na.read_monitor_status(run_dir)
    return {"state": st["state"], "want": na.read_want(home), "available": st["state"] != "offline",
            "audit": st.get("audit"), "since": show_time(st.get("since_utc"), tz), "hosts": st.get("hosts"),
            "ports": st.get("ports", 0),
            "message": st.get("message") or ""}


def same_origin(headers):
    """Refuse requests that another site makes the browser send. The JSON content type the
    POST requires also makes a cross-site browser ask first, which this server never allows."""
    site = headers.get("Sec-Fetch-Site")
    if site and site != "same-origin":
        return False
    origin = headers.get("Origin")
    if not origin:
        return True
    # Names only: nginx forwards Host without the port ($host) while Origin keeps it.
    host = urllib.parse.urlsplit("//" + headers.get("Host", "")).hostname
    return urllib.parse.urlsplit(origin).hostname == host


# ---------------------------------------------------------------- host lists

hosts_lock = threading.Lock()


def host_files(home):
    """The lists the supervisor reads: NW_TARGETS and NW_MTR_TARGETS, as for netaudit, else in home."""
    return {key: Path(os.environ.get(env) or Path(home) / name).expanduser() for key, (name, env) in HOST_LISTS.items()}


def list_view(path):
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        text = ""
    except (OSError, UnicodeDecodeError) as exc:
        raise ApiError(HTTPStatus.INTERNAL_SERVER_ERROR, f"cannot read {path.name}: {exc}") from exc
    return {"file": path.name, "text": text, "hosts": len(na.hosts_in(text)),
            "version": hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]}


def hosts_view(control):
    if control is None:
        raise ApiError(HTTPStatus.NOT_FOUND, "no host lists here")
    return {**{key: list_view(path) for key, path in host_files(control[0]).items()}, "max_hosts": na.MAX_HOSTS}


def write_list(path, text):
    """Replace a list in one step, keeping its permissions (0640 for a new one)."""
    try:
        mode = stat.S_IMODE(path.stat().st_mode)
    except FileNotFoundError:
        mode = 0o640
    tmp = path.with_name(f".{path.name}.tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def save_hosts(control, body):
    """POST api/targets {"fping": text, "mtr": text, "base": {"fping": version, "mtr": version}}.
    base is the versions the page loaded: a list changed since then (by hand, or in another
    tab) is not overwritten."""
    texts, problems = {}, []
    for key in HOST_LISTS:
        text = body.get(key)
        if not isinstance(text, str):
            raise ApiError(HTTPStatus.BAD_REQUEST, f"{key} must be the text of the list")
        text = text.replace("\r\n", "\n").replace("\r", "\n")
        if text and not text.endswith("\n"):
            text += "\n"
        texts[key] = text
        problems += [{"list": key, "line": n, "message": msg}
                     for n, msg in na.check_hosts(text, required=key == "fping", ports=key == "ports")]
    base = body.get("base")
    if not isinstance(base, dict):
        raise ApiError(HTTPStatus.BAD_REQUEST, "base must hold the versions the page loaded")
    if problems:
        raise ApiError(HTTPStatus.BAD_REQUEST, "nothing saved: fix the marked lines", problems=problems)
    with hosts_lock:
        current = hosts_view(control)
        changed = [current[key]["file"] for key in HOST_LISTS if current[key]["version"] != base.get(key)]
        if changed:
            raise ApiError(HTTPStatus.CONFLICT, f"nothing saved: {' and '.join(changed)} changed since this page "
                                                "loaded it; reload the lists and edit again")
        try:
            for key, path in host_files(control[0]).items():
                if texts[key] != current[key]["text"]:
                    write_list(path, texts[key])
        except OSError as exc:
            raise ApiError(HTTPStatus.INTERNAL_SERVER_ERROR, f"cannot save: {exc}") from exc
        return hosts_view(control)


def ask_monitor(control, body, tz):
    """POST api/monitor {"action": "start" | "stop"}: only asks the supervisor."""
    action = body.get("action")
    if action not in ("start", "stop"):
        raise ApiError(HTTPStatus.BAD_REQUEST, "action must be start or stop")
    if not monitor_view(control, tz)["available"]:
        raise ApiError(HTTPStatus.CONFLICT, "the monitor service is not running on this machine")
    try:
        na.set_want(control[0], "run" if action == "start" else "stop")
    except OSError as exc:
        raise ApiError(HTTPStatus.INTERNAL_SERVER_ERROR, f"cannot ask the monitor: {exc}") from exc
    return HTTPStatus.ACCEPTED, monitor_view(control, tz)


# ---------------------------------------------------------------- http

def make_handler(db, web_dir, default_tz="br", quiet=False, control=None):
    web_root = Path(web_dir).resolve()

    class Handler(BaseHTTPRequestHandler):
        server_version = f"{PROG}/{na.VERSION}"

        def version_string(self):
            return self.server_version

        def log_message(self, fmt, *args):
            if not quiet:
                sys.stderr.write(f"{self.address_string()} - {fmt % args}\n")

        def common_headers(self, ctype, length):
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(length))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", CSP)

        def send_json(self, status, payload, head=False):
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.common_headers("application/json; charset=utf-8", len(body))
            self.end_headers()
            if not head:
                self.wfile.write(body)

        def do_GET(self, head=False):
            parts = urllib.parse.urlsplit(self.path)
            query = {k: v[-1].strip() for k, v in urllib.parse.parse_qs(parts.query).items()}
            local = {"/api/monitor": lambda: monitor_view(control, tz_of(query, default_tz)),
                     "/api/targets": lambda: hosts_view(control),
                     "/api/board": lambda: api_board(db, query, default_tz, control)}.get(parts.path)
            if local is not None:
                try:
                    return self.send_json(HTTPStatus.OK, local(), head)
                except ApiError as exc:
                    return self.send_json(exc.status, exc.payload(), head)
            route = ROUTES.get(parts.path)
            if route is None:
                if parts.path.startswith("/api/"):
                    return self.send_json(HTTPStatus.NOT_FOUND, {"error": "not found"}, head)
                return self.serve_static(parts.path, head)
            try:
                return self.send_json(HTTPStatus.OK, route(db, query, default_tz), head)
            except ApiError as exc:
                return self.send_json(exc.status, exc.payload(), head)

        def do_HEAD(self):
            self.do_GET(head=True)

        def refuse(self):
            self.send_response(HTTPStatus.METHOD_NOT_ALLOWED)
            self.send_header("Allow", "GET, HEAD")
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_PUT = do_PATCH = do_DELETE = refuse

        def do_POST(self):
            """The only requests that change anything: api/monitor asks the supervisor to start or
            stop, api/targets saves the host lists. The database stays read-only here."""
            posts = {"/api/monitor": (MAX_POST, lambda body: ask_monitor(control, body, default_tz)),
                     "/api/targets": (HOSTS_POST, lambda body: (HTTPStatus.OK, save_hosts(control, body)))}
            limit, action = posts.get(urllib.parse.urlsplit(self.path).path, (0, None))
            if action is None:
                return self.refuse()
            if not same_origin(self.headers):
                return self.send_json(HTTPStatus.FORBIDDEN, {"error": "cross-site request refused"})
            if not (self.headers.get("Content-Type") or "").startswith("application/json"):
                return self.send_json(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"error": "send application/json"})
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = -1
            if not 0 < length <= limit:
                return self.send_json(HTTPStatus.BAD_REQUEST, {"error": f"body must be 1 to {limit} bytes"})
            try:
                body = json.loads(self.rfile.read(length).decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                return self.send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid JSON"})
            if not isinstance(body, dict):
                return self.send_json(HTTPStatus.BAD_REQUEST, {"error": "send a JSON object"})
            if control is None:
                return self.send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            try:
                status, payload = action(body)
            except ApiError as exc:
                return self.send_json(exc.status, exc.payload())
            self.send_json(status, payload)

        def serve_static(self, path, head=False):
            path = urllib.parse.unquote(path)
            rel = "index.html" if path in ("", "/") else path.lstrip("/")
            target = (web_root / rel).resolve()
            if not target.is_relative_to(web_root) or not target.is_file():
                return self.send_json(HTTPStatus.NOT_FOUND, {"error": "not found"}, head)
            body = target.read_bytes()
            ctype = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
            if ctype.startswith("text/") or ctype == "application/json":
                ctype += "; charset=utf-8"
            self.send_response(HTTPStatus.OK)
            self.common_headers(ctype, len(body))
            self.end_headers()
            if not head:
                self.wfile.write(body)

    return Handler


def add_help(parser):
    parser.add_argument("-h", "--h", "--help", action="help", help="show this help and exit")


def build_parser():
    env = os.environ.get
    home = Path(env("NW_HOME", str(na.TOOL_DIR))).expanduser()
    p = argparse.ArgumentParser(prog=PROG, add_help=False, formatter_class=argparse.RawDescriptionHelpFormatter,
                                description="Serve a read-only web page of the audits and reports in a netaudit database.",
                                epilog="examples:\n"
                                       "  ./server.py --open                    the database in this folder\n"
                                       "  ./server.py --db data/DataAudit.db    another database\n\n"
                                       "environment: NW_WEB_HOST NW_WEB_PORT NW_DB NW_HOME NW_RUN_DIR NW_TZ\n"
                                       "  NW_TARGETS NW_MTR_TARGETS\n"
                                       "  (NW_HOME holds monitor.want and the host lists, NW_RUN_DIR the monitor's heartbeat;\n"
                                       "   without a running 'netaudit supervise' the page cannot start audits)\n\n"
                                       "exit status: 0 success, 1 error, 2 usage error, 130 interrupted")
    add_help(p)
    p.add_argument("-V", "--version", action="version", version=f"%(prog)s {na.VERSION}")
    p.add_argument("--host", default=env("NW_WEB_HOST", "127.0.0.1"),
                   help="address to listen on (env NW_WEB_HOST, default 127.0.0.1; 0.0.0.0 shares it on the LAN)")
    p.add_argument("-p", "--port", type=int, default=int(env("NW_WEB_PORT", str(DEFAULT_PORT))),
                   help=f"port (env NW_WEB_PORT, default {DEFAULT_PORT})")
    p.add_argument("-d", "--db", metavar="FILE", default=env("NW_DB", str(home / "DataAudit.db")),
                   help="SQLite database (env NW_DB, default: NW_HOME/DataAudit.db)")
    p.add_argument("-t", "--tz", choices=("utc", "br"), default=env("NW_TZ", "br"),
                   help="time zone the page starts in (env NW_TZ, default br)")
    p.add_argument("--open", action="store_true", help="open the page in the default browser")
    p.add_argument("-q", "--quiet", action="store_true", help="do not log requests")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.tz not in ("utc", "br"):
        die(f"NW_TZ must be utc or br, not {args.tz!r}", 2)
    db = Path(args.db).expanduser()
    home = Path(os.environ.get("NW_HOME", str(na.TOOL_DIR))).expanduser()
    control = (home, na.run_dir_of(home))
    try:
        server = ThreadingHTTPServer((args.host, args.port), make_handler(db, WEB_DIR, args.tz, args.quiet, control))
    except OSError as exc:
        die(f"cannot listen on {args.host}:{args.port}: {exc.strerror or exc}")
    server.daemon_threads = True
    port = server.server_address[1]
    wildcard = args.host in ("", "0.0.0.0", "::")
    host = "localhost" if wildcard or args.host == "127.0.0.1" else args.host
    url = f"http://{host}:{port}/"
    state = "" if db.is_file() else " [missing: the page says so until it exists]"
    print(f"{PROG} {na.VERSION}: {url}{' (all interfaces)' if wildcard else ''}  database: {db}{state}"
          f"{'  Ctrl-C to stop' if sys.stderr.isatty() else ''}", file=sys.stderr)
    if args.open:
        webbrowser.open(url)
    try:
        signal.signal(signal.SIGTERM, raise_terminated)
        sd_notify(f"READY=1\nSTATUS=listening on {args.host or '0.0.0.0'}:{port}, database {db}")
        server.serve_forever()
    except KeyboardInterrupt:
        print(file=sys.stderr)
        return 130
    except Terminated:
        return 0
    finally:
        sd_notify("STOPPING=1")
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
