# netaudit

One tool that replaces `netwatch.sh` (fping + mtr capture and summary),
`DataBaseAuditv1.py` (CSV to SQLite loader) and the five audit queries.
Python 3.10+, standard library only; `fping` and `mtr` must be installed
for `run`.

```sh
cp targets.example.txt targets.txt          # then edit it
cp mtr_targets.example.txt mtr_targets.txt  # optional

./netaudit.py run                 # monitor until Ctrl-C; creates a new audit and its folder
./netaudit.py audits              # list audits
./netaudit.py summary             # per-host and per-hop summary of the latest audit
./netaudit.py report              # list the SQL reports
./netaudit.py report availability -a latest
./netaudit.py import <fping.csv | netwatch folder>
./netaudit.py migrate             # convert an older database to UTC and the current schema
./netaudit.py snapshot /tmp/DataAudit.db   # consistent copy, safe while run is writing
./server.py --open                # web page of the audits and reports
./netaudit.py -h                  # also --h, --help; every command has its own -h
```

## Layout

Everything lives in the *home* folder, which is the folder of `netaudit.py`
unless `--home DIR` or `NW_HOME` says otherwise:

```
netaudit/
  netaudit.py
  server.py                          web viewer (see "Web viewer")
  web/                               its page, in the SPRAWL design system
  deploy/                            systemd unit and installer for the Pi hub
  sql/*.sql                          reports (always next to the script)
  targets.txt, mtr_targets.txt       your hosts (git-ignored)
  DataAudit.db                       database (git-ignored)
  audits/                            git-ignored
    20261006T125713Z_audit3/         one folder per audit: <UTC start>_audit<id>
      meta.txt fping.csv fping_raw.log mtr_<target>.csv mtr_errors.log targets.txt
```

`Audits.folder` stores the folder path relative to the database. `import`
also creates a folder: `fping.csv` is rewritten with UTC timestamps, mtr
files are copied unchanged (their timestamps are Unix epoch), and the
source's `meta.txt` is kept as `source_meta.txt`.

## Command-line conventions

- `-h`, `--h`, `--help` on every command; `-V`, `--version`.
- Options can go before or after the command (`netaudit -t utc audits` and
  `netaudit audits -t utc` are the same).
- Errors go to stderr as `netaudit: error: ...`.
- Exit status: 0 success, 1 error, 2 usage error, 130 interrupted.
- `--format csv` on `report` and `audits` for spreadsheets; output into a
  pipe (`| head`) ends quietly.
- Environment: `NW_HOME NW_DB NW_TZ NW_TARGETS NW_MTR_TARGETS NW_BR_ZONE
  NW_FPING_PERIOD NW_FPING_REPORT NW_MTR_EVERY NW_MTR_COUNT`.

## Datetimes

| where                     | format                                              |
|---------------------------|-----------------------------------------------------|
| database, CSV, raw log, folder names | UTC, `2026-10-02T17:25:38Z` (`20261002T172538Z` in names) |
| output with `--tz utc`    | UTC, `2026-10-02T17:25:38Z`                         |
| output with `--tz br`     | America/Sao_Paulo, `02/10/2026 14:25:38`            |
| `RedeAuditBR`, `MtrAuditBR` views | column `dataHoraBR` (fixed UTC-3)           |

Accepted input (`import`, `migrate`, `--since`, `--until`): ISO 8601 with
or without an offset, `dd/mm/aaaa [HH:MM[:SS]]`, and Unix epoch seconds.
Input without an offset is read in the `--tz` zone (`import` and `migrate`
always use America/Sao_Paulo). `--until` is exclusive, except that a bare
date includes the whole day.

A database whose datetimes are not all UTC is refused until `migrate` has
run. `migrate` writes a backup (`DataAudit.db.bak-<UTC stamp>`) first, works
in one transaction and can be run again safely.

## Reports

`report <name>` runs `sql/<name>.sql` read-only, with the parameters
`:audit :host :since :until` (NULL when not given) and any
`--param NAME=VALUE`. Columns named `*_utc` are shown in the `--tz` zone.
`report path/to/file.sql` runs your own query the same way, and
`--show-sql` prints a report's query. Unset SQL parameters are NULL, so
the files should also run in the `sqlite3` shell (`latency` needs `sqrt`,
built into the shell since SQLite 3.35; not tested here).

| report | replaces | what changed and why |
|---|---|---|
| `audit_compare` | AuditCompare.sql | `pings` counted rows (one per host per minute); now `host_minutes` and `pings_sent`. Adds packet-weighted loss and latency, the period covered and fully-down minutes. |
| `availability` | availability.sql | The old `availability_pct` was the share of minutes with **zero** loss, so one lost ping marked a whole minute unavailable. Now there are three measures: `up_minutes_pct` (not at 100% loss), `clean_minutes_pct` (the old figure) and `delivery_pct` (packets received / sent). Also outage count and longest outage. |
| `packet_loss` | pcktLossAudit.sql | Adds packet-weighted `packet_loss_pct` and splits lossy minutes into partial loss and fully down. Hosts without loss are no longer hidden by `HAVING`. |
| `latency` | latencyAudit.sql | `AVG(avg_ms)` was a mean of minute means; `mean_ms` now weights each minute by packets received. `spread` (max − min) was ≈ 1000 ms for every host because one bad ping decides it; replaced with p50/p95/p99 of minute averages, their standard deviation, and a count of minutes over `:spike_ms`. |
| `host_timeline` | perHostAudit.sql | The host is a parameter (`--host`) instead of being written into the query. |
| `outages` | new | Each run of consecutive 100%-loss minutes, per host (the same as `summary`, in SQL). |
| `correlated_events` | new | Minutes where at least `:min_share`% of hosts had loss or a spike at the same time. When most hosts, including the LAN ones, are hit in the same minute, the cause is probably near the monitoring machine (its Wi-Fi, its load) rather than at the hosts. |
| `mtr_hops` | new | Per target and hop over all mtr rounds. |

Limits worth knowing: fping reports only min/avg/max per interval, so the
percentiles describe **minute averages**, not single pings, and `sd_ms` is
not RFC 3550 jitter. `loss_pct` from fping is rounded to whole percent;
the packet-weighted figures use `sent`/`recv` and are exact.

## Web viewer

`server.py` serves a page of the audits and reports, in the SPRAWL design
system shared with the Pi hub and portmap, and, where the supervised monitor
runs (the Pi), Start and Stop buttons for audits and an editor for the host
lists. Standard library only.

```sh
./server.py --open                         # the database in this folder, http://localhost:8766/
./server.py --db ~/netaudit/Audit/DataAudit.db
```

The page lists the audits, runs any report in `sql/` with the same parameters
as `report` (audit, host, since/until, `spike_ms`, `min_share`), switches
between Brazil time and UTC, and downloads the result as CSV. The address
keeps the report and its parameters (`#name=outages&audit=latest`), so a view
can be bookmarked. Loss columns carry a signal and a glyph: `◆` partial loss
or an outage count, `✕` total loss.

What it will not do, by design: write to the database (each request opens a
read-only connection), run SQL sent by the page (only the files in `sql/`, with
bound parameters), run longer than 15 s or return more than 5000 rows per
report, or start anything itself. It writes two kinds of files only: the
monitor's wish (`monitor.want`) and the host lists. There is no login; keep it
on the LAN.

### Starting and stopping audits from the page

The page never runs fping. The **Monitor** panel shows what the supervisor
(`netaudit supervise`, the `netaudit-monitor` service) is doing and asks it to
change:

```
page  --POST api/monitor-->  server.py  --writes "run"/"stop"-->  data/monitor.want
                                                                        |
page  <--GET api/monitor--   server.py  <--reads heartbeat--   /run/netaudit/monitor.json
                                                                        ^
                                        supervisor (every 2 s): reads the wish,
                                        starts or SIGTERMs "netaudit run", writes the heartbeat
```

- **Start** opens a new audit with the hosts in `data/targets.txt`; the table
  marks it `REC`. **Stop** asks for confirmation and ends it cleanly; what was
  recorded stays. The wish survives reboots: a Pi that was recording starts a
  new audit when it comes back.
- An audit that ends by itself (fping exits, for example) is retried after
  30 s, in a new audit; the panel shows why meanwhile. Missing hosts or a
  missing fping are shown instead of starting.
- Without a supervisor (the page run on a laptop, or the service stopped), the
  heartbeat is missing or older than 10 s and the panel says so, with no
  buttons; the server refuses the request too.
- The same from a shell on the Pi:
  `NW_HOME=~/netaudit/data NW_RUN_DIR=/run/netaudit ~/netaudit/netaudit.py monitor start`
  (`stop`, `status`).

### Editing the host lists from the page

The **Hosts** panel shows `targets.txt` (fping) and `mtr_targets.txt` (mtr)
from `NW_HOME` (`data/` on the Pi) as text, in the same format as by hand: one
host per line, an optional label after it, `#` for comments. **Save** sends
both lists (`POST api/targets`) and the server writes them only if every line
passes:

- the host is an IP address (v4 or v6) or a DNS name (letters, digits, `-`
  and dots, no label starting or ending with `-`). The hosts become arguments
  of fping and mtr, so this is what keeps `-f /etc/shadow` or `--help` from
  ever reaching them as options. fping and mtr are run without a shell, so
  `;` or `$(...)` were never commands, but they are refused as hosts too;
- no host twice, no control characters, at most 64 hosts and 16 KiB per list;
- `targets.txt` keeps at least one host (`mtr_targets.txt` may be empty).

Otherwise nothing is saved and the panel lists the lines to fix. Each list is
replaced in one step (`os.replace`), keeping its permissions. If a list
changed after the page loaded it (edited over SSH, or saved from another
tab), the save is refused instead of overwriting it; **Reload** loads what is
on disk. The supervisor checks the same rules before starting an audit, so a
bad line typed by hand is reported in the Monitor panel instead of reaching
fping.

A running audit keeps the hosts it started with (it copied them into its
folder); the panel says so. Stop and Start to use the new lists.

Requests from other sites are refused: the POST must be JSON (which makes a
browser ask first, and the server never agrees), and `Origin` and
`Sec-Fetch-Site` must name this host. Not covered, because there is no login:
anyone on the LAN can start or stop an audit or change the host lists
(and so make the Pi ping up to 64 hosts of their choice), and a DNS-rebinding page, which
makes the browser believe the Pi is its own site, is not detected. These are
the same limits as portmap's editing.

### On the Pi hub

The Pi publishes the page at `http://<pi>/netaudit/` through the hub's nginx;
the `location` block and the hub card live in the portmap repository
(`deploy/nginx/hub.conf`, `hub/projects.json`). Two services, both from
`deploy/`, share the folder `data/` of the checkout:

| service | what | privileges |
|---|---|---|
| `netaudit-monitor` | `netaudit supervise`: starts and stops `netaudit run` (fping + mtr into `data/DataAudit.db` and `data/audits/`) as `data/monitor.want` says | only `CAP_NET_RAW` (raw ICMP), listens on nothing |
| `netaudit` | the page on 127.0.0.1:8766; writes only `data/monitor.want` and the host lists | none; reachable only from the Pi (nginx) |

Both run as the owner of the checkout, with the system read-only except
`data/`. Splitting them keeps the page, which has no login, away from the one
privilege the monitor needs.

```sh
sudo apt install fping mtr-tiny
cd ~ && git clone https://github.com/ur-bee-loved/netaudit.git
sudo ~/netaudit/deploy/install.sh --monitor
```

The first time, the installer copies the example host lists into
`data/targets.txt` and `data/mtr_targets.txt` and prints the Pi's gateway.
Nothing is recorded until you press **Start** on the page, so edit the lists
first, in the Hosts panel or by hand.

- Hosts are read when an audit starts: after editing them, Stop and Start.
- `sudo systemctl stop netaudit-monitor` ends a running audit cleanly too,
  and the page then says the monitor is not running.
- After a `git pull`, run the installer again (without options it also updates
  the monitor once installed). Updating from the version without the
  supervisor keeps a running audit going, in a new audit.
- Log: `journalctl -u netaudit-monitor -f`; the audit folder keeps
  `fping_raw.log` and `mtr_errors.log` as before.

#### Bringing the laptop's audits along (optional, once)

Stop the audit and the service first, so nothing writes into the file being replaced:

```sh
# on the laptop
netaudit snapshot /tmp/DataAudit.db
rsync -t /tmp/DataAudit.db <user>@<pi>:netaudit/data/DataAudit.db
```
```sh
# on the Pi, before and after the copy
sudo systemctl stop netaudit-monitor
sudo systemctl start netaudit-monitor
```

`snapshot` uses SQLite's backup API, so the copy is consistent even while
`run` is writing on the laptop; copying the live file with `cp` or `scp` can
catch it half written. The old audits keep their ids, and the Pi's next audit
continues the numbering.

## Tests

```sh
python3 -m pytest tests
node --test web/tests/*.test.mjs
```
