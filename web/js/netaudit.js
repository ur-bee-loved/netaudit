// netaudit viewer. Every request is relative ("api/..."), so the page works at
// / and under a prefix such as /netaudit/ behind the hub's nginx. The server
// only runs the reports in sql/; this page chooses one and its parameters.
// Start and stop only ask the monitor's supervisor (api/monitor); it decides.
// The host lists (api/targets) are checked again by the server before it saves.

const $ = (id) => document.getElementById(id);
const pad = (n) => String(n).padStart(2, '0');
const TZ_KEY = 'netaudit.tz';
const USAGE_KEY = 'netaudit.usage';

const ui = {
  tz: 'br',
  reports: [],
  audits: [],
  last: null,
  seq: 0,
  monitor: null,
  monitorTimer: 0,
  busy: false,
  hosts: null,
  busyHosts: false,
  board: null,
  focus: '',
  portmap: null,
  help: null,
};

const LISTS = ['fping', 'mtr', 'ports'];

// Board states: the CSS state each one wears, and its word for a ping host.
// A port's word is how its check ended (refused, timeout...).
const STATUS = {
  ok: { css: 'ok', word: 'UP' },
  warn: { css: 'warn', word: 'LOSS' },
  down: { css: 'error', word: 'DOWN' },
  none: { css: 'idle', word: 'NO DATA' },
};

// Monitor states and how each one is shown; "stopping" and the second
// "starting" are what the page shows between a click and the supervisor's answer.
const MONITOR = {
  recording: { state: 'ok', word: 'RECORDING' },
  starting: { state: 'running', word: 'STARTING' },
  stopping: { state: 'running', word: 'STOPPING' },
  stopped: { state: 'idle', word: 'STOPPED' },
  error: { state: 'error', word: 'ERROR' },
  offline: { state: 'empty', word: 'NOT ON THIS MACHINE' },
};

export function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (key === 'class') { if (value) node.className = value; }
    else if (key === 'dataset') Object.assign(node.dataset, value);
    else if (value != null && value !== false) node.setAttribute(key, value === true ? '' : value);
  }
  node.append(...children.filter((c) => c != null));
  return node;
}

async function api(path, params = {}) {
  const query = new URLSearchParams(Object.entries(params).filter(([, v]) => v != null && v !== ''));
  const res = await fetch(`api/${path}${query.size ? `?${query}` : ''}`, { cache: 'no-store', signal: AbortSignal.timeout(30000) });
  let body;
  try {
    body = await res.json();
  } catch {
    throw new Error(`HTTP ${res.status}`);
  }
  if (!res.ok) throw Object.assign(new Error(body.error || `HTTP ${res.status}`), { status: res.status, body });
  return body;
}

async function post(path, payload) {
  const res = await fetch(`api/${path}`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload),
    cache: 'no-store', signal: AbortSignal.timeout(10000),
  });
  let body;
  try {
    body = await res.json();
  } catch {
    throw new Error(`HTTP ${res.status}`);
  }
  if (!res.ok) throw Object.assign(new Error(body.error || `HTTP ${res.status}`), { status: res.status, body });
  return body;
}

function setState(node, state, word) {
  node.dataset.state = state;
  node.textContent = word;
}

function fault(message) {
  const box = $('fault');
  box.textContent = message || '';
  box.hidden = !message;
}

function readout(label, value) {
  return el('div', { class: 'readout' },
    el('span', { class: 'readout__value' }, value), el('span', { class: 'readout__label' }, label));
}

// Loss and outage columns get a signal and a glyph; everything else stays neutral.
export function signalOf(column, value) {
  if (value == null || value === '') return null;
  if (column.name === 'still_down_at_end') return value ? 'down' : null;
  if (column.name === 'result') return value === 'up' ? null : value === 'error' ? 'warn' : 'down';
  if (column.kind !== 'number') return null;
  if (column.name === 'up_pct') return value <= 0 ? 'down' : value < 100 ? 'warn' : null;
  if (['errors', 'refused', 'timeouts', 'unreachable'].includes(column.name)) return value > 0 ? 'warn' : null;
  if (column.name.endsWith('loss_pct')) return value >= 100 ? 'down' : value > 0 ? 'warn' : null;
  if (column.name === 'down_minutes' || column.name === 'outages') return value > 0 ? 'warn' : null;
  return null;
}

function cell(column, value) {
  const cls = [column.kind === 'number' ? 'num' : '', column.kind === 'time' ? 'time' : '', value == null || value === '' ? 'dim' : '']
    .filter(Boolean).join(' ');
  const places = ['host', 'target'].includes(column.name) && value ? placesOf(hostOf(String(value))) : [];
  return el('td', { class: cls || null, 'data-signal': signalOf(column, value) }, value == null || value === '' ? '—' : String(value),
    places.length ? el('span', { class: 'where' }, places.map((p) => p.what || p.where).join(' + ')) : null);
}

function table(columns, rows, report) {
  return el('table', { class: 'data' },
    el('thead', {}, el('tr', {}, ...columns.map((c) => el('th', {
      scope: 'col', class: c.kind === 'number' ? 'num' : null, title: columnHelp(ui.help, report, c.name) || null,
    }, c.name)))),
    el('tbody', {}, ...rows.map((r) => el('tr', {}, ...r.map((v, i) => cell(columns[i], v))))));
}

function empty(text) {
  return el('p', { class: 'empty' }, text);
}

// ---------------------------------------------------------------- status

async function loadStatus() {
  const status = await api('status', { tz: ui.tz });
  const foot = $('foot');
  const db = el('span', { class: 'state' });
  setState(db, status.database === 'ok' ? 'ok' : 'error', status.database === 'ok' ? 'DATABASE' : 'NO DATABASE');
  foot.replaceChildren(
    el('span', {}, `netaudit v${status.version}`), db,
    el('span', {}, `times in ${status.tz_labels[ui.tz]}`),
    el('span', {}, `host ${location.host}`));
  if (status.database !== 'ok') {
    $('readouts').replaceChildren(readout('Audits', '--'), readout('Hosts', '--'));
    fault(status.error);
    return false;
  }
  $('readouts').replaceChildren(
    readout('Audits', pad(status.audits)),
    readout('Hosts', pad(status.hosts)),
    ...(status.ports ? [readout('Ports', pad(status.ports))] : []),
    readout('Last sample', status.last_sample || '--'));
  return true;
}

// ---------------------------------------------------------------- audits

function renderAudits() {
  const box = $('audits');
  const current = $('f-audit').value;
  const latest = ui.audits[0]?.id;
  $('audits-meta').textContent = `${ui.audits.length} audits // times in ${ui.tzLabel}`;
  if (!ui.audits.length) {
    box.replaceChildren(empty('No audits in this database yet.'));
    return;
  }
  const columns = [
    { name: 'id', kind: 'number' }, { name: 'created', kind: 'time' }, { name: 'first', kind: 'time' },
    { name: 'last', kind: 'time' }, { name: 'rows', kind: 'number' }, { name: 'hosts', kind: 'number' },
    { name: 'mtr rows', kind: 'number' }, { name: 'port rows', kind: 'number' }, { name: 'folder', kind: 'text' },
    { name: 'source', kind: 'text' },
  ];
  const rows = ui.audits.map((a) => {
    const selected = current === String(a.id) || (current === 'latest' && a.id === latest);
    const pick = el('button', { class: 'pick', type: 'button', 'aria-label': `Use audit ${a.id} in the report` }, `#${a.id}`);
    pick.addEventListener('click', () => {
      $('f-audit').value = String(a.id);
      onAuditChange();
      runReport();
    });
    const live = ui.monitor?.state === 'recording' && ui.monitor.audit === a.id;
    return el('tr', { 'aria-current': selected ? 'true' : null },
      el('td', { class: 'num' }, pick, live ? el('span', { class: 'rec', title: 'recording now' }, 'REC') : null),
      ...[a.created, a.first, a.last, a.rows, a.hosts, a.mtr_rows, a.port_rows, a.folder, a.source].map((v, i) => cell(columns[i + 1], v)));
  });
  box.replaceChildren(el('table', { class: 'data' },
    el('thead', {}, el('tr', {}, ...columns.map((c) => el('th', { scope: 'col', class: c.kind === 'number' ? 'num' : null }, c.name)))),
    el('tbody', {}, ...rows)));
}

function fillAuditSelect(wanted) {
  const select = $('f-audit');
  select.replaceChildren(
    el('option', { value: 'latest' }, 'Latest'),
    el('option', { value: 'all' }, 'All audits'),
    ...ui.audits.map((a) => el('option', { value: String(a.id) }, `#${a.id}  ${a.created}`)));
  select.value = [...select.options].some((o) => o.value === wanted) ? wanted : 'latest';
}

async function loadAudits() {
  const data = await api('audits', { tz: ui.tz });
  ui.audits = data.audits;
  ui.tzLabel = data.tz_label;
  fillAuditSelect($('f-audit').value || 'latest');
  renderAudits();
}

async function loadHosts() {
  try {
    const data = await api('hosts', { audit: $('f-audit').value });
    $('host-list').replaceChildren(...data.hosts.map((h) => {
      const places = placesOf(h);
      return el('option', { value: h, label: places.length ? places.map(placeText).join(' + ') : null });
    }));
  } catch {
    $('host-list').replaceChildren();
  }
}

function onAuditChange() {
  renderAudits();
  loadHosts();
}

// ---------------------------------------------------------------- reports

function currentReport() {
  return ui.reports.find((r) => r.name === $('f-report').value);
}

function onReportChange() {
  const report = currentReport();
  $('report-desc').textContent = report && !ui.help ? report.description : '';
  renderUsage();
  const name = report?.name ?? '';
  $('w-spike').hidden = !['latency', 'correlated_events'].includes(name);
  $('w-share').hidden = name !== 'correlated_events';
  const host = $('f-host');
  host.required = Boolean(report?.requires.includes('host'));
  host.placeholder = host.required ? 'required' : name === 'mtr_hops' ? 'every target' : 'every host';
}

function formParams() {
  const params = { name: $('f-report').value, audit: $('f-audit').value, tz: ui.tz };
  for (const [key, id] of [['host', 'f-host'], ['since', 'f-since'], ['until', 'f-until']]) params[key] = $(id).value.trim();
  if (!$('w-spike').hidden) params.spike_ms = $('f-spike').value.trim();
  if (!$('w-share').hidden) params.min_share = $('f-share').value.trim();
  return params;
}

function saveHash(params) {
  const keep = Object.entries(params).filter(([k, v]) => v && k !== 'tz');
  if (ui.focus) keep.unshift(['focus', ui.focus]);
  history.replaceState(null, '', `#${new URLSearchParams(keep)}`);
}

function readHash() {
  const params = new URLSearchParams(location.hash.slice(1));
  ui.focus = focusOf(location.hash);
  if (ui.focus) {
    if (!params.get('name') && ui.reports.some((r) => r.name === 'host_timeline')) $('f-report').value = 'host_timeline';
    if (!params.has('host')) $('f-host').value = ui.focus;
  }
  if (params.get('name') && ui.reports.some((r) => r.name === params.get('name'))) $('f-report').value = params.get('name');
  if (params.get('audit')) fillAuditSelect(params.get('audit'));
  for (const [key, id] of [['host', 'f-host'], ['since', 'f-since'], ['until', 'f-until'], ['spike_ms', 'f-spike'], ['min_share', 'f-share']]) {
    if (params.has(key)) $(id).value = params.get(key);
  }
}

function setPlaceholders() {
  const utc = ui.tz === 'utc';
  $('f-since').placeholder = utc ? 'YYYY-MM-DD HH:MM' : 'dd/mm/aaaa HH:MM';
  $('f-until').placeholder = utc ? 'YYYY-MM-DD' : 'dd/mm/aaaa';
}

async function runReport() {
  const state = $('report-state');
  const seq = ++ui.seq;
  const params = formParams();
  if ($('f-host').required && !params.host) {
    $('f-host').setAttribute('aria-invalid', 'true');
    $('f-host').focus();
    setState(state, 'error', 'NEEDS A HOST');
    return;
  }
  $('f-host').removeAttribute('aria-invalid');
  saveHash(params);
  setState(state, 'running', 'RUNNING');
  $('result').setAttribute('aria-busy', 'true');
  $('csv').disabled = true;
  try {
    const data = await api('report', params);
    if (seq !== ui.seq) return;
    ui.last = data;
    const meta = [
      el('span', {}, `${data.rows.length} rows`),
      el('span', {}, data.audit ? `audit #${data.audit}` : 'all audits'),
      el('span', {}, `times in ${data.tz_label}`),
    ];
    if (data.truncated) meta.push(el('span', { class: 'warn' }, `first ${data.max_rows} rows only; narrow it down`));
    $('result-meta').replaceChildren(...meta);
    $('result').replaceChildren(data.rows.length ? table(data.columns, data.rows, data.report) : empty('No rows for these parameters.'));
    renderChart(data);
    setState(state, data.rows.length ? 'ok' : 'empty', data.rows.length ? 'DONE' : 'NO ROWS');
    $('csv').disabled = !data.rows.length;
    fault('');
  } catch (err) {
    if (seq !== ui.seq) return;
    ui.last = null;
    $('result-meta').replaceChildren();
    $('result').replaceChildren();
    renderChart(null);
    setState(state, 'error', 'FAILED');
    fault(err.message);
  } finally {
    if (seq === ui.seq) $('result').removeAttribute('aria-busy');
  }
}

export function toCsv(data) {
  const quote = (v) => {
    const s = v == null ? '' : String(v);
    return /[",\n\r]/.test(s) ? `"${s.replaceAll('"', '""')}"` : s;
  };
  const suffix = data.tz === 'utc' ? '_utc' : '_br';
  const head = data.columns.map((c) => (c.kind === 'time' ? c.name + suffix : c.name));
  return [head, ...data.rows].map((r) => r.map(quote).join(',')).join('\r\n') + '\r\n';
}

function downloadCsv() {
  if (!ui.last) return;
  const blob = new Blob([toCsv(ui.last)], { type: 'text/csv;charset=utf-8' });
  const link = el('a', { href: URL.createObjectURL(blob), download: `netaudit-${ui.last.report}-${ui.last.tz}.csv` });
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

// ---------------------------------------------------------------- monitor

export function monitorShown(m) {
  if (m.want === 'stop' && m.state === 'recording') return 'stopping';
  if (m.want === 'run' && m.state === 'stopped') return 'starting';
  return MONITOR[m.state] ? m.state : 'offline';
}

function renderMonitor(m) {
  ui.monitor = m;
  const shown = monitorShown(m);
  setState($('monitor-state'), MONITOR[shown].state, MONITOR[shown].word);
  const lines = {
    recording: () => ['Audit ', el('strong', {}, `#${m.audit}`), ` recording since ${m.since} // ${m.hosts} hosts`
      + (m.ports ? `, ${m.ports} port checks` : '')],
    starting: () => [m.audit ? `Opening audit #${m.audit}...` : 'Opening a new audit...'],
    stopping: () => [`Ending audit #${m.audit}; it keeps everything recorded so far...`],
    stopped: () => [`No audit running. Start opens a new audit with the ${m.hosts ?? 0} hosts in targets.txt.`],
    error: () => [el('span', { class: 'fault' }, m.message || 'The monitor reports an error.')],
    offline: () => ['The monitor service is not running on this machine, so audits cannot be started from here.'],
  };
  $('monitor-line').replaceChildren(...lines[shown]());
  $('monitor-actions').hidden = !m.available;
  $('mon-start').disabled = ui.busy || m.want === 'run';
  $('mon-stop').disabled = ui.busy || m.want !== 'run';
  if (ui.hosts) renderHostsState();
}

async function refreshData() {
  try {
    if (await loadStatus()) {
      await loadAudits();
      loadHosts();
      loadBoard();
      fault('');
    }
  } catch {
    // The next poll tries again.
  }
}

async function pollMonitor() {
  clearTimeout(ui.monitorTimer);
  let next = 10000;
  try {
    const before = ui.monitor;
    const m = await api('monitor', { tz: ui.tz });
    renderMonitor(m);
    if (monitorShown(m) === 'starting' || monitorShown(m) === 'stopping') next = 2000;
    if (before && (before.state !== m.state || before.audit !== m.audit)) await refreshData();
  } catch {
    renderMonitor({ state: 'offline', want: 'stop', available: false });
  }
  ui.monitorTimer = setTimeout(pollMonitor, document.hidden ? 30000 : next);
}

async function askMonitor(action) {
  if (action === 'stop' && !window.confirm(`Stop audit #${ui.monitor?.audit ?? ''}? What it recorded stays; Start opens a new audit.`)) return;
  ui.busy = true;
  renderMonitor(ui.monitor);
  try {
    renderMonitor(await post('monitor', { action }));
    fault('');
  } catch (err) {
    fault(`Monitor: ${err.message}`);
  } finally {
    ui.busy = false;
    renderMonitor(ui.monitor);
    pollMonitor();
  }
}

// ---------------------------------------------------------------- tooltip

function showTip(anchor, x, rows) {
  const tip = $('tip');
  tip.replaceChildren(...rows);
  tip.hidden = false;
  const box = anchor.getBoundingClientRect();
  const left = Math.min(Math.max(x - tip.offsetWidth / 2, 8), window.innerWidth - tip.offsetWidth - 8);
  const above = box.top - tip.offsetHeight - 10;
  tip.style.left = `${left}px`;
  tip.style.top = `${above > 8 ? above : box.bottom + 10}px`;
}

function hideTip() {
  $('tip').hidden = true;
}

const fmtMs = (v) => (v == null ? '—' : `${v < 10 ? v.toFixed(2) : v.toFixed(1)} ms`);

function tipRows(value, state, word, time, note) {
  return [
    el('strong', { class: 'tip__value' }, value),
    el('span', { class: 'state', 'data-state': STATUS[state].css }, word),
    el('span', { class: 'tip__time' }, time),
    note ? el('span', { class: 'tip__note' }, note) : null,
  ];
}

// Pointer or arrow keys pick one of n marks laid out left to right in node;
// show(i) draws the pick and returns what the tooltip says.
function scrubber(node, n, show) {
  let current = -1;
  const pick = (i, x) => {
    current = Math.max(0, Math.min(n - 1, i));
    const rows = show(current);
    if (!rows) return hideTip();
    const box = node.getBoundingClientRect();
    return showTip(node, x ?? box.left + ((current + 0.5) / n) * box.width, rows);
  };
  const off = () => {
    current = -1;
    show(-1);
    hideTip();
  };
  node.addEventListener('pointermove', (event) => {
    const box = node.getBoundingClientRect();
    pick(Math.floor(((event.clientX - box.left) / box.width) * n), event.clientX);
  });
  node.addEventListener('pointerleave', off);
  node.addEventListener('blur', off);
  node.addEventListener('keydown', (event) => {
    const step = { ArrowLeft: -1, ArrowRight: 1, Home: -n, End: n }[event.key];
    if (event.key === 'Escape') return off();
    if (step == null) return;
    event.preventDefault();
    pick(current < 0 ? n - 1 : current + step);
  });
}

// ---------------------------------------------------------------- board

export function wordOf(target, state) {
  if (target.probe === 'ping' || state === 'ok' || state === 'none') return STATUS[state].word;
  return (target.note || '').split(':')[0].toUpperCase() || STATUS[state].word;
}

export function stripSummary(cells) {
  const count = (s) => cells.filter((c) => c && c[0] === s).length;
  const none = cells.filter((c) => !c).length;
  return `${count('ok')} up, ${count('warn')} with loss or errors, ${count('down')} down, ${none} without data`;
}

// Points of a sparkline over n slots of width w and height h; null values break the line.
export function sparkPath(values, w, h, pad = 3) {
  const seen = values.filter((v) => v != null);
  if (!seen.length) return '';
  const lo = Math.min(...seen);
  const hi = Math.max(...seen);
  const y = (v) => (hi === lo ? h / 2 : pad + (1 - (v - lo) / (hi - lo)) * (h - 2 * pad));
  let d = '';
  let pen = false;
  values.forEach((v, i) => {
    if (v == null) {
      pen = false;
      return;
    }
    d += `${pen ? 'L' : 'M'}${(((i + 0.5) / values.length) * w).toFixed(1)} ${y(v).toFixed(1)}`;
    pen = true;
  });
  return d;
}

const SVG = 'http://www.w3.org/2000/svg';

function svg(tag, attrs = {}) {
  const node = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  return node;
}

function drawSpark(holder) {
  const values = holder.cells.map((c) => (c ? c[1] : null));
  const w = holder.clientWidth;
  const h = 28;
  if (!w) return;
  const box = svg('svg', { width: w, height: h, viewBox: `0 0 ${w} ${h}`, 'aria-hidden': 'true', focusable: 'false' });
  const d = sparkPath(values, w, h);
  if (d) {
    box.append(svg('path', { d, class: 'spark__line' }));
    const last = d.match(/[ML]([\d.]+) ([\d.]+)$/);
    if (last) box.append(svg('circle', { cx: last[1], cy: last[2], r: 3, class: 'spark__dot' }));
  }
  holder.replaceChildren(box);
}

function tile(target, board) {
  const state = target.state in STATUS ? target.state : 'none';
  const cells = target.cells.map((c) => (c && c[0] in STATUS ? c : null));
  const marks = cells.map((c) => el('span', { class: 'cell', 'data-s': c ? c[0] : 'none' }));
  const strip = el('div', {
    class: 'strip', tabindex: '0', role: 'img',
    'aria-label': `${target.label || target.id}, last ${board.minutes} minutes: ${stripSummary(cells)}`,
  }, ...marks);
  scrubber(strip, cells.length, (i) => {
    marks.forEach((m, j) => m.classList.toggle('is-hot', j === i));
    if (i < 0) return null;
    const c = cells[i];
    if (!c) return tipRows('—', 'none', 'NO DATA', `${board.minutes - i} min ago`, '');
    return tipRows(fmtMs(c[1]), c[0], wordOf({ ...target, note: c[3] }, c[0]), c[2], c[3]);
  });
  const spark = el('div', { class: 'spark' });
  spark.cells = cells;
  const places = placesOf(hostOf(target.id));
  return el('article', { class: 'tile', 'data-state': STATUS[state].css },
    el('div', { class: 'tile__head' },
      el('span', { class: 'state', 'data-state': STATUS[state].css }, wordOf(target, state)),
      el('span', { class: 'tile__value' }, fmtMs(target.value))),
    el('h4', { class: 'tile__name' }, target.label || target.id),
    el('p', { class: 'tile__id' }, target.label ? `${target.id} // ${target.probe}` : target.probe),
    places.length ? el('p', { class: 'tile__where' }, ...places.map((p) => el('span', {}, placeText(p)))) : null,
    spark, strip,
    el('div', { class: 'tile__axis', 'aria-hidden': 'true' },
      el('span', {}, `-${board.minutes} min`), el('span', {}, board.live ? 'now' : 'end')),
    el('p', { class: 'tile__foot' },
      el('span', {}, target.up_pct == null ? 'no data' : `${target.up_pct}% of minutes up`),
      target.note ? el('span', {}, target.note) : null));
}

function renderBoard(board) {
  ui.board = board;
  renderFocus();
  const shown = {};
  for (const key of ['ping', 'ports']) shown[key] = board[key].filter((t) => !ui.focus || hostOf(t.id) === ui.focus);
  const any = shown.ping.length + shown.ports.length > 0;
  $('board-panel').hidden = !any;
  if (!any) return;
  $('board-meta').textContent = `audit #${board.audit} // ${board.live ? 'live' : `ended ${board.end}`} // times in ${board.tz_label}${ui.focus ? ` // ${ui.focus} only` : ''}`;
  for (const key of ['ping', 'ports']) {
    $(`board-${key}`).replaceChildren(...shown[key].map((t) => tile(t, board)));
    $(`board-${key}`).hidden = !shown[key].length;
    $(`board-${key}-title`).hidden = !shown[key].length;
  }
  document.querySelectorAll('#board-panel .spark').forEach(drawSpark);
}

async function loadBoard() {
  const panel = $('board-panel');
  panel.setAttribute('aria-busy', 'true');
  try {
    renderBoard(await api('board', { tz: ui.tz }));
  } catch {
    panel.hidden = true;
  } finally {
    panel.removeAttribute('aria-busy');
  }
}

// ---------------------------------------------------------------- portmap

// Behind the hub, portmap is at ../portmap/ on the same host. Its data says
// which switch port each IP is plugged into; an IP found on two ports keeps both.

export function onHub(path) {
  return path.replace(/[^/]*$/, '') !== '/';
}

export function portmapIndex(doc) {
  const index = new Map();
  for (const device of Array.isArray(doc?.devices) ? doc.devices : []) {
    for (const [n, port] of Object.entries(device?.port_data ?? {})) {
      const ip = typeof port?.ip === 'string' ? port.ip.trim() : '';
      if (!ip) continue;
      const place = { what: port.name || port.connected || '', where: `${device.name || device.id} · ${pad(Number(n))}`, patch: port.patch || '' };
      index.set(ip, [...(index.get(ip) ?? []), place]);
    }
  }
  return index;
}

export function placeText(place) {
  return [place.what, place.where, place.patch].filter(Boolean).join(' // ');
}

// "host:port/probe" and "[v6]:port/probe" -> host; a plain host stays as it is.
export function hostOf(target) {
  const m = /^\[([^\]]+)\]:\d+(\/\w+)?$/.exec(target) || /^([^:\s[\]]+):\d+(\/\w+)?$/.exec(target);
  return m ? m[1] : target;
}

function placesOf(host) {
  return ui.portmap?.get(host) ?? [];
}

async function loadPortmap() {
  if (!onHub(location.pathname)) return;
  try {
    const res = await fetch('../portmap/api/network', { cache: 'no-store', signal: AbortSignal.timeout(10000) });
    if (res.ok) ui.portmap = portmapIndex(await res.json());
  } catch {
    ui.portmap = null;
  }
}

// ---------------------------------------------------------------- focus

// portmap links here with #focus=<ip>: the page then shows that host only.

export function focusOf(hash) {
  const host = (new URLSearchParams(hash.replace(/^#/, '')).get('focus') ?? '').trim();
  return /^[A-Za-z0-9.:-]{1,253}$/.test(host) ? host : '';
}

export function withLine(text, host, label) {
  const name = label.replace(/\s+/g, ' ').trim().slice(0, 60);
  const line = name ? `${host}  ${name}` : host;
  return `${text}${text && !text.endsWith('\n') ? '\n' : ''}${line}\n`;
}

function renderFocus() {
  const host = ui.focus;
  $('focus-panel').hidden = !host;
  if (!host) return;
  $('focus-host').textContent = host;
  const places = placesOf(host);
  $('focus-where').replaceChildren(...places.map((p) => el('li', {}, placeText(p))));
  $('focus-where').hidden = !places.length;
  const found = ui.board?.ping.find((t) => t.id === host);
  const state = found && found.state in STATUS ? found.state : null;
  if (state) setState($('focus-state'), STATUS[state].css, STATUS[state].word);
  else setState($('focus-state'), 'idle', 'NOT ON THE BOARD');
  const line = [];
  if (ui.portmap && !places.length) line.push('Not in portmap.');
  if (places.length > 1) line.push(`On ${places.length} ports in portmap.`);
  let draft = false;
  if (ui.hosts) {
    const saved = hostsIn(ui.hosts.fping.text).includes(host);
    draft = hostsIn($('h-fping').value).includes(host);
    if (saved) line.push('In the ping list.');
    else if (draft) line.push('Added to the ping list below; save the hosts, then stop and start the audit.');
    else line.push('Not in the ping list.');
    const checks = hostsIn(ui.hosts.ports.text).filter((t) => hostOf(t) === host);
    line.push(checks.length ? `Port checks: ${checks.map((t) => t.slice(t.lastIndexOf(':') + 1)).join(', ')}.` : 'No port checks.');
  }
  $('focus-line').textContent = line.join(' ');
  $('focus-add').hidden = !ui.hosts || draft;
  $('focus-ports').hidden = !ui.reports.some((r) => r.name === 'port_timeline');
}

function setFocus(host) {
  ui.focus = host;
  if (ui.board) renderBoard(ui.board);
  else renderFocus();
  saveHash(formParams());
}

function focusReport(name, scroll = true) {
  if (!ui.reports.some((r) => r.name === name)) return;
  $('f-report').value = name;
  $('f-host').value = ui.focus;
  onReportChange();
  runReport();
  if (scroll) $('report-title').scrollIntoView({ block: 'start' });
}

function addToPingList() {
  const box = $('h-fping');
  if (!ui.focus || hostsIn(box.value).includes(ui.focus)) return;
  box.value = withLine(box.value, ui.focus, placesOf(ui.focus)[0]?.what ?? '');
  renderHostsState();
  $('hosts-panel').scrollIntoView({ block: 'start' });
  box.focus();
}

function onHashChange() {
  const host = focusOf(location.hash);
  if (!host || host === ui.focus) return;
  ui.focus = host;
  focusReport(ui.reports.some((r) => r.name === 'host_timeline') ? 'host_timeline' : $('f-report').value, false);
  if (ui.board) renderBoard(ui.board);
  else renderFocus();
}

// ---------------------------------------------------------------- report chart

// Reports drawn as a chart above their table: the line is one column, the
// strip under it the state of each row, both on the same time axis.
const CHARTS = {
  host_timeline: {
    y: 'avg_ms', title: 'Ping average per report, ms; loss under it',
    state: (r) => ping(r.loss_pct), note: (r) => (r.loss_pct == null ? '' : `${r.loss_pct}% loss`),
  },
  port_timeline: {
    y: 'connect_ms', title: 'TCP connect time of the checks that came up, ms; result under it',
    value: (r) => (r.result === 'up' ? r.connect_ms : null),
    state: (r) => ({ up: 'ok', error: 'warn' }[r.result] ?? 'down'),
    note: (r) => (r.detail ? `${r.result}: ${r.detail}` : r.result),
  },
};

function ping(loss) {
  if (loss == null) return 'none';
  return loss === 0 ? 'ok' : loss >= 100 ? 'down' : 'warn';
}

// Shown times ("dd/mm/yyyy HH:MM:SS" or "YYYY-MM-DDTHH:MM:SSZ") as numbers for the x axis.
export function timeValue(text) {
  const br = /^(\d{2})\/(\d{2})\/(\d{4}) (\d{2}):(\d{2}):(\d{2})$/.exec(text || '');
  if (br) return Date.UTC(+br[3], +br[2] - 1, +br[1], +br[4], +br[5], +br[6]);
  const t = Date.parse(text);
  return Number.isNaN(t) ? null : t;
}

export function niceTicks(max, count = 4) {
  if (!(max > 0)) return [0];
  const raw = max / count;
  const mag = 10 ** Math.floor(Math.log10(raw));
  const step = [1, 2, 2.5, 5, 10].map((m) => m * mag).find((s) => s >= raw);
  const ticks = [];
  for (let v = 0; v <= max + step * 0.001; v += step) ticks.push(+v.toFixed(6));
  if (ticks[ticks.length - 1] < max) ticks.push(+(ticks[ticks.length - 1] + step).toFixed(6));
  return ticks;
}

function renderChart(data) {
  const fig = $('result-chart');
  const spec = data && CHARTS[data.report];
  const timeCol = data?.columns.findIndex((c) => c.kind === 'time') ?? -1;
  if (!spec || !data.rows.length || timeCol < 0) {
    fig.hidden = true;
    fig.replaceChildren();
    return;
  }
  const names = data.columns.map((c) => c.name);
  const rows = data.rows.map((r) => Object.fromEntries(names.map((n, i) => [n, r[i]])))
    .map((r) => ({ ...r, t: timeValue(r[names[timeCol]]), v: spec.value ? spec.value(r) : r[spec.y] }))
    .filter((r) => r.t != null);
  fig.hidden = false;
  fig.replaceChildren(el('figcaption', { class: 'chart__title' }, spec.title),
    el('div', { class: 'chart__plot' }));
  fig.rows = rows;
  fig.spec = spec;
  fig.timeName = names[timeCol];
  drawChart(fig);
}

function drawChart(fig) {
  const { rows, spec } = fig;
  const holder = fig.querySelector('.chart__plot');
  const w = holder.clientWidth;
  if (!w || !rows?.length) return;
  const m = { l: 52, r: 12, t: 8 };
  const plotH = 160;
  const stripH = 20;
  const h = m.t + plotH + 10 + stripH + 24;
  const t0 = rows[0].t;
  const t1 = rows[rows.length - 1].t;
  const span = Math.max(t1 - t0, 1);
  const pw = w - m.l - m.r;
  const x = (t) => m.l + ((t - t0) / span) * pw;
  const vals = rows.map((r) => r.v).filter((v) => v != null);
  const ticks = niceTicks(vals.length ? Math.max(...vals) : 0);
  const top = ticks[ticks.length - 1] || 1;
  const y = (v) => m.t + plotH - (v / top) * plotH;
  const gaps = rows.slice(1).map((r, i) => r.t - rows[i].t).sort((a, b) => a - b);
  const step = gaps.length ? gaps[Math.floor(gaps.length / 2)] : span;

  const box = svg('svg', { width: w, height: h, viewBox: `0 0 ${w} ${h}`, class: 'chart__svg', tabindex: '0', role: 'img',
    'aria-label': `${spec.title}: ${rows.length} rows from ${rows[0][fig.timeName]} to ${rows[rows.length - 1][fig.timeName]}; the table below has every value` });
  for (const v of ticks) {
    box.append(svg('line', { x1: m.l, x2: w - m.r, y1: y(v), y2: y(v), class: 'chart__grid' }));
    const label = svg('text', { x: m.l - 8, y: y(v) + 4, class: 'chart__tick', 'text-anchor': 'end' });
    label.textContent = String(v);
    box.append(label);
  }
  let d = '';
  rows.forEach((r, i) => {
    if (r.v == null) return;
    const jump = i === 0 || rows[i - 1].v == null || r.t - rows[i - 1].t > step * 3;
    d += `${jump ? 'M' : 'L'}${x(r.t).toFixed(1)} ${y(r.v).toFixed(1)}`;
  });
  box.append(svg('path', { d, class: 'chart__line' }));
  const cw = Math.max(pw / rows.length, 1);
  const gap = cw >= 6 ? 2 : 0;
  const base = m.t + plotH + 10 + stripH;
  const heights = { ok: 6, warn: 12, down: 20, none: 2 };
  rows.forEach((r) => {
    const s = spec.state(r);
    box.append(svg('rect', { x: Math.min(x(r.t) - cw / 2, w - m.r - cw) + gap / 2, y: base - heights[s], width: Math.max(cw - gap, 1),
      height: heights[s], class: `chart__cell chart__cell--${s}` }));
  });
  for (const [t, anchor] of [[t0, 'start'], [t0 + span / 2, 'middle'], [t1, 'end']]) {
    const near = rows.reduce((a, r) => (Math.abs(r.t - t) < Math.abs(a.t - t) ? r : a));
    const label = svg('text', { x: x(t), y: h - 4, class: 'chart__tick', 'text-anchor': anchor });
    label.textContent = near[fig.timeName];
    box.append(label);
  }
  const cross = svg('line', { y1: m.t, y2: base, class: 'chart__cross', visibility: 'hidden' });
  const dot = svg('circle', { r: 4, class: 'chart__dot', visibility: 'hidden' });
  box.append(cross, dot);
  holder.replaceChildren(box);

  const nearest = (px) => {
    const t = t0 + ((px - m.l) / pw) * span;
    let best = 0;
    rows.forEach((r, i) => {
      if (Math.abs(r.t - t) < Math.abs(rows[best].t - t)) best = i;
    });
    return best;
  };
  let current = -1;
  const show = (i, clientX) => {
    current = i;
    if (i < 0) {
      cross.setAttribute('visibility', 'hidden');
      dot.setAttribute('visibility', 'hidden');
      return hideTip();
    }
    const r = rows[i];
    const cx = x(r.t);
    cross.setAttribute('x1', cx);
    cross.setAttribute('x2', cx);
    cross.setAttribute('visibility', 'visible');
    if (r.v != null) {
      dot.setAttribute('cx', cx);
      dot.setAttribute('cy', y(r.v));
      dot.setAttribute('visibility', 'visible');
    } else dot.setAttribute('visibility', 'hidden');
    const s = spec.state(r);
    const rect = box.getBoundingClientRect();
    return showTip(box, clientX ?? rect.left + cx, tipRows(fmtMs(r.v), s, r.result ? r.result.toUpperCase() : STATUS[s].word, r[fig.timeName], spec.note(r)));
  };
  box.addEventListener('pointermove', (event) => {
    const rect = box.getBoundingClientRect();
    show(nearest(event.clientX - rect.left), event.clientX);
  });
  box.addEventListener('pointerleave', () => show(-1));
  box.addEventListener('blur', () => show(-1));
  box.addEventListener('keydown', (event) => {
    const move = { ArrowLeft: -1, ArrowRight: 1, Home: -rows.length, End: rows.length }[event.key];
    if (event.key === 'Escape') return show(-1);
    if (move == null) return;
    event.preventDefault();
    show(Math.max(0, Math.min(rows.length - 1, current < 0 ? rows.length - 1 : current + move)));
  });
}

// ---------------------------------------------------------------- hosts

// The same rule as netaudit's hosts_in: the first word of every line that is
// not blank and does not start with #.
export function hostsIn(text) {
  return text.split(/\r\n|\r|\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith('#')).map((l) => l.split(/\s+/)[0]);
}

const lf = (text) => text.replace(/\r\n?/g, '\n');

function hostsChanged() {
  return LISTS.some((key) => lf($(`h-${key}`).value) !== lf(ui.hosts[key].text));
}

function renderHostsState(problem) {
  const changed = hostsChanged();
  for (const key of LISTS) {
    const n = hostsIn($(`h-${key}`).value).length;
    const noun = key === 'ports' ? 'check' : 'host';
    $(`h-${key}-count`).textContent = `// ${n} ${noun}${n === 1 ? '' : 's'}`;
  }
  if (problem) setState($('hosts-state'), 'error', 'NOT SAVED');
  else if (changed) setState($('hosts-state'), 'empty', 'UNSAVED');
  else setState($('hosts-state'), 'ok', 'SAVED');
  const m = ui.monitor;
  const line = [];
  if (problem) line.push(el('span', { class: 'fault' }, problem));
  else if (changed) line.push('Unsaved changes. ');
  if (!problem && m?.state === 'recording') {
    line.push(`Audit #${m.audit} keeps the list it started with; stop and start it to use ${changed ? 'these' : 'the saved'} hosts.`);
  } else if (!problem && !changed) {
    line.push('The next audit to start uses these lists.');
  }
  $('hosts-line').replaceChildren(...line);
  $('hosts-save').disabled = ui.busyHosts || !changed;
  $('hosts-revert').disabled = ui.busyHosts;
  if (ui.focus) renderFocus();
}

function showProblems(problems = []) {
  const box = $('hosts-problems');
  const file = (key) => ui.hosts?.[key]?.file ?? key;
  box.replaceChildren(...problems.map((p) => el('li', {}, `${file(p.list)}${p.line ? ` line ${p.line}` : ''}: ${p.message}`)));
  box.hidden = !problems.length;
  for (const key of LISTS) {
    if (problems.some((p) => p.list === key)) $(`h-${key}`).setAttribute('aria-invalid', 'true');
    else $(`h-${key}`).removeAttribute('aria-invalid');
  }
}

function fillHosts(view) {
  ui.hosts = view;
  for (const key of LISTS) {
    $(`h-${key}`).value = view[key].text;
    $(`h-${key}-file`).textContent = view[key].file;
  }
  showProblems();
  renderHostsState();
}

async function loadHostLists() {
  try {
    fillHosts(await api('targets'));
    $('hosts-panel').hidden = false;
  } catch (err) {
    $('hosts-panel').hidden = true;
    if (err.status !== 404) fault(`Hosts: ${err.message}`);
  }
}

async function revertHosts() {
  if (ui.hosts && hostsChanged() && !window.confirm('Discard your changes and load the lists saved on this machine?')) return;
  ui.busyHosts = true;
  try {
    fillHosts(await api('targets'));
  } catch (err) {
    renderHostsState(err.message);
  } finally {
    ui.busyHosts = false;
    renderHostsState();
  }
}

async function saveHosts() {
  ui.busyHosts = true;
  renderHostsState();
  const payload = { base: {} };
  for (const key of LISTS) {
    payload[key] = $(`h-${key}`).value;
    payload.base[key] = ui.hosts[key].version;
  }
  let problem = '';
  try {
    fillHosts(await post('targets', payload));
    pollMonitor();
  } catch (err) {
    problem = err.message;
    showProblems(err.body?.problems);
  } finally {
    ui.busyHosts = false;
    renderHostsState(problem);
  }
}

// ---------------------------------------------------------------- help

// help.json explains the reports, their columns and parameters, the board
// and the host lists; tests/test_help.py keeps it in step with sql/.

async function loadHelp() {
  try {
    const res = await fetch('help.json', { cache: 'no-store', signal: AbortSignal.timeout(10000) });
    if (res.ok) ui.help = await res.json();
  } catch {
    ui.help = null;
  }
}

export function columnHelp(help, report, column) {
  return help?.columns?.[report]?.[column] ?? '';
}

export function paramsFor(help, report) {
  const name = report?.name ?? '';
  const extra = { spike_ms: ['latency', 'correlated_events'], min_share: ['correlated_events'] };
  return (help?.parameters ?? [])
    .filter(([, , key]) => !extra[key] || extra[key].includes(name))
    .map(([label, text, key]) => [label, key && report?.requires.includes(key) ? `${text} Required by this report.` : text]);
}

function helpTable(head, rows) {
  return el('div', { class: 'scroll' }, el('table', { class: 'data help' },
    el('thead', {}, el('tr', {}, ...head.map((h) => el('th', { scope: 'col' }, h)))),
    el('tbody', {}, ...rows.map((r) => el('tr', {}, ...r.map((v) => el('td', {}, v)))))));
}

function pickReport(name) {
  $('f-report').value = name;
  onReportChange();
  runReport();
}

function renderUsage() {
  const box = $('usage');
  if (!ui.help || !ui.reports.length) {
    box.hidden = true;
    return;
  }
  const current = $('f-report').value;
  const known = new Set(ui.reports.map((r) => r.name));
  const groups = ui.help.groups.map(([title, names]) => [title, names.filter((n) => known.has(n))]);
  const listed = new Set(groups.flatMap(([, names]) => names));
  const other = ui.reports.filter((r) => !listed.has(r.name)).map((r) => r.name);
  if (other.length) groups.push(['Other', other]);
  const rows = [];
  for (const [title, names] of groups) {
    if (!names.length) continue;
    rows.push(el('tr', { class: 'usage__group' }, el('th', { scope: 'rowgroup', colspan: '2' }, title)));
    for (const name of names) {
      const info = ui.help.reports[name] ?? { use: ui.reports.find((r) => r.name === name)?.description ?? '', needs: '' };
      const pick = el('button', { class: 'pick', type: 'button', 'aria-label': `Run ${name.replaceAll('_', ' ')}` }, name.replaceAll('_', ' '));
      pick.addEventListener('click', () => pickReport(name));
      rows.push(el('tr', { 'aria-current': name === current ? 'true' : null },
        el('td', {}, pick), el('td', {}, info.use, info.needs ? el('span', { class: 'usage__needs' }, `needs ${info.needs}`) : null)));
    }
  }
  $('usage-table').replaceChildren(
    el('thead', {}, el('tr', {}, el('th', { scope: 'col' }, 'report'), el('th', { scope: 'col' }, 'answers'))),
    el('tbody', {}, ...rows));
  box.hidden = false;
}

function openHelp(kind) {
  const help = ui.help;
  if (!help) return;
  const body = [];
  let title = '';
  if (kind === 'report') {
    const report = currentReport();
    const name = report?.name ?? '';
    title = name.replaceAll('_', ' ');
    if (help.reports[name]) body.push(el('p', { class: 'hint' }, help.reports[name].use));
    const columns = Object.entries(help.columns[name] ?? {});
    if (columns.length) body.push(el('h3', { class: 'group-title' }, 'Columns'), helpTable(['column', 'meaning'], columns));
    body.push(el('h3', { class: 'group-title' }, 'Parameters'), helpTable(['parameter', 'meaning'], paramsFor(help, report)));
    if (name.startsWith('port')) body.push(el('h3', { class: 'group-title' }, 'Results'), helpTable(['result', 'meaning'], help.results));
  } else if (kind === 'board') {
    title = 'Reading the board';
    body.push(helpTable(['', 'meaning'], help.board));
  } else if (kind === 'hosts') {
    title = 'Host lists';
    body.push(helpTable(['', 'meaning'], help.lists),
      el('h3', { class: 'group-title' }, 'Probes'), helpTable(['probe', 'checks', 'default for port'], help.probes));
  }
  $('help-title').textContent = title;
  $('help-body').replaceChildren(...body);
  $('help').showModal();
}

function wireHelp() {
  const dialog = $('help');
  $('help-close').addEventListener('click', () => dialog.close());
  dialog.addEventListener('click', (event) => {
    if (event.target === dialog) dialog.close();
  });
  for (const button of document.querySelectorAll('[data-help]')) {
    button.hidden = !ui.help;
    button.addEventListener('click', () => openHelp(button.dataset.help));
  }
  const usage = $('usage');
  try {
    if (localStorage.getItem(USAGE_KEY) === 'closed') usage.open = false;
  } catch {
    // Without storage the table starts open.
  }
  usage.addEventListener('toggle', () => {
    try {
      localStorage.setItem(USAGE_KEY, usage.open ? 'open' : 'closed');
    } catch {
      // Private windows may refuse storage.
    }
  });
}

// ---------------------------------------------------------------- start

function storedTz() {
  try {
    return localStorage.getItem(TZ_KEY);
  } catch {
    return null;
  }
}

async function setTz(tz) {
  ui.tz = tz;
  setPlaceholders();
  try {
    localStorage.setItem(TZ_KEY, tz);
  } catch {
    // Private windows may refuse storage; the choice then lasts for this visit.
  }
  await Promise.all([loadStatus(), loadAudits()]);
  pollMonitor();
  if (ui.last) runReport();
}

async function main() {
  if (!onHub(location.pathname)) $('hub-link').hidden = true;
  setState($('report-state'), 'idle', 'IDLE');
  let ok;
  try {
    const first = await api('status');
    ui.tz = ['br', 'utc'].includes(storedTz()) ? storedTz() : first.tz;
    ok = await loadStatus();
  } catch (err) {
    fault(`The server did not answer: ${err.message}`);
    return;
  }
  const portmapReady = loadPortmap();
  const helpReady = loadHelp();
  ui.focus = focusOf(location.hash);
  setPlaceholders();
  $('mon-start').addEventListener('click', () => askMonitor('start'));
  $('mon-stop').addEventListener('click', () => askMonitor('stop'));
  for (const key of LISTS) {
    $(`h-${key}`).addEventListener('input', () => {
      $(`h-${key}`).removeAttribute('aria-invalid');
      if (ui.hosts) renderHostsState();
    });
  }
  $('hosts-save').addEventListener('click', saveHosts);
  $('focus-ping').addEventListener('click', () => focusReport('host_timeline'));
  $('focus-ports').addEventListener('click', () => focusReport('port_timeline'));
  $('focus-add').addEventListener('click', addToPingList);
  $('focus-clear').addEventListener('click', () => setFocus(''));
  $('hosts-revert').addEventListener('click', revertHosts);
  window.addEventListener('beforeunload', (event) => {
    if (ui.hosts && hostsChanged()) event.preventDefault();
  });
  loadHostLists();
  loadBoard().then(() => portmapReady).then(() => {
    if (ui.board) renderBoard(ui.board);
  });
  setInterval(() => {
    if (!document.hidden) loadBoard();
  }, 60000);
  let resizeTimer = 0;
  window.addEventListener('resize', () => {
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(() => {
      document.querySelectorAll('#board-panel .spark').forEach(drawSpark);
      if (!$('result-chart').hidden) drawChart($('result-chart'));
    }, 150);
  });
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden) pollMonitor();
  });
  pollMonitor();
  for (const radio of document.querySelectorAll('input[name="tz"]')) {
    radio.checked = radio.value === ui.tz;
    radio.addEventListener('change', () => setTz(radio.value));
  }
  const { reports } = await api('reports');
  ui.reports = reports;
  await helpReady;
  wireHelp();
  $('f-report').replaceChildren(...reports.map((r) => el('option', { value: r.name }, r.name.replaceAll('_', ' '))));
  if (reports.some((r) => r.name === 'availability')) $('f-report').value = 'availability';
  $('f-report').addEventListener('change', onReportChange);
  $('f-audit').addEventListener('change', onAuditChange);
  $('controls').addEventListener('submit', (event) => {
    event.preventDefault();
    runReport();
  });
  $('csv').addEventListener('click', downloadCsv);
  if (!ok) {
    $('audits').replaceChildren(empty('No database to read.'));
    onReportChange();
    return;
  }
  await loadAudits();
  readHash();
  onReportChange();
  renderFocus();
  window.addEventListener('hashchange', onHashChange);
  await portmapReady;
  if (ui.board) renderBoard(ui.board);
  else renderFocus();
  loadHosts();
  if (ui.audits.length) runReport();
}

if (typeof document !== 'undefined' && document.getElementById('controls')) main();
