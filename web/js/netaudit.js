// netaudit viewer. Every request is relative ("api/..."), so the page works at
// / and under a prefix such as /netaudit/ behind the hub's nginx. The server
// only runs the reports in sql/; this page chooses one and its parameters.
// Start and stop only ask the monitor's supervisor (api/monitor); it decides.
// The host lists (api/targets) are checked again by the server before it saves.

const $ = (id) => document.getElementById(id);
const pad = (n) => String(n).padStart(2, '0');
const TZ_KEY = 'netaudit.tz';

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
};

const LISTS = ['fping', 'mtr'];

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
  if (column.kind !== 'number') return null;
  if (column.name.endsWith('loss_pct')) return value >= 100 ? 'down' : value > 0 ? 'warn' : null;
  if (column.name === 'down_minutes' || column.name === 'outages') return value > 0 ? 'warn' : null;
  return null;
}

function cell(column, value) {
  const cls = [column.kind === 'number' ? 'num' : '', column.kind === 'time' ? 'time' : '', value == null || value === '' ? 'dim' : '']
    .filter(Boolean).join(' ');
  return el('td', { class: cls || null, 'data-signal': signalOf(column, value) }, value == null || value === '' ? '—' : String(value));
}

function table(columns, rows) {
  return el('table', { class: 'data' },
    el('thead', {}, el('tr', {}, ...columns.map((c) => el('th', { scope: 'col', class: c.kind === 'number' ? 'num' : null }, c.name)))),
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
    { name: 'mtr rows', kind: 'number' }, { name: 'folder', kind: 'text' }, { name: 'source', kind: 'text' },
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
      ...[a.created, a.first, a.last, a.rows, a.hosts, a.mtr_rows, a.folder, a.source].map((v, i) => cell(columns[i + 1], v)));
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
    $('host-list').replaceChildren(...data.hosts.map((h) => el('option', { value: h })));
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
  $('report-desc').textContent = report ? report.description : '';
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
  history.replaceState(null, '', `#${new URLSearchParams(keep)}`);
}

function readHash() {
  const params = new URLSearchParams(location.hash.slice(1));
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
    $('result').replaceChildren(data.rows.length ? table(data.columns, data.rows) : empty('No rows for these parameters.'));
    setState(state, data.rows.length ? 'ok' : 'empty', data.rows.length ? 'DONE' : 'NO ROWS');
    $('csv').disabled = !data.rows.length;
    fault('');
  } catch (err) {
    if (seq !== ui.seq) return;
    ui.last = null;
    $('result-meta').replaceChildren();
    $('result').replaceChildren();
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
    recording: () => ['Audit ', el('strong', {}, `#${m.audit}`), ` recording since ${m.since} // ${m.hosts} hosts`],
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
    $(`h-${key}-count`).textContent = `// ${n} ${n === 1 ? 'host' : 'hosts'}`;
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
  if (location.pathname === '/') $('hub-link').hidden = true;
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
  $('hosts-revert').addEventListener('click', revertHosts);
  window.addEventListener('beforeunload', (event) => {
    if (ui.hosts && hostsChanged()) event.preventDefault();
  });
  loadHostLists();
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
  loadHosts();
  if (ui.audits.length) runReport();
}

if (typeof document !== 'undefined' && document.getElementById('controls')) main();
