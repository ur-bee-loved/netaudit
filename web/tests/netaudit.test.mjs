import assert from 'node:assert/strict';
import { test } from 'node:test';

import { hostsIn, monitorShown, signalOf, toCsv } from '../js/netaudit.js';

const num = (name) => ({ name, kind: 'number' });

test('loss columns: partial loss warns, total loss is down', () => {
  assert.equal(signalOf(num('loss_pct'), 0), null);
  assert.equal(signalOf(num('packet_loss_pct'), 0.4), 'warn');
  assert.equal(signalOf(num('worst_minute_loss_pct'), 100), 'down');
});

test('outage counts warn, other numbers stay neutral', () => {
  assert.equal(signalOf(num('down_minutes'), 3), 'warn');
  assert.equal(signalOf(num('outages'), 0), null);
  assert.equal(signalOf(num('avg_ms'), 900), null);
  assert.equal(signalOf(num('lossy_minutes_pct'), 50), null);
  assert.equal(signalOf({ name: 'still_down_at_end', kind: 'text' }, 1), 'down');
  assert.equal(signalOf(num('loss_pct'), null), null);
});

test('CSV names time columns after the zone and quotes when needed', () => {
  const data = {
    tz: 'br',
    columns: [{ name: 'host', kind: 'text' }, { name: 'start', kind: 'time' }, num('n')],
    rows: [['a,b', '05/10/2026 18:00:00', 1], ['say "hi"', null, 2.5]],
  };
  assert.equal(toCsv(data), 'host,start_br,n\r\n"a,b",05/10/2026 18:00:00,1\r\n"say ""hi""",,2.5\r\n');
  assert.ok(toCsv({ ...data, tz: 'utc' }).startsWith('host,start_utc,n'));
});

test('the page shows the click before the supervisor answers', () => {
  assert.equal(monitorShown({ state: 'recording', want: 'stop' }), 'stopping');
  assert.equal(monitorShown({ state: 'stopped', want: 'run' }), 'starting');
  assert.equal(monitorShown({ state: 'recording', want: 'run' }), 'recording');
  assert.equal(monitorShown({ state: 'error', want: 'run' }), 'error');
  assert.equal(monitorShown({ state: 'something new', want: 'stop' }), 'offline');
});

test('host counts follow netaudit: first word of each line that is not a comment', () => {
  assert.deepEqual(hostsIn('# lan\r\n192.168.1.1  gateway\n\n  # off\n8.8.8.8\tdns\n'), ['192.168.1.1', '8.8.8.8']);
  assert.deepEqual(hostsIn(''), []);
});

import { niceTicks, sparkPath, stripSummary, timeValue, wordOf } from '../js/netaudit.js';

test('port report columns carry signals', () => {
  assert.equal(signalOf(num('up_pct'), 100), null);
  assert.equal(signalOf(num('up_pct'), 97.2), 'warn');
  assert.equal(signalOf(num('up_pct'), 0), 'down');
  assert.equal(signalOf(num('timeouts'), 2), 'warn');
  assert.equal(signalOf({ name: 'result', kind: 'text' }, 'refused'), 'down');
  assert.equal(signalOf({ name: 'result', kind: 'text' }, 'error'), 'warn');
  assert.equal(signalOf({ name: 'result', kind: 'text' }, 'up'), null);
});

test('a tile names how a port check ended, a ping host by its state', () => {
  assert.equal(wordOf({ probe: 'ping', note: '100% loss' }, 'down'), 'DOWN');
  assert.equal(wordOf({ probe: 'http', note: 'refused: connection refused' }, 'down'), 'REFUSED');
  assert.equal(wordOf({ probe: 'tls', note: 'timeout: no answer in 5 s' }, 'down'), 'TIMEOUT');
  assert.equal(wordOf({ probe: 'http', note: 'up: HTTP 200' }, 'ok'), 'UP');
});

test('strip summary counts every minute', () => {
  assert.equal(stripSummary([['ok'], ['ok'], ['warn'], null, ['down']]), '2 up, 1 with loss or errors, 1 down, 1 without data');
});

test('sparkline breaks where a minute has no value', () => {
  assert.equal(sparkPath([1, 2, null, 2], 40, 10, 0), 'M5.0 10.0L15.0 0.0M35.0 0.0');
  assert.equal(sparkPath([null, null], 40, 10), '');
  assert.equal(sparkPath([3, 3], 40, 10), 'M10.0 5.0L30.0 5.0');
});

test('shown times in either zone become comparable numbers', () => {
  assert.equal(timeValue('09/12/2026 20:22:45') - timeValue('09/12/2026 20:21:45'), 60000);
  assert.equal(timeValue('2026-12-09T23:22:45Z'), Date.UTC(2026, 11, 9, 23, 22, 45));
  assert.equal(timeValue('soon'), null);
});

test('y ticks are round and reach the maximum', () => {
  assert.deepEqual(niceTicks(28.4), [0, 10, 20, 30]);
  assert.deepEqual(niceTicks(1.5), [0, 0.5, 1, 1.5]);
  assert.deepEqual(niceTicks(0), [0]);
});

import { focusOf, hostOf, onHub, placeText, portmapIndex, withLine } from '../js/netaudit.js';

test('a port target names its host; a plain host stays as it is', () => {
  assert.equal(hostOf('192.0.2.20:443/https'), '192.0.2.20');
  assert.equal(hostOf('pi.lan:22'), 'pi.lan');
  assert.equal(hostOf('[2001:db8::1]:8883/tls'), '2001:db8::1');
  assert.equal(hostOf('2001:db8::1'), '2001:db8::1');
  assert.equal(hostOf('192.0.2.20'), '192.0.2.20');
});

test('portmap index keeps every port an IP is on, in file order', () => {
  const doc = {
    devices: [
      { id: 'core', name: 'Core switch', port_data: {
        3: { name: 'Reception AP', ip: '192.0.2.20', patch: 'R1 PP1 T03' },
        12: { connected: 'Room outlet', ip: ' 192.0.2.20 ' },
        4: { name: 'Desk 1A' },
      } },
      { id: 'edge', port_data: { 1: { ip: '192.0.2.30' } } },
      null,
    ],
  };
  const index = portmapIndex(doc);
  assert.deepEqual(index.get('192.0.2.20').map(placeText), ['Reception AP // Core switch · 03 // R1 PP1 T03', 'Room outlet // Core switch · 12']);
  assert.deepEqual(index.get('192.0.2.30').map(placeText), ['edge · 01']);
  assert.equal(index.size, 2);
  assert.equal(portmapIndex({}).size, 0);
  assert.equal(portmapIndex(null).size, 0);
});

test('focus comes from #focus= and only takes host-like text', () => {
  assert.equal(focusOf('#focus=192.0.2.20'), '192.0.2.20');
  assert.equal(focusOf('#focus=192.0.2.20&name=availability'), '192.0.2.20');
  assert.equal(focusOf('#focus=%3Cb%3E'), '');
  assert.equal(focusOf('#host=192.0.2.20'), '');
  assert.equal(focusOf(''), '');
});

test('adding a host appends one line with a short label', () => {
  assert.equal(withLine('', '192.0.2.20', 'Reception AP'), '192.0.2.20  Reception AP\n');
  assert.equal(withLine('# hosts\n10.0.0.1', '192.0.2.20', ''), '# hosts\n10.0.0.1\n192.0.2.20\n');
  assert.equal(withLine('a\n', 'b', '  two\nlines  '), 'a\nb  two lines\n');
});

test('the hub link and portmap names only apply under a prefix', () => {
  assert.equal(onHub('/'), false);
  assert.equal(onHub('/index.html'), false);
  assert.equal(onHub('/netaudit/'), true);
  assert.equal(onHub('/netaudit/index.html'), true);
});

import { readFileSync } from 'node:fs';
import { columnHelp, paramsFor } from '../js/netaudit.js';

const HELP = JSON.parse(readFileSync(new URL('../help.json', import.meta.url), 'utf8'));

test('column help is looked up per report', () => {
  assert.match(columnHelp(HELP, 'availability', 'up_minutes_pct'), /100% loss/);
  assert.equal(columnHelp(HELP, 'availability', 'nope'), '');
  assert.equal(columnHelp(null, 'availability', 'host'), '');
});

test('parameters shown follow the report', () => {
  const labels = (name, requires = []) => paramsFor(HELP, { name, requires }).map(([l]) => l);
  assert.ok(!labels('availability').includes('Spike ms'));
  assert.ok(labels('latency').includes('Spike ms') && !labels('latency').includes('Min share %'));
  assert.ok(labels('correlated_events').includes('Min share %'));
  const host = paramsFor(HELP, { name: 'host_timeline', requires: ['host'] }).find(([l]) => l === 'Host');
  assert.match(host[1], /Required by this report/);
  assert.deepEqual(paramsFor(null, { name: 'x', requires: [] }), []);
});
