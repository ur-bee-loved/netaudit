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
