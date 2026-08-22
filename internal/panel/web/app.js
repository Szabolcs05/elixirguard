// ElixirGuard dashboard.
//
// Plain ES modules-free JavaScript: no build step, no dependencies. The live
// numbers arrive over server-sent events; everything else is fetched when its
// tab is opened, so a tab nobody is looking at costs nothing.

'use strict';

const state = {
  csrf: null,
  view: 'overview',
  overview: null,
  connections: [],
  stream: null,
  configOriginal: '',
  config: null,
  settingsOriginal: {},
};

const $ = (id) => document.getElementById(id);

/* ---- API ------------------------------------------------------------ */

async function api(path, options = {}) {
  const opts = { credentials: 'same-origin', ...options, headers: { ...(options.headers || {}) } };
  if (opts.body) {
    opts.headers['Content-Type'] = 'application/json';
    // Paired with the SameSite=Strict cookie: a cross-site page cannot set a
    // custom header, so it cannot forge an authenticated write.
    if (state.csrf) opts.headers['X-ElixirGuard-CSRF'] = state.csrf;
  }
  const res = await fetch(path, opts);
  // A 401 from the login endpoint means the credentials were wrong, not that a
  // session expired. Bouncing to the sign-in screen here would replace the
  // server's real message — "invalid username or password" — with a
  // misleading "not signed in".
  if (res.status === 401 && !path.startsWith('/api/login')) {
    showLogin();
    throw new Error('not signed in');
  }

  const text = await res.text();
  const body = text ? JSON.parse(text) : null;
  if (!res.ok) throw new Error((body && body.error) || `request failed (${res.status})`);
  return body;
}

/* ---- Formatting ----------------------------------------------------- */

function bytes(n) {
  if (!n) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return `${n < 10 && i > 0 ? n.toFixed(1) : Math.round(n)} ${units[i]}`;
}

function num(n) { return (n || 0).toLocaleString(); }

function rate(series, field) {
  if (!series || !series.length) return 0;
  return series[series.length - 1][field] || 0;
}

function ago(iso) {
  const then = new Date(iso).getTime();
  if (!then) return '—';
  const secs = Math.max(0, Math.round((Date.now() - then) / 1000));
  if (secs < 60) return `${secs}s ago`;
  if (secs < 3600) return `${Math.floor(secs / 60)}m ago`;
  return `${Math.floor(secs / 3600)}h ago`;
}

function since(iso) {
  const then = new Date(iso).getTime();
  if (!then) return '—';
  const secs = Math.max(0, Math.round((Date.now() - then) / 1000));
  const h = Math.floor(secs / 3600), m = Math.floor((secs % 3600) / 60);
  if (h) return `${h}h ${m}m`;
  if (m) return `${m}m ${secs % 60}s`;
  return `${secs}s`;
}

function clock(iso) {
  const d = new Date(iso);
  return isNaN(d) ? '—' : d.toLocaleTimeString();
}

const esc = (s) => String(s ?? '').replace(/[&<>"']/g,
  (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

/* ---- Charts --------------------------------------------------------- */

// lineChart draws a multi-series area chart from the one-second buckets.
//
// Hand-drawn SVG rather than a charting library: the shape is fixed, the data
// is already bucketed server-side, and a library would be most of the page's
// weight for one graph.
function lineChart(el, buckets, series, format = shortNum) {
  const w = el.clientWidth || 600, h = el.clientHeight || 190;
  const padL = 44, padB = 18, padT = 8, padR = 4;
  const plotW = Math.max(1, w - padL - padR), plotH = Math.max(1, h - padT - padB);

  if (!buckets.length) {
    el.innerHTML = '<p class="empty">Waiting for the first samples.</p>';
    return;
  }

  let peak = 0;
  for (const b of buckets) for (const s of series) peak = Math.max(peak, b[s.field] || 0);
  // A flat-zero graph should render as a baseline, not divide by zero.
  const top = peak > 0 ? peak * 1.15 : 1;

  const x = (i) => padL + (buckets.length === 1 ? plotW / 2 : (i / (buckets.length - 1)) * plotW);
  const y = (v) => padT + plotH - (v / top) * plotH;

  const parts = [];
  for (let g = 0; g <= 2; g++) {
    const gy = padT + (g / 2) * plotH;
    parts.push(`<line class="grid" x1="${padL}" y1="${gy}" x2="${w - padR}" y2="${gy}"/>`);
    parts.push(`<text class="axis" x="4" y="${gy + 3}">${esc(format(top * (1 - g / 2)))}</text>`);
  }

  for (const s of series) {
    const pts = buckets.map((b, i) => `${x(i).toFixed(1)},${y(b[s.field] || 0).toFixed(1)}`);
    parts.push(
      `<polygon fill="${s.color}" fill-opacity="0.12" points="${padL},${padT + plotH} ${pts.join(' ')} ${x(buckets.length - 1)},${padT + plotH}"/>`,
      `<polyline fill="none" stroke="${s.color}" stroke-width="1.8" stroke-linejoin="round" points="${pts.join(' ')}"/>`);
  }

  const span = buckets.length;
  parts.push(`<text class="axis" x="${padL}" y="${h - 4}">-${span}s</text>`);
  parts.push(`<text class="axis" x="${w - padR}" y="${h - 4}" text-anchor="end">now</text>`);

  el.innerHTML = `<svg viewBox="0 0 ${w} ${h}" preserveAspectRatio="none">${parts.join('')}</svg>`;
}

// latency renders a backend's round-trip time.
//
// An unmeasured reading is shown as a dash rather than as 0 ms, and a reading
// below the clock's granularity as "<0.1 ms" — a confident zero would read as
// a measurement when it is not one.
function latency(h) {
  if (!h.up) return 'down';
  if (!h.latency_known) return '—';
  if (h.latency_ms < 0.1) return '<0.1 ms';
  return `${h.latency_ms.toFixed(1)} ms`;
}

function shortNum(v) {
  if (v >= 1e6) return `${(v / 1e6).toFixed(1)}M`;
  if (v >= 1e3) return `${(v / 1e3).toFixed(1)}k`;
  return v < 10 ? v.toFixed(1) : Math.round(v).toString();
}

function barList(el, rows, opts = {}) {
  if (!rows.length) {
    el.innerHTML = `<p class="empty">${esc(opts.empty || 'Nothing recorded yet.')}</p>`;
    return;
  }
  const peak = Math.max(...rows.map((r) => r.count), 1);
  el.innerHTML = rows.map((r) => `
    <div class="bar-row">
      <span class="name" title="${esc(r.title || r.name)}">${esc(r.name)}</span>
      <span class="track"><span class="fill ${esc(r.tone || '')}" style="width:${(r.count / peak) * 100}%"></span></span>
      <span class="count">${num(r.count)}</span>
    </div>`).join('');
}

/* ---- Views ---------------------------------------------------------- */

// safely runs one render step, so a failure in a single panel leaves the rest
// of the dashboard intact instead of blanking every section below it.
function safely(what, fn) {
  try {
    fn();
  } catch (err) {
    console.error(`render ${what}:`, err);
  }
}

function renderOverview(o) {
  safely('overview', () => renderOverviewUnsafe(o));
}

function renderOverviewUnsafe(o) {
  state.overview = o;
  $('uptime').textContent = `up ${o.uptime}`;

  const t = o.totals;
  const drops = Object.values(t.drops || {}).reduce((a, b) => a + b, 0);

  const tiles = [
    { label: 'Players online', value: num(o.online), detail: `${num(o.udp_sessions)} UDP sessions` },
    { label: 'Open connections', value: num(t.open), detail: `${num(t.accepted)} accepted total` },
    { label: 'Logins/s', value: shortNum(rate(o.series, 'logins')), detail: `${num(t.logins)} total` },
    { label: 'Pings/s', value: shortNum(rate(o.series, 'pings')), detail: `${num(t.pings)} total` },
    { label: 'Refused', value: num(drops), detail: `${shortNum(rate(o.series, 'drops'))}/s now`, alert: drops > 0 },
    { label: 'Traffic', value: bytes(t.bytes_in + t.bytes_out), detail: `${bytes(t.bytes_in)} in / ${bytes(t.bytes_out)} out` },
  ];
  $('tiles').innerHTML = tiles.map((x) => `
    <div class="tile ${x.alert ? 'alert' : ''}">
      <div class="label">${esc(x.label)}</div>
      <div class="value">${esc(x.value)}</div>
      <div class="detail">${esc(x.detail)}</div>
    </div>`).join('');

  const css = getComputedStyle(document.documentElement);
  const colour = (n) => css.getPropertyValue(n).trim();

  safely('rates chart', () => lineChart($('chart-rates'), o.series, [
    { field: 'accepted', color: colour('--a') },
    { field: 'logins', color: colour('--b') },
    { field: 'pings', color: colour('--c') },
    { field: 'drops', color: colour('--d') },
  ]));

  safely('bandwidth chart', () => lineChart($('chart-bytes'), o.series, [
    { field: 'bytes_in', color: colour('--a') },
    { field: 'bytes_out', color: colour('--c') },
  ], bytes));

  const dropRows = Object.entries(t.drops || {})
    .map(([name, count]) => ({ name: name.replace(/_/g, ' '), count, tone: 'danger' }))
    .sort((a, b) => b.count - a.count);
  barList($('drops'), dropRows, { empty: 'No connection has been refused.' });

  const editionRows = Object.entries(o.editions || {})
    .map(([name, count]) => ({ name, count }))
    .sort((a, b) => b.count - a.count);
  barList($('editions'), editionRows, { empty: 'No player has joined yet.' });

  const failed = $('failed-routes');
  if ((o.failed_routes || []).length) {
    failed.hidden = false;
    failed.innerHTML = '<strong>Routes that could not start:</strong>' +
      o.failed_routes.map((f) => `<div>${esc(f.name)} — ${esc(f.error)}</div>`).join('');
  } else {
    failed.hidden = true;
  }

  const note = $('sampling-note');
  if (o.dropped_events > 0) {
    note.hidden = false;
    note.textContent =
      `${num(o.dropped_events)} statistics events were discarded because the queue filled. ` +
      `Connection counts and byte totals above are still exact — they are counted separately and ` +
      `never dropped — but the per-connection lists are sampled.`;
  } else {
    note.hidden = true;
  }

  if (state.view === 'routes') renderRoutes(o.routes);
}

function renderRoutes(routes) {
  if (!routes || !routes.length) {
    $('routes').innerHTML = '<p class="empty">No routes configured.</p>';
    return;
  }
  $('routes').innerHTML = routes.map((r) => {
    const h = r.health;
    const chips = [
      `<span class="chip">${esc(r.proto)}</span>`,
      r.proxy_protocol && r.proxy_protocol !== 'none'
        ? `<span class="chip on">PROXY ${esc(r.proxy_protocol)}</span>`
        : '<span class="chip">no PROXY header</span>',
      r.raknet ? '<span class="chip on">RakNet</span>' : '',
      `<span class="chip">status: ${esc(r.status_mode)}</span>`,
      ...(r.hostnames || []).map((x) => `<span class="chip">${esc(x)}</span>`),
    ].filter(Boolean).join('');

    const c = r.counters;
    const drops = Object.values(c.drops || {}).reduce((a, b) => a + b, 0);

    return `<article class="route">
      <h3><span class="dot ${h.up ? 'up' : 'down'}"></span>${esc(r.name)}</h3>
      <p class="path">${esc(r.listen)} <span class="arrow">&rarr;</span> ${esc(r.backend)}</p>
      <div class="chips">${chips}</div>
      <dl>
        <div><dt>Open</dt><dd>${num(c.open)}</dd></div>
        <div><dt>Logins</dt><dd>${num(c.logins)}</dd></div>
        <div><dt>Pings</dt><dd>${num(c.pings)}</dd></div>
        <div><dt>Refused</dt><dd>${num(drops)}</dd></div>
        <div><dt>Traffic in</dt><dd>${bytes(c.bytes_in)}</dd></div>
        <div><dt>Traffic out</dt><dd>${bytes(c.bytes_out)}</dd></div>
        <div><dt>Backend</dt><dd>${esc(latency(h))}</dd></div>
        <div><dt>Checked</dt><dd>${esc(ago(h.checked_at))}</dd></div>
      </dl>
      ${h.up ? '' : `<p class="err">${esc(h.last_error || (h.ever_up ? 'unreachable' : 'never reached'))}</p>`}
    </article>`;
  }).join('');
}

async function loadVersions() {
  const versions = await api('/api/versions');
  barList($('versions'), versions.map((v) => ({
    name: v.version,
    title: `protocol ${v.protocol}`,
    count: v.logins || 0,
    tone: v.logins ? '' : 'warn',
  })), { empty: 'No client has connected yet.' });
}

async function loadPlayers() {
  const players = await api('/api/players');
  const rows = players.sort((a, b) => new Date(a.since) - new Date(b.since));
  $('players').innerHTML = `
    <thead><tr><th>Player</th><th>Edition</th><th>Version</th><th>Address</th><th>Route</th><th>Hostname</th><th>Connected</th></tr></thead>
    <tbody>${rows.length ? rows.map((p) => `
      <tr>
        <td>${esc(p.name || '—')}</td>
        <td><span class="pill neutral">${esc(p.edition)}</span></td>
        <td>${esc(p.version || '—')}</td>
        <td class="mono">${esc(p.ip)}</td>
        <td>${esc(p.route)}</td>
        <td class="mono">${esc(p.host || '—')}</td>
        <td>${esc(since(p.since))}</td>
      </tr>`).join('')
      : '<tr><td colspan="7" class="empty">Nobody is connected right now.</td></tr>'}</tbody>`;
}

async function loadConnections() {
  state.connections = await api('/api/recent?limit=250');
  renderConnections();
}

function renderConnections() {
  const q = $('conn-filter').value.trim().toLowerCase();
  const rows = state.connections.filter((r) => !q ||
    [r.ip, r.name, r.host, r.result, r.route, r.version].some((v) => (v || '').toLowerCase().includes(q)));

  const tone = (result) => result === 'login' ? 'ok' : result === 'closed' ? 'neutral' : 'bad';

  $('connections').innerHTML = `
    <thead><tr><th>Time</th><th>Result</th><th>Address</th><th>Player</th><th>Version</th><th>Hostname</th><th>Route</th><th>Duration</th><th>Traffic</th></tr></thead>
    <tbody>${rows.length ? rows.map((r) => `
      <tr>
        <td>${esc(clock(r.at))}</td>
        <td><span class="pill ${tone(r.result)}">${esc(r.result.replace(/_/g, ' '))}</span></td>
        <td class="mono">${esc(r.ip)}</td>
        <td>${esc(r.name || '—')}</td>
        <td>${esc(r.version || '—')}</td>
        <td class="mono">${esc(r.host || '—')}</td>
        <td>${esc(r.route)}</td>
        <td>${esc(r.duration || '—')}</td>
        <td>${r.bytes_in || r.bytes_out ? esc(`${bytes(r.bytes_in)} / ${bytes(r.bytes_out)}`) : '—'}</td>
      </tr>`).join('')
      : '<tr><td colspan="9" class="empty">Nothing matches.</td></tr>'}</tbody>`;
}

// loadHistory renders persisted history for the selected range.
async function loadHistory() {
  const hours = Number($('history-range').value);
  const data = await api(`/api/history?hours=${hours}`);
  const note = $('history-note');

  if (!data.enabled) {
    // Saying nothing is being recorded beats an empty chart, which reads as
    // "nothing happened".
    note.textContent = data.detail;
    $('chart-history').innerHTML = '<p class="empty">History is not being recorded.</p>';
    $('history-table').innerHTML = '';
    return;
  }

  const rows = data.rows || [];
  note.textContent = `${rows.length} buckets of ${Math.round(data.bucket_seconds / 60)} minutes.`;

  // Collapse the per-route rows into one series per bucket for the chart, and
  // into per-route totals for the table.
  const buckets = new Map();
  const totals = new Map();
  for (const r of rows) {
    const b = buckets.get(r.at) || { at: r.at, logins: 0, peak_open: 0, drops: 0 };
    b.logins += r.logins;
    b.drops += r.drops;
    b.peak_open += r.peak_open;
    buckets.set(r.at, b);

    const t = totals.get(r.route) || { route: r.route, accepted: 0, logins: 0, pings: 0, drops: 0, bytes_in: 0, bytes_out: 0, peak_open: 0 };
    t.accepted += r.accepted; t.logins += r.logins; t.pings += r.pings; t.drops += r.drops;
    t.bytes_in += r.bytes_in; t.bytes_out += r.bytes_out;
    t.peak_open = Math.max(t.peak_open, r.peak_open);
    totals.set(r.route, t);
  }

  const series = [...buckets.values()].sort((a, b) => new Date(a.at) - new Date(b.at));
  const css = getComputedStyle(document.documentElement);
  const colour = (n) => css.getPropertyValue(n).trim();

  safely('history chart', () => lineChart($('chart-history'), series, [
    { field: 'logins', color: colour('--b') },
    { field: 'peak_open', color: colour('--a') },
    { field: 'drops', color: colour('--d') },
  ]));

  const list = [...totals.values()].sort((a, b) => b.logins - a.logins);
  $('history-table').innerHTML = `
    <thead><tr><th>Route</th><th>Logins</th><th>Connections</th><th>Pings</th><th>Refused</th><th>Peak concurrent</th><th>Traffic</th></tr></thead>
    <tbody>${list.length ? list.map((t) => `
      <tr>
        <td>${esc(t.route)}</td>
        <td>${num(t.logins)}</td>
        <td>${num(t.accepted)}</td>
        <td>${num(t.pings)}</td>
        <td>${num(t.drops)}</td>
        <td>${num(t.peak_open)}</td>
        <td>${esc(`${bytes(t.bytes_in)} / ${bytes(t.bytes_out)}`)}</td>
      </tr>`).join('')
      : '<tr><td colspan="7" class="empty">Nothing recorded in this period yet.</td></tr>'}</tbody>`;
}

async function loadHosts() {
  const data = await api('/api/hosts?limit=10');
  barList($('hosts'), (data.hosts || []).map((h) => ({ name: h.name, count: h.count })),
    { empty: 'No hostname has been seen yet.' });
}

/* ---- Settings form -------------------------------------------------- */

// The form is generated from this description rather than written out as
// markup, so a new setting is one line here and appears with a label, a help
// line and the right input type. `path` is the same path the PATCH endpoint
// takes; for route fields it is relative to the route.
const GLOBAL_FIELDS = [
  { path: ['shutdown_grace'], label: 'Shutdown grace', type: 'text',
    help: 'How long stopping the proxy waits for sessions before closing them.' },
  { path: ['log', 'level'], label: 'Log level', type: 'select', options: ['debug', 'info', 'warn', 'error'] },
  { path: ['log', 'format'], label: 'Log format', type: 'select', options: ['text', 'json'] },
  { path: ['stats', 'retention'], label: 'History retention', type: 'text',
    help: 'How far back rolled-up statistics are kept.' },
  { path: ['stats', 'recent_limit'], label: 'Recent connections kept', type: 'number' },
  { path: ['stats', 'prometheus'], label: 'Expose /metrics', type: 'bool',
    help: 'Unauthenticated, on the panel listener. Counters only, no names or addresses.' },
  { path: ['stats', 'db_path'], label: 'History database', type: 'text',
    help: 'Empty keeps statistics in memory only, losing them on restart.' },
  { path: ['stats', 'geoip_path'], label: 'GeoIP database', type: 'text',
    help: 'Optional MaxMind GeoLite2 Country file, for the per-country breakdown.' },
];

const PANEL_FIELDS = [
  { path: ['panel', 'enabled'], label: 'Panel enabled', type: 'bool', restart: true },
  { path: ['panel', 'listen'], label: 'Panel address', type: 'text', restart: true,
    help: 'The panel serves plain HTTP. Keep it on 127.0.0.1 and reach it over an SSH tunnel, or put TLS in front.' },
  { path: ['panel', 'admin_user'], label: 'Administrator user', type: 'text' },
  { path: ['panel', 'session_ttl'], label: 'Session lifetime', type: 'text' },
];

const ROUTE_GROUPS = [
  { title: 'Connection', fields: [
    { path: ['enabled'], label: 'Enabled', type: 'bool', restart: true },
    { path: ['listen'], label: 'Listen on', type: 'text', restart: true },
    { path: ['proto'], label: 'Protocol', type: 'select', options: ['tcp', 'udp'], restart: true },
    { path: ['backend'], label: 'Backend', type: 'text', help: 'The game server this route relays to.' },
    { path: ['proxy_protocol'], label: 'PROXY header', type: 'select', options: ['none', 'first', 'every'],
      help: 'Geyser wants "first": it reads the header on the opening datagram and expects raw RakNet after it.' },
    { path: ['raknet'], label: 'RakNet filtering', type: 'bool',
      help: 'Drop datagrams that cannot begin a Bedrock conversation before allocating any state.' },
    { path: ['hostnames'], label: 'Hostnames', type: 'list',
      help: 'Comma-separated. Empty accepts any address. A leading *. wildcard is allowed.' },
    { path: ['rewrite_host'], label: 'Rewrite host', type: 'text',
      help: 'Replaces the address in the handshake sent upstream. Empty relays the client bytes untouched.' },
  ] },
  { title: 'Status and offline banner', fields: [
    { path: ['status', 'mode'], label: 'Ping handling', type: 'select', options: ['cache', 'passthrough'],
      help: 'Answering pings at the proxy is what stops a ping flood reaching the backend.' },
    { path: ['status', 'refresh'], label: 'MOTD refresh', type: 'text' },
    { path: ['status', 'timeout'], label: 'Probe timeout', type: 'text' },
    { path: ['status', 'failures_to_offline'], label: 'Failures before offline', type: 'number',
      help: 'More than one avoids flapping on a single dropped packet.' },
    { path: ['status', 'offline', 'motd'], label: 'Offline MOTD', type: 'text',
      help: 'Shown in the server list while the backend is down. Section-sign colour codes work.' },
    { path: ['status', 'offline', 'kick'], label: 'Offline kick message', type: 'text',
      help: 'Shown to someone who tries to join while the backend is down.' },
    { path: ['status', 'offline', 'version_name'], label: 'Offline version label', type: 'text',
      help: 'Empty echoes the client own version, so the entry looks joinable and the player reads the MOTD.' },
    { path: ['status', 'offline', 'max_players'], label: 'Offline slot count', type: 'number' },
  ] },
  { title: 'Limits', fields: [
    { path: ['limits', 'max_conns_per_ip'], label: 'Max per address', type: 'number',
      help: 'A ping and a join each take a slot. This is also the control that refuses most of a connection flood.' },
    { path: ['limits', 'max_conns'], label: 'Max on this route', type: 'number', help: 'Zero disables the cap.' },
    { path: ['limits', 'handshake_timeout'], label: 'Handshake timeout', type: 'text' },
    { path: ['limits', 'dial_timeout'], label: 'Backend dial timeout', type: 'text' },
    { path: ['limits', 'idle_timeout'], label: 'UDP idle timeout', type: 'text' },
    { path: ['limits', 'pong_per_second'], label: 'Pong replies per second', type: 'number',
      help: 'Bedrock clients ping much harder than once a second while the server list is open.' },
    { path: ['limits', 'allow'], label: 'Allow list', type: 'list',
      help: 'Comma-separated addresses or CIDRs. Empty allows everyone.' },
    { path: ['limits', 'deny'], label: 'Deny list', type: 'list', help: 'Evaluated before the allow list.' },
  ] },
];

function valueAt(obj, path) {
  let cur = obj;
  for (const key of path) {
    if (cur === null || cur === undefined) return undefined;
    cur = cur[key];
  }
  return cur;
}

// The form holds every value as text, and comparing rendered strings is what
// decides whether a field is dirty — so rendering has to be one function used
// by both sides.
function displayValue(v, type) {
  if (v === undefined || v === null) return type === 'bool' ? false : '';
  if (type === 'list') return Array.isArray(v) ? v.join(', ') : '';
  if (type === 'bool') return !!v;
  return String(v);
}

function fieldId(path) { return 'cfg-' + path.join('-'); }

function renderField(f, path, value) {
  const id = fieldId(path);
  const shown = displayValue(value, f.type);
  let input;

  if (f.type === 'bool') {
    input = '<input type="checkbox" id="' + id + '"' + (shown ? ' checked' : '') + '>';
  } else if (f.type === 'select') {
    const opts = f.options.map((o) =>
      '<option value="' + esc(o) + '"' + (o === shown ? ' selected' : '') + '>' +
      esc(o) + '</option>').join('');
    input = '<select id="' + id + '">' + opts + '</select>';
  } else {
    const kind = f.type === 'number' ? 'number' : 'text';
    input = '<input type="' + kind + '" id="' + id + '" value="' + esc(String(shown)) + '">';
  }

  const note = f.help ? '<span class="field-help">' + esc(f.help) + '</span>' : '';
  const flag = f.restart
    ? '<span class="field-flag" title="Changing this needs a restart">restart</span>' : '';

  return '<div class="field" data-path="' + esc(JSON.stringify(path)) +
    '" data-type="' + f.type + '">' +
    '<label for="' + id + '">' + esc(f.label) + flag + '</label>' +
    input + note + '</div>';
}

function renderGroup(title, body) {
  return '<section class="settings-group"><h3>' + title + '</h3>' + body + '</section>';
}

function renderSettings(cfg) {
  const parts = [];

  parts.push(renderGroup('Server', '<div class="fields">' +
    GLOBAL_FIELDS.map((f) => renderField(f, f.path, valueAt(cfg, f.path))).join('') + '</div>'));

  parts.push(renderGroup('Panel', '<div class="fields">' +
    PANEL_FIELDS.map((f) => renderField(f, f.path, valueAt(cfg, f.path))).join('') + '</div>'));

  (cfg.routes || []).forEach((route, i) => {
    const groups = ROUTE_GROUPS.map((g) =>
      '<h4>' + esc(g.title) + '</h4><div class="fields">' +
      g.fields.map((f) => renderField(f, ['routes', String(i)].concat(f.path), valueAt(route, f.path))).join('') +
      '</div>').join('');

    const off = route.enabled === false ? ' <span class="field-flag">disabled</span>' : '';
    parts.push(renderGroup('Route: ' + esc(route.name || '(unnamed)') + off, groups));
  });

  $('settings-form').innerHTML = parts.join('');

  // Snapshot what was actually rendered, so "changed" means changed by the
  // person looking at it rather than merely different from some default.
  state.settingsOriginal = {};
  document.querySelectorAll('#settings-form .field').forEach((el) => {
    state.settingsOriginal[el.dataset.path] = readField(el);
  });
  markSettingsClean();
}

function readField(el) {
  const input = el.querySelector('input, select');
  if (el.dataset.type === 'bool') return input.checked;
  return input.value;
}

// Turns the form's text back into the type the file expects. Numbers must not
// be sent as strings: the document would gain a quoted value that no longer
// reads as a number.
function coerce(type, raw) {
  if (type === 'bool') return !!raw;
  if (type === 'number') {
    const n = Number(raw);
    if (!Number.isFinite(n)) throw new Error('not a number');
    return n;
  }
  if (type === 'list') {
    return String(raw).split(',').map((s) => s.trim()).filter((s) => s !== '');
  }
  return String(raw);
}

function collectEdits() {
  const edits = [];
  document.querySelectorAll('#settings-form .field').forEach((el) => {
    const key = el.dataset.path;
    const now = readField(el);
    if (now === state.settingsOriginal[key]) return;
    edits.push({ path: JSON.parse(key), value: coerce(el.dataset.type, now) });
  });
  return edits;
}

function markSettingsDirty() {
  let n = 0;
  try {
    n = collectEdits().length;
  } catch (err) {
    setSettingsStatus(err.message, 'bad');
    return;
  }
  $('settings-save').disabled = n === 0;
  $('settings-reset').disabled = n === 0;
  setSettingsStatus(n > 0 ? n + (n === 1 ? ' change pending' : ' changes pending') : '', '');
}

function markSettingsClean() {
  $('settings-save').disabled = true;
  $('settings-reset').disabled = true;
}

function setSettingsStatus(text, tone) {
  const el = $('settings-status');
  el.textContent = text;
  el.className = 'status ' + tone;
}

async function saveSettings() {
  let edits;
  try {
    edits = collectEdits();
  } catch (err) {
    setSettingsStatus(err.message, 'bad');
    return;
  }
  if (edits.length === 0) return;

  $('settings-save').disabled = true;
  setSettingsStatus('Saving...', '');
  try {
    const res = await api('/api/config', { method: 'PATCH', body: JSON.stringify({ edits }) });
    // Re-read rather than assume: the file on disk is now the truth, and it
    // may differ from the form if a value was normalised on the way in.
    await loadConfig();
    if (res.status === 'applied') setSettingsStatus('Saved and applied to the running proxy.', 'ok');
    else setSettingsStatus(res.detail || 'Saved; a restart is needed to apply it.', 'warn');
  } catch (err) {
    setSettingsStatus(err.message, 'bad');
    $('settings-save').disabled = false;
  }
}

async function loadConfig() {
  const cfg = await api('/api/config');
  state.configOriginal = cfg.yaml;
  $('config-editor').value = cfg.yaml;
  $('config-path').textContent = cfg.path;
  setStatus('', '');

  const problems = $('config-problems');
  const list = (cfg.problems || []).slice();
  if (cfg.error) list.push(cfg.error);
  if (list.length) {
    problems.innerHTML = list.map((p) => '<p>' + esc(p) + '</p>').join('');
    problems.hidden = false;
  } else {
    problems.hidden = true;
  }

  if (cfg.config) {
    state.config = cfg.config;
    renderSettings(cfg.config);
  } else {
    // An unparseable file has no fields to show, and the raw editor is exactly
    // what is needed at that point — so go there rather than leaving a blank
    // form that cannot explain itself.
    $('settings-form').innerHTML =
      '<p class="empty">This file could not be parsed, so it cannot be shown as fields. ' +
      'Fix it in the raw editor.</p>';
    markSettingsClean();
    setConfigMode('raw');
  }
}

function setConfigMode(mode) {
  document.querySelectorAll('#config-modes button').forEach((b) => {
    b.classList.toggle('active', b.dataset.mode === mode);
  });
  $('config-pane-form').hidden = mode !== 'form';
  $('config-pane-raw').hidden = mode !== 'raw';
}

function setStatus(text, tone) {
  const el = $('config-status');
  el.textContent = text;
  el.className = `status ${tone}`;
}

async function saveConfig() {
  const btn = $('config-save');
  btn.disabled = true;
  setStatus('Saving…', '');
  try {
    const res = await api('/api/config', {
      method: 'PUT',
      body: JSON.stringify({ yaml: $('config-editor').value }),
    });
    state.configOriginal = $('config-editor').value;
    if (res.status === 'applied') {
      setStatus('Saved and applied to the running proxy.', 'ok');
    } else {
      setStatus(res.detail || 'Saved; a restart is needed to apply it.', 'warn');
    }
  } catch (err) {
    setStatus(err.message, 'bad');
  } finally {
    btn.disabled = false;
  }
}

/* ---- Live stream ---------------------------------------------------- */

function connectStream() {
  if (state.stream) state.stream.close();

  const es = new EventSource('/api/live');
  state.stream = es;

  es.onopen = () => setLive('on', 'live');
  es.onmessage = (ev) => {
    try { renderOverview(JSON.parse(ev.data)); } catch { /* a partial frame; the next one will do */ }
  };
  es.onerror = () => {
    // EventSource reconnects on its own; say so rather than looking frozen.
    setLive('off', 'reconnecting');
  };
}

function setLive(cls, text) {
  const el = $('live-state');
  el.className = `live ${cls}`;
  el.lastChild.textContent = ` ${text}`;
}

/* ---- Navigation ----------------------------------------------------- */

const loaders = {
  overview: loadHosts,
  routes: async () => state.overview && renderRoutes(state.overview.routes),
  history: loadHistory,
  versions: loadVersions,
  players: loadPlayers,
  connections: loadConnections,
  config: loadConfig,
};

function show(view) {
  state.view = view;
  for (const btn of $('tabs').children) btn.classList.toggle('active', btn.dataset.view === view);
  for (const section of document.querySelectorAll('.view')) {
    section.hidden = section.id !== `view-${view}`;
  }
  location.hash = view;
  const load = loaders[view];
  if (load) load().catch((err) => console.error(view, err));
}

/* ---- Session -------------------------------------------------------- */

function showLogin(hint) {
  if (state.stream) { state.stream.close(); state.stream = null; }
  $('app').hidden = true;
  $('login').hidden = false;
  if (hint) $('login-hint').textContent = hint;
  $('login-pass').focus();
}

function showApp() {
  $('login').hidden = true;
  $('app').hidden = false;
  connectStream();
  show(location.hash.replace('#', '') in loaders ? location.hash.replace('#', '') : 'overview');
  // Refresh the slower panels periodically; the live stream only carries the
  // overview payload.
  setInterval(() => {
    // Config is excluded, not merely guarded: reloading it replaces the form
    // fields and the raw editor with what is on disk, so a periodic refresh
    // deletes whatever is half-typed. The file does not change on its own, and
    // the tab re-reads it every time it is opened.
    const skip = ['overview', 'history', 'config'];
    if (!skip.includes(state.view) && loaders[state.view]) {
      loaders[state.view]().catch(() => {});
    }
  }, 5000);
}

async function boot() {
  try {
    const s = await api('/api/session');
    if (s.authenticated) {
      state.csrf = s.csrf;
      showApp();
      return;
    }
    showLogin(s.configured
      ? 'Sign in to view the dashboard.'
      : 'No administrator password is set yet. Run: elixirguard admin passwd');
  } catch {
    showLogin();
  }
}

/* ---- Wiring --------------------------------------------------------- */

$('login-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const err = $('login-error');
  err.hidden = true;
  try {
    const res = await api('/api/login', {
      method: 'POST',
      body: JSON.stringify({ username: $('login-user').value, password: $('login-pass').value }),
    });
    state.csrf = res.csrf;
    $('login-pass').value = '';
    showApp();
  } catch (e) {
    err.textContent = e.message;
    err.hidden = false;
  }
});

$('logout').addEventListener('click', async () => {
  try { await api('/api/logout', { method: 'POST', body: '{}' }); } catch { /* signing out locally is enough */ }
  state.csrf = null;
  showLogin('Signed out.');
});

$('tabs').addEventListener('click', (ev) => {
  const btn = ev.target.closest('button[data-view]');
  if (btn) show(btn.dataset.view);
});

$('conn-filter').addEventListener('input', renderConnections);
$('history-range').addEventListener('change', () => loadHistory().catch((e) => console.error(e)));
$('config-save').addEventListener('click', saveConfig);
$('config-reset').addEventListener('click', () => {
  $('config-editor').value = state.configOriginal;
  setStatus('Changes discarded.', '');
});

$('config-modes').addEventListener('click', (ev) => {
  const btn = ev.target.closest('button[data-mode]');
  if (btn) setConfigMode(btn.dataset.mode);
});

// Delegated, because the form is rebuilt from the schema on every load and
// per-input listeners would be re-bound each time.
$('settings-form').addEventListener('input', markSettingsDirty);
$('settings-form').addEventListener('change', markSettingsDirty);

$('settings-save').addEventListener('click', saveSettings);
$('settings-reset').addEventListener('click', () => {
  if (state.config) renderSettings(state.config);
  setSettingsStatus('Changes discarded.', '');
});

// Redraw the charts on resize: the SVG is laid out in pixels, so a stretched
// viewBox would distort the lines instead of reflowing them.
let resizeTimer;
window.addEventListener('resize', () => {
  clearTimeout(resizeTimer);
  resizeTimer = setTimeout(() => state.overview && renderOverview(state.overview), 150);
});

boot();
