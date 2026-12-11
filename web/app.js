/* IPv6 Readiness — GUI (vanilla JS, нэмэлт сангүй)
   Хуудсууд: #/new · #/run/<id> · #/report/<id> · #/device/<id>/<mid> · #/na/<id>/<n> · #/history */
'use strict';

const $ = (s, el = document) => el.querySelector(s);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
async function api(url, opts) {
  const r = await fetch(url, opts);
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || `HTTP ${r.status}`);
  return j;
}
// RFC дугаарыг дэлгэцэнд харуулахгүй (системийн дотор чадварын шалгалтад хэрэглэгдсээр)
const cleanReq = (t) => String(t ?? '').replace(/\s*\[[^\]]*(?:RFC|STD)[^\]]*\](?:\s*(?:and|or|,)\s*\[[^\]]*(?:RFC|STD)[^\]]*\])*/gi, '').replace(/\s*\((?:RFC|STD)\s?\d+[^)]*\)/gi, '').replace(/\s*,\s*(?:RFC|STD)\s?\d+(?:\s*,\s*(?:RFC|STD)\s?\d+)*\s*\]/gi, '').replace(/\s{2,}/g, ' ').trim();
const post = (url, body) => api(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
function toast(msg) { const t = $('#toast'); t.textContent = msg; t.style.display = 'block'; clearTimeout(t._h); t._h = setTimeout(() => (t.style.display = 'none'), 2600); }

const I = {
  plus: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M12 5v14M5 12h14"/></svg>',
  file: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"/><path d="M14 3v6h6"/></svg>',
  lock: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>',
  arrow: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12h14M13 6l6 6-6 6"/></svg>',
  down: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 4v12M6 10l6 6 6-6M5 20h14"/></svg>',
  back: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M19 12H5M11 6l-6 6 6 6"/></svg>',
  check: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12l5 5L19 7"/></svg>',
  x: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18"/></svg>',
  info: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 8h.01M11 12h1v5h1"/></svg>',
};

/* ---------- төлөвийн чипүүд */
function resultChip(r) {
  if (r.level === 'Optional' && (r.status === 'FAIL' || r.status === 'Insufficient data')) return '<span class="chip fix">Recommended</span>';
  if (r.status === 'PASS') return '<span class="chip ok">PASS</span>';
  if (r.status === 'FAIL') return '<span class="chip bad">FAIL · feature missing</span>';
  return `<span class="chip na">${esc(r.status)}</span>`;
}
function verdictChip(v) {
  if (!v) return '';
  const c = v === 'Supported' ? 'ok' : v === 'Unsupported' ? 'bad' : 'na';
  return `<span class="chip ${c}"><span class="dot"></span>${esc(v)}</span>`;
}
function collChip(d) {
  const s = d.status;
  if (s === 'pending') return '<span class="chip na">Queued</span>';
  if (s === 'collecting') return '<span class="chip run"><span class="spin" aria-hidden="true"></span>Loading</span>';
  if (s === 'collected') return '<span class="chip ok">Collected</span>';
  if (s === 'manual') return '<span class="chip na">Manual check</span>';
  return `<span class="chip bad">${esc(d.status_text || s)}</span>`;
}

/* ---------- төлөв */
const LEGACY_LEVEL = { '\u0417\u0430\u0430\u0432\u0430\u043b': 'Mandatory', '\u041d\u04e9\u0445\u0446\u04e9\u043b\u0442': 'Conditional', '\u0421\u043e\u043d\u0433\u043e\u043b\u0442\u043e\u0442': 'Optional' };
const NA = (t = {}) => t['Not assessed'] ?? t['\u04ae\u043d\u044d\u043b\u044d\u0433\u0434\u044d\u044d\u0433\u04af\u0439'] ?? 0;   // хуучин (монгол) тайлан
const ENGINE = { salt: 'Salt (salt-sproxy)', netmiko: 'Netmiko', replay: 'Test — saved output' };
const S = { yaml: '', fileName: '', val: null, roleSrc: 'auto', nbUrl: '', nbToken: '', nbInsecure: false,
  engine: 'salt', workers: 3, runId: null };
let poll = null;

/* ---------- топ бар */
function tick() {
  const d = new Date();
  $('#clock').textContent = d.toLocaleTimeString('mn-MN', { hour: '2-digit', minute: '2-digit', hour12: false });
  $('#today').textContent = d.toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric' });
}
async function refreshLast() {
  try {
    const runs = await api('/api/runs');
    $('#lastRun').textContent = runs[0] ? runs[0].started.slice(11, 16) : '—';
    if (!S.runId && runs[0]) S.runId = runs[0].id;
    setTabs(currentTab());
  } catch { /* сервер унтарсан */ }
}
function currentTab() { return (location.hash.split('/')[1] || 'new'); }
function setTabs(active) {
  for (const a of document.querySelectorAll('.tabs a')) a.classList.toggle('on', a.dataset.tab === active || (['device', 'list', 'na'].includes(active) && a.dataset.tab === 'report'));
  const r = $('#tabRun'), p = $('#tabReport');
  if (S.runId) { r.href = `#/run/${S.runId}`; p.href = `#/report/${S.runId}`; r.classList.remove('off'); p.classList.remove('off'); }
}

/* ---------- чиглүүлэгч */
function route() {
  clearInterval(poll);
  const [, page, a, b] = location.hash.split('/');
  if (a && /^\d{8}-\d{6}$/.test(a)) S.runId = a;
  setTabs(page || 'new');
  if (page === 'run' && a) return viewRun(a);
  if (page === 'report' && a) return viewReport(a);
  if (page === 'list' && a) return viewList(a, b || 'all');
  if (page === 'device' && a && b) return viewDevice(a, b);
  if (page === 'na' && a && b !== undefined) return viewNA(a, +b);
  if (page === 'history') return viewHistory();
  return viewNew();
}
window.addEventListener('hashchange', route);

function panelHead(eyebrow, title, badge = '', right = '') {
  return `<div class="ph"><div>${eyebrow ? `<div class="eyebrow">${eyebrow}</div>` : ''}<h2>${title}${badge ? ` <span class="badge">${badge}</span>` : ''}</h2></div>${right}</div>`;
}

/* =================================================================== 1. ШИНЭ ҮНЭЛГЭЭ */
function viewNew() {
  if (S.engine === 'netmiko') S.engine = 'salt';
  $('#view').innerHTML = `
  <div class="grid">
    <section class="panel c4" aria-labelledby="h1">
      ${panelHead('', '<span id="h1">Device inventory</span>')}
      <div class="stack">
        <label class="opt on"><input type="radio" name="src" checked><div><div class="t">dev.yaml</div></div></label>
        <label class="opt dis"><input type="radio" name="src" disabled><div><div class="t">Asset (Excel)</div></div></label>
        <label class="opt dis"><input type="radio" name="src" disabled><div><div class="t">NetBox</div></div></label>
      </div>
    </section>

    <section class="panel c4" aria-labelledby="h2">
      ${panelHead('', '<span id="h2">Upload dev.yaml</span>', '', `<button class="round" type="button" id="btnSample" aria-label="Load sample dev.yaml" title="Load sample">${I.plus}</button>`)}
      <div class="stack">
        <div class="drop" id="drop">
          <div class="filecard" id="fileCard">
            <div class="ficon">${I.file}</div>
            <div style="text-align:left;min-width:0"><div style="font-weight:700" id="fname">No file selected</div><div class="sub" id="fmeta">Drop a file here or choose one</div></div>
          </div>
          <div class="row" style="justify-content:center;margin-top:12px">
            <label class="btn" for="fileIn">Choose file</label>
            <input id="fileIn" type="file" accept=".yaml,.yml,.txt" hidden>
            <button class="btn" type="button" id="btnSample2">Load sample</button>
          </div>
        </div>
        <div><label class="lbl" for="yamlText">Content (editable)</label>
        <textarea class="field" id="yamlText" spellcheck="false" placeholder="devices:&#10;  - ip: 10.0.0.1&#10;    ssh: 22&#10;    username: audit&#10;    pass: …&#10;    vendor: cisco"></textarea></div>
      </div>
    </section>

    <section class="panel c4" aria-labelledby="h3">
      ${panelHead('', '<span id="h3">RIPE-772 section</span>')}
      <div class="stack">
        <label class="opt ${S.roleSrc === 'auto' ? 'on' : ''}"><input type="radio" name="role" value="auto" ${S.roleSrc === 'auto' ? 'checked' : ''}>
          <div><div class="t">Automatic</div></div></label>
        <label class="opt ${S.roleSrc === 'netbox' ? 'on' : ''}"><input type="radio" name="role" value="netbox" ${S.roleSrc === 'netbox' ? 'checked' : ''}>
          <div><div class="t">NetBox role</div></div></label>
        <div id="nbBox" class="stack" ${S.roleSrc === 'netbox' ? '' : 'hidden'}>
          <div><label class="lbl" for="nbUrl">NetBox URL</label><input class="field" id="nbUrl" placeholder="https://netbox.example.com" value="${esc(S.nbUrl)}"></div>
          <div><label class="lbl" for="nbTok">API token (read-only)</label><input class="field" id="nbTok" type="password" autocomplete="off" value="${esc(S.nbToken)}"></div>
          <label class="note"><input type="checkbox" id="nbIns" ${S.nbInsecure ? 'checked' : ''}> Skip TLS certificate check (lab)</label>
        </div>
      </div>
    </section>

    <section class="panel c8" aria-labelledby="h4">
      ${panelHead('', '<span id="h4">Validation</span>', '<span id="valBadge">waiting</span>')}
      <div id="valList" class="list"><div class="empty">Upload dev.yaml to validate each device here.</div></div>
    </section>

    <section class="panel c4" aria-labelledby="h5">
      ${panelHead('', '<span id="h5">Run assessment</span>')}
      <div class="stack">
        <div><label class="lbl" for="engine">Collection engine</label>
          <select class="field" id="engine">
            <option value="salt" ${S.engine === 'salt' ? 'selected' : ''}>Salt (salt-sproxy)</option>
            <option value="replay" ${S.engine === 'replay' ? 'selected' : ''}>Test — saved output</option>
          </select></div>
        <div><label class="lbl" for="workers">Concurrent devices</label><input class="field" id="workers" type="number" min="1" max="20" value="${S.workers}"></div>
        <button class="btn primary" type="button" id="btnStart" disabled>Start assessment ${I.arrow}</button>
        <div id="startErr" class="err" role="alert"></div>
      </div>
    </section>
  </div>`;

  const ta = $('#yamlText');
  ta.value = S.yaml;
  let h;
  ta.addEventListener('input', () => { S.yaml = ta.value; clearTimeout(h); h = setTimeout(validate, 350); });
  $('#fileIn').addEventListener('change', (e) => e.target.files[0] && readFile(e.target.files[0]));
  const drop = $('#drop');
  drop.addEventListener('dragover', (e) => { e.preventDefault(); drop.classList.add('hover'); });
  drop.addEventListener('dragleave', () => drop.classList.remove('hover'));
  drop.addEventListener('drop', (e) => { e.preventDefault(); drop.classList.remove('hover'); e.dataTransfer.files[0] && readFile(e.dataTransfer.files[0]); });
  for (const id of ['#btnSample', '#btnSample2']) $(id).addEventListener('click', loadSample);
  for (const r of document.querySelectorAll('input[name=role]')) r.addEventListener('change', () => { S.roleSrc = r.value; viewNew(); });
  $('#nbUrl') && $('#nbUrl').addEventListener('input', (e) => (S.nbUrl = e.target.value));
  $('#nbTok') && $('#nbTok').addEventListener('input', (e) => (S.nbToken = e.target.value));
  $('#nbIns') && $('#nbIns').addEventListener('change', (e) => (S.nbInsecure = e.target.checked));
  $('#engine').addEventListener('change', (e) => (S.engine = e.target.value));
  $('#workers').addEventListener('change', (e) => (S.workers = +e.target.value || 3));
  $('#btnStart').addEventListener('click', startRun);
  if (S.yaml) { setFile(S.fileName || 'dev.yaml', S.yaml); validate(); }
}

function setFile(name, text) {
  S.fileName = name;
  $('#fname').textContent = name;
  $('#fmeta').textContent = `${(new Blob([text]).size / 1024).toFixed(1)} KB · ${text.split('\n').length} lines`;
}
function readFile(f) {
  const r = new FileReader();
  r.onload = () => { S.yaml = r.result; $('#yamlText').value = S.yaml; setFile(f.name, S.yaml); validate(); };
  r.readAsText(f);
}
async function loadSample() {
  const s = await api('/api/sample');
  S.yaml = s.yaml; $('#yamlText').value = s.yaml; setFile(s.name, s.yaml);
  S.engine = 'replay'; $('#engine').value = 'replay';
  validate();
  toast('Sample loaded — "Test" engine selected');
}

async function validate() {
  if (!S.yaml.trim()) { S.val = null; $('#btnStart').disabled = true; return; }
  try { S.val = await post('/api/validate', { yaml: S.yaml }); } catch (e) { $('#valList').innerHTML = `<div class="err">${esc(e.message)}</div>`; return; }
  const v = S.val;
  const errs = v.problems.filter((p) => p.level === 'ERROR'), warns = v.problems.filter((p) => p.level !== 'ERROR');
  const pl = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;
  $('#valBadge').textContent = `${v.devices.length} ready · ${pl(errs.length, 'error')} · ${pl(warns.length, 'warning')}`;
  const rows = v.devices.map((d, i) => `
    <div class="item" style="grid-template-columns:28px minmax(120px,1.2fr) minmax(90px,.8fr) 60px minmax(80px,.8fr) auto">
      <span class="meta">${i + 1}</span>
      <span class="mono">${esc(d.host)}</span>
      <span>${esc(d.vendor)}${d.role ? ` <span class="meta">· ${esc(d.role)}</span>` : ''}</span>
      <span class="meta">${d.ssh_enabled ? ':' + esc(d.port) : '—'}</span>
      <span class="meta">${esc(d.username)}</span>
      ${d.ssh_enabled ? `<span class="row" style="gap:6px"><span class="iconbtn ok" title="Ready">${I.check}</span></span>` : '<span class="chip na">Manual check</span>'}
    </div>`).join('');
  const probs = v.problems.map((p) => `
    <div class="item" style="grid-template-columns:auto minmax(0,1fr)">
      <span class="chip ${p.level === 'ERROR' ? 'bad' : 'fix'}">${p.level === 'ERROR' ? 'Error' : 'Warning'}</span>
      <span><b class="mono">${esc(p.where || 'file')}</b> — ${esc(p.text)} <span class="meta">${esc(p.hint || '')}</span></span>
    </div>`).join('');
  $('#valList').innerHTML = (rows + probs) || '<div class="empty">No devices found</div>';
  $('#btnStart').disabled = !v.ok || v.devices.length === 0;
}

async function startRun() {
  $('#btnStart').disabled = true; $('#startErr').textContent = '';
  try {
    const body = { yaml: S.yaml, engine: S.engine, workers: S.workers };
    if (S.roleSrc === 'netbox') Object.assign(body, { netbox_url: S.nbUrl, netbox_token: S.nbToken, netbox_insecure: S.nbInsecure });
    const { id } = await post('/api/runs', body);
    S.runId = id; S.yaml = ''; S.val = null; S.nbToken = '';
    location.hash = `#/run/${id}`;
  } catch (e) { $('#startErr').textContent = e.message; $('#btnStart').disabled = false; }
}

/* =================================================================== 2. ЯВЦ */
async function viewRun(id) {
  $('#view').innerHTML = `
  <div class="grid">
    <section class="panel c12" id="runHead"><div class="empty">Loading…</div></section>
    <section class="panel c12" id="procPanel" hidden></section>
    <section class="panel c12" id="devPanel" hidden><div class="dtab" id="devList" role="table" aria-label="Devices"></div></section>
  </div>`;
  let rep = null;
  const load = async () => {
    let s;
    try { s = await api(`/api/runs/${id}/state`); } catch (e) { $('#runHead').innerHTML = `<div class="err">${esc(e.message)}</div>`; return clearInterval(poll); }
    renderRun(s, rep);
    if (s.status !== 'running') {
      clearInterval(poll); refreshLast();
      if (s.status === 'done' && !rep) {                 // дүгнэлтийг Tech Report руу холбохын тулд
        try { rep = await api(`/api/runs/${id}/report`); renderRun(s, rep); } catch { /* тайлангүй */ }
      }
    }
  };
  await load();
  poll = setInterval(load, 400);
}

// Явцын мөрөөс Tech Report дахь тухайн төхөөрөмжийн хуудас руу
function reportLink(id, key, d, rep) {
  if (!rep || !d.verdict) return '';
  if (d.verdict !== 'Not assessed') return key.startsWith('pre') ? '' : `#/device/${esc(id)}/${esc(key)}`;
  const i = rep.not_assessed.findIndex((x) => (x.mid ? x.mid === key : x.name === d.name && (x.host || '') === (d.host || '')));
  return i < 0 ? '' : `#/na/${esc(id)}/${i}`;
}

const DCOLS = [['Device', 'name · IP'], ['Vendor', 'dev.yaml'], ['Progress', 'commands run'], ['Started', 'time'],
  ['Finished', 'time'], ['Duration', 'seconds'], ['Collection', '1. Config'], ['Verdict', '2. Readiness · click to open']];

function renderRun(s, rep) {
  const running = s.status === 'running';
  const devs = Object.entries(s.devices).map(([mid, d]) =>       // тасарсан үнэлгээнд спиннер эргэлдэхгүй
    [mid, !running && ['pending', 'collecting'].includes(d.status) ? { ...d, status: 'stopped', status_text: 'Interrupted' } : d]);
  const done = devs.filter(([, d]) => !['pending', 'collecting'].includes(d.status)).length;
  const live = running ? devs.filter(([, d]) => d.status === 'collecting') : [];
  const order = { config: 0, readiness: 1, report: 2, done: 3 };
  const st = order[s.stage] ?? 0;
  const pct = s.status === 'done' ? 100 : Math.round((done / Math.max(devs.length, 1)) * 70 + st * 10);
  const sub1 = running && st === 0 ? (devs.length ? `${done}/${devs.length} · accessing ${live.length} devices` : 'Reading dev.yaml') : ENGINE[s.engine] || s.engine;
  const sub2 = running && st === 1 ? 'Comparing' : 'Current ↔ Required';
  const sub3 = running && st === 2 ? 'Generating report' : 'Tech Report';
  const step = (n, t, d) => `<div class="step ${st > n - 1 ? 'done' : st === n - 1 ? 'on' : ''}"><div class="n">${st > n - 1 ? '✓' : st === n - 1 && running ? '<span class="spin"></span>' : n}</div><div><div style="font-weight:700">${t}</div><div class="sub">${esc(d)}</div></div></div>`;

  // Одоо хаана явж байна
  // Одоо юу хийж байна (нэг мөр); төхөөрөмж бүрийн алхам доорх "Process" хэсэгт
  const now = running
    ? `<div class="now"><div class="nowtext"><span class="spin" aria-hidden="true"></span>${esc(live.length ? `Accessing ${live.length} device${live.length === 1 ? '' : 's'}: ${live.map(([, d]) => d.name).join(', ')}` : s.now || (st === 0 ? 'Reading dev.yaml' : 'Processing'))}</div></div>`
    : '';

  $('#runHead').innerHTML = `
    ${panelHead(`Assessment · ${esc(s.id)}`, s.status === 'done' ? 'Assessment complete' : s.status === 'error' ? 'An error occurred' : s.status === 'interrupted' ? 'Assessment interrupted' : 'Assessment in progress',
      esc(ENGINE[s.engine] || s.engine), s.status === 'done' ? `<a class="btn primary" href="#/report/${esc(s.id)}">View Tech Report ${I.arrow}</a>` : '')}
    <div class="stack">
      <div class="steps">${step(1, 'Config', sub1)}${step(2, 'RIPE-772 Readiness', sub2)}${step(3, 'Report', sub3)}</div>
      <div class="row"><div class="bar" style="flex:1"><i style="width:${pct}%"></i></div><b>${pct}%</b></div>
      ${now}
      ${s.error ? `<div class="err">${esc(s.error)}</div>` : ''}
      <div class="sub">Input: ${esc(s.inventory)} · Started: ${esc(s.started)}${s.finished ? ' · Finished: ' + esc(s.finished) : ''}</div>
    </div>`;

  renderProcess(devs, running);
  $('#devPanel').hidden = !devs.length;                 // төхөөрөмж байхгүй үед "0/0" хоосон хэсэг харуулахгүй
  const cell = (i, html, cls = '') => `<div class="dc ${cls}" role="cell" data-l="${DCOLS[i][0]}">${html}</div>`;
  $('#devList').innerHTML =
    `<div class="drow dhead" role="row">${DCOLS.map(([t, h]) => `<div role="columnheader"><div class="dt">${t}</div><div class="dh">${h}</div></div>`).join('')}</div>` +
    devs.map(([key, d]) => {
      const pr = d.total ? Math.round((d.n || 0) / d.total * 100) : 0;
      const busy = d.status === 'collecting', got = d.status === 'collected';
      const prog = busy || got
        ? `<div class="bar"><i style="width:${got ? 100 : pr}%"></i></div><div class="meta">${busy && d.phase ? esc(d.phase) + ' · ' : ''}${got ? d.total : d.n || 0}/${d.total || '?'} commands</div>`
        : `<div class="meta clamp" title="${esc(d.error || '')}">${esc(d.error || '—')}</div>`;
      const href = reportLink(s.id, key, d, rep);
      const verdict = !d.verdict ? '<span class="meta">—</span>'
        : href ? `<a class="vlink" href="${href}" aria-label="${esc(d.name)}: ${esc(d.verdict)} — open in Tech Report">${verdictChip(d.verdict)}<span class="vgo" aria-hidden="true">${I.arrow}</span></a>`
        : verdictChip(d.verdict);
      return `<div class="drow ${busy ? 'loading' : ''}" role="row">
        ${cell(0, `<div class="name">${esc(d.name)}</div>${d.host && d.host !== d.name ? `<div class="meta mono">${esc(d.host)}</div>` : ''}`)}
        ${cell(1, esc(d.vendor || '—'), 'meta')}
        ${cell(2, prog)}
        ${cell(3, d.started ? `<b class="mono">${esc(d.started)}</b>` : `<span class="meta">${d.status === 'pending' ? 'Queued' : '—'}</span>`)}
        ${cell(4, d.finished ? `<b class="mono">${esc(d.finished)}</b>` : `<span class="meta">${busy ? '…' : '—'}</span>`)}
        ${cell(5, d.seconds != null ? `${esc(d.seconds)} s` : '<span class="meta">—</span>')}
        ${cell(6, collChip(d))}
        ${cell(7, verdict)}
      </div>`;
    }).join('');
}

/* ---------- Process: төхөөрөмж бүр ямар алхмуудыг дамжиж байгаа */
const PSTEPS = [['input', 'dev.yaml', 'Input check'], ['ssh', 'SSH', 'Connection'], ['auth', 'Privilege', 'Privileged mode'],
  ['collect', 'Collect', 'RIPE-772 commands'], ['compare', 'Compare', 'Current ↔ Required'], ['verdict', 'Verdict', 'RIPE-772']];
const VCLS = { Supported: 'ok', Unsupported: 'bad' };

function renderProcess(devs, running) {
  const panel = $('#procPanel');
  const withSteps = devs.filter(([, d]) => d.steps);
  panel.hidden = !withSteps.length;                    // хуучин үнэлгээнд алхмын мэдээлэл байхгүй
  if (!withSteps.length) return;
  const busy = withSteps.filter(([, d]) => Object.values(d.steps).some((x) => x.s === 'run')).length;
  const icon = (st) => (st === 'ok' ? I.check : st === 'fail' ? '<span aria-hidden="true">✕</span>' : st === 'run' ? '<span class="spin" aria-hidden="true"></span>' : st === 'skip' ? '<span aria-hidden="true">–</span>' : '');
  const row = ([, d]) => {
    const cells = PSTEPS.map(([k, label, sub], i) => {
      const x = (d.steps || {})[k] || {};
      let st = x.s || (running && d.status !== 'stopped' ? 'pend' : 'skip');
      let det = x.d || (st === 'pend' ? 'waiting' : st === 'skip' ? '—' : sub);
      if (k === 'verdict' && x.d) {
        return `<div class="pst v-${VCLS[x.d] || 'na'}"><div class="pdot">${VCLS[x.d] === 'bad' ? '<span aria-hidden="true">!</span>' : VCLS[x.d] ? I.check : '<span aria-hidden="true">–</span>'}</div>
          <div class="plbl">${label}</div><div class="pdet">${verdictChip(x.d)}</div></div>`;
      }
      return `<div class="pst ${st}"><div class="pdot">${icon(st) || i + 1}</div><div class="plbl">${label}</div><div class="pdet" title="${esc(det)}">${esc(det)}</div></div>`;
    }).join('');
    return `<div class="prow"><div class="pdev"><div class="name">${esc(d.name)}</div>${d.host && d.host !== d.name ? `<div class="meta mono">${esc(d.host)}</div>` : ''}</div><div class="psteps">${cells}</div></div>`;
  };
  panel.innerHTML = `${panelHead('', 'Process', running && busy ? `${busy} running` : '')}
    <div class="plist">${withSteps.map(row).join('')}</div>`;
}

/* =================================================================== 3. TECH REPORT */
const KINDS = {
  all: { t: 'Total devices', e: 'All devices' },
  supported: { t: 'Supported', e: 'Supported' },
  unsupported: { t: 'You should replace → devices', e: 'Unsupported · replace' },
  na: { t: 'Not assessed', e: 'Not assessed' },
};

const LEGACY_NA = '\u04ae\u043d\u044d\u043b\u044d\u0433\u0434\u044d\u044d\u0433\u04af\u0439';   // хуучин тайлангийн "Not assessed"
function normReport(r) {
  for (const d of [...(r.devices || []), ...(r.not_assessed || [])]) if (d.verdict === LEGACY_NA) d.verdict = 'Not assessed';
  for (const d of r.not_assessed || []) d.verdict = 'Not assessed';
  if (r.totals && r.totals['Not assessed'] === undefined) r.totals['Not assessed'] = r.totals[LEGACY_NA] ?? (r.not_assessed || []).length;
  if (!r.supported) r.supported = r.deep || (r.devices || []).filter((d) => d.verdict === 'Supported');
  return r;
}

async function loadReport(id) {
  try { return normReport(await api(`/api/runs/${id}/report`)); } catch {
    $('#view').innerHTML = `<div class="panel"><div class="empty">The report is not ready yet. <a href="#/run/${esc(id)}">View progress</a></div></div>`;
    return null;
  }
}

const passFail = (c = {}) => `<div class="row" style="gap:6px;margin-top:6px"><span class="chip ok">PASS ${c.PASS || 0}</span>${c.FAIL ? `<span class="chip bad">FAIL · feature missing ${c.FAIL}</span>` : ''}</div>`;

function deviceRow(id, d, link = false) {
  const na = d.verdict === 'Not assessed';
  if (link) {
    const href = na ? `#/na/${esc(id)}/${d.na_idx ?? 0}` : `#/device/${esc(id)}/${esc(d.mid)}`;
    return `<a class="acc acc-link" href="${href}" aria-label="${esc(d.name)} — open details">
      <div class="lnk-h">
        <div><div class="name">${esc(d.name)}</div><div class="meta mono">${esc(d.host || '')}${d.vendor ? ' · ' + esc(d.vendor) : ''}</div>
          ${na ? '' : passFail(d.counts || {})}</div>
        <div class="row" style="gap:8px">${na ? '' : verdictChip(d.verdict)}<span class="round" aria-hidden="true">${I.arrow}</span></div>
      </div></a>`;
  }
  const key = na ? `na-${d.na_idx ?? 0}` : `dev-${d.mid}`;
  const body = na ? `<div class="accbody" id="acc-${esc(key)}" data-loaded="1" hidden>${naDetail(d)}</div>`
    : `<div class="accbody" id="acc-${esc(key)}" hidden></div>`;
  return `<div class="acc" data-run="${esc(id)}" ${na ? '' : `data-mid="${esc(d.mid)}"`}>
    <div class="acc-h">
      <div><div class="name">${esc(d.name)}</div><div class="meta mono">${esc(d.host || '')}${d.vendor ? ' · ' + esc(d.vendor) : ''}</div>
        ${na ? '' : passFail(d.counts || {})}</div>
      <div class="row" style="gap:8px">${na ? '' : verdictChip(d.verdict)}
        <button class="round chev" type="button" aria-expanded="false" aria-controls="acc-${esc(key)}" aria-label="${esc(d.name)} — show details">${I.arrow}</button></div>
    </div>${body}</div>`;
}

// Мөрийг дарахад доор нь дэлгэрэнгүй задарна, дахин дарахад хураагдана
async function onAccClick(e) {
  const h = e.target.closest('.acc-h');
  if (!h) return;
  const acc = h.closest('.acc'), body = acc.querySelector('.accbody'), btn = acc.querySelector('.chev');
  const open = !acc.classList.contains('open');
  acc.classList.toggle('open', open);
  btn.setAttribute('aria-expanded', String(open));
  btn.setAttribute('aria-label', btn.getAttribute('aria-label').replace(open ? 'show' : 'hide', open ? 'hide' : 'show'));
  body.hidden = !open;
  if (!open || body.dataset.loaded) return;
  body.innerHTML = '<div class="meta">Loading…</div>';
  try {
    const g = await api(`/api/runs/${acc.dataset.run}/devices/${acc.dataset.mid}`);
    body.innerHTML = devDetail(g);
    body.dataset.loaded = '1';
  } catch (err) { body.innerHTML = `<div class="err">${esc(err.message)}</div>`; }
}
document.addEventListener('click', onAccClick);

/* ---------- дэлгэрэнгүй (жагсаалтад задрах ба тусдаа хуудас хоёулаа ашиглана) */
function devDetail(g) {
  for (const r of g.results || []) r.level = LEGACY_LEVEL[r.level] || r.level;   // хуучин үнэлгээ
  const c = g.counts || {}, passN = c.PASS || 0;
  const fails = (g.results || []).filter((r) => r.level !== 'Optional' && r.status === 'FAIL');
  const reqHtml = (r) => {
    const e = r.evidence || {};
    return `<div class="inner stack" style="padding:12px 16px;gap:8px">
      <div class="reqh">
        <div><b>${esc(r.id)}</b><div class="lvl">${esc(r.level)}</div></div>
        <div style="min-width:0;font-weight:600">${esc(cleanReq(r.requirement))}</div>
        ${resultChip(r)}
      </div>
      ${e.command ? `<div class="ev"><div class="k">Evidence</div><pre class="code">${esc(e.command)}\n→ ${esc(e.line)}</pre></div>` : ''}
      <div class="meta">The feature is missing on the device — replacement required.</div>
    </div>`;
  };
  return `<div class="kpis">
      <div class="kpi"><div class="eyebrow">IP · vendor</div><div style="font-weight:700;margin-top:6px" class="mono">${esc(g.host)}</div><div class="meta">${esc(g.vendor)} · ${esc(g.platform)}</div></div>
      <div class="kpi"><div class="eyebrow">Current state</div><div style="font-weight:700;margin-top:6px">${esc(g.current_state || '—')}</div><div class="meta mono">${esc(g.prompt || '')}</div></div>
      <div class="kpi ok"><div class="eyebrow">PASS</div><b>${passN}</b></div>
      <div class="kpi bad"><div class="eyebrow">FAIL · feature missing</div><b>${c.FAIL || 0}</b></div>
    </div>
    ${g.reason ? `<div class="inner">${esc(g.reason)}</div>` : ''}
    ${fails.length
      ? `<div class="eyebrow" style="margin-top:4px">Why Unsupported · ${fails.length}</div><div class="stack">${fails.map(reqHtml).join('')}</div>`
      : `<div class="metall"><span class="okdot">${I.check}</span><div class="big">${passN} RIPE-772 requirement${passN === 1 ? '' : 's'} met</div></div>`}`;
}

function naDetail(d) {
  const steps = d.steps && d.steps.length ? d.steps : (d.action ? [d.action] : []);
  return `<div class="kpis">
      <div class="kpi"><div class="eyebrow">IP · vendor</div><div style="font-weight:700;margin-top:6px" class="mono">${esc(d.host || '—')}</div><div class="meta">${esc(d.vendor || '—')}</div></div>
      <div class="kpi na"><div class="eyebrow">Reason</div><div style="font-weight:700;margin-top:6px;font-size:18px">${esc(d.reason || '—')}</div></div>
    </div>
    ${d.detail ? `<div class="ev"><div class="k">Details</div><pre class="code">${esc(d.detail)}</pre></div>` : ''}
    <div class="inner"><div class="eyebrow" style="margin-bottom:10px">How to fix</div>
      ${steps.length ? `<ol class="fixsteps">${steps.map((t) => `<li>${esc(t)}</li>`).join('')}</ol>` : '<div class="meta">—</div>'}</div>`;
}
// Хуучин тайланд na_idx байхгүй — дарааллаар нь өгнө
const withIdx = (r) => r.not_assessed.map((d, i) => ({ ...d, na_idx: i }));

async function viewReport(id) {
  $('#view').innerHTML = '<div class="panel"><div class="empty">Loading report…</div></div>';
  const r = await loadReport(id);
  if (!r) return;
  const t = r.totals, tot = Math.max(t.total, 1);
  const seg = (n, c) => (n ? `<i style="width:${n / tot * 100}%;background:${c}"></i>` : '');
  const kpi = (kind, cls, label, n) => `<a class="kpi ${cls} kpilink" href="#/list/${esc(id)}/${kind}" aria-label="${esc(label)}: ${n} — open list"><div class="eyebrow">${esc(label)}</div><b>${n}</b><span class="kgo">${I.arrow}</span></a>`;
  const replace = r.replace.map((d) => deviceRow(id, d, true)).join('') || '<div class="empty">No devices need replacing</div>';
  const supported = (r.supported || []).map((d) => deviceRow(id, d, true)).join('') || '<div class="empty">No supported devices</div>';
  const na = withIdx(r).map((d) => deviceRow(id, d, true)).join('') || '<div class="empty">All devices were assessed</div>';

  $('#view').innerHTML = `
  <div class="grid">
    <section class="panel c12">
      ${panelHead('Basic IPv6 Deployment', 'Tech Report', esc(r.meta.run),
        `<div class="row"><a class="btn" href="/api/runs/${esc(id)}/files/report.xlsx">${I.down} report.xlsx</a><a class="btn" href="/api/runs/${esc(id)}/files/gap.json">${I.down} gap.json</a></div>`)}
      <div class="stack">
        <div class="kpis">
          ${kpi('all', '', 'Total devices', t.total)}
          ${kpi('supported', 'ok', 'Supported', t.Supported)}
          ${kpi('unsupported', 'bad', 'Unsupported · replace', t.Unsupported)}
          ${kpi('na', 'na', 'Not assessed', NA(t))}
        </div>
        <div class="stackbar" role="img" aria-label="Supported ${t.Supported}, Unsupported ${t.Unsupported}, Not assessed ${NA(t)}">${seg(t.Supported, 'var(--ok)')}${seg(t.Unsupported, 'var(--bad)')}${seg(NA(t), 'rgba(203,213,225,.6)')}</div>
        <div class="sub">Input: ${esc(r.meta.inventory)} · Engine: ${esc(ENGINE[r.meta.engine] || r.meta.engine)} · ${esc(r.meta.finished)} · Basis: RIPE-772 Mandatory and active Conditional requirements</div>
      </div>
    </section>
    <section class="panel c6">${panelHead('Unsupported', 'You should replace → devices', `${r.replace.length}`)}<div class="list">${replace}</div></section>
    <section class="panel c6">${panelHead('Supported', 'IPv6 supported → devices', `${(r.supported || []).length}`)}<div class="list">${supported}</div></section>
    <section class="panel c12">${panelHead('Not assessed', 'Not assessed → devices', `${r.not_assessed.length}`)}<div class="list">${na}</div></section>
  </div>`;
}

/* ---------- тоон дээр дарахад: тухайн жагсаалт */
function listRows(id, r, kind) {
  const pick = { all: r.devices, supported: r.devices.filter((d) => d.verdict === 'Supported'),
    unsupported: r.devices.filter((d) => d.verdict === 'Unsupported'), na: withIdx(r) }[kind] || r.devices;
  const nas = withIdx(r);
  return { n: pick.length, html: pick.map((d) => deviceRow(id, d.verdict === 'Not assessed' && d.na_idx === undefined
    ? (nas.find((x) => x.name === d.name && x.host === d.host) || d) : d)).join('') };
}

async function viewList(id, kind) {
  $('#view').innerHTML = '<div class="panel"><div class="empty">Loading…</div></div>';
  const r = await loadReport(id);
  if (!r) return;
  const K = KINDS[kind] || KINDS.all;
  const { n, html: rows } = listRows(id, r, kind);
  $('#view').innerHTML = `<section class="panel">
    ${panelHead(esc(K.e), esc(K.t), `${n}`, `<a class="btn" href="#/report/${esc(id)}">${I.back} Tech Report</a>`)}
    <div class="list">${rows || '<div class="empty">Nothing in this list</div>'}</div></section>`;
}

/* =================================================================== 4. ТӨХӨӨРӨМЖ */
async function viewDevice(id, mid) {
  $('#view').innerHTML = '<div class="panel"><div class="empty">Loading…</div></div>';
  let g;
  try { g = await api(`/api/runs/${id}/devices/${mid}`); } catch (e) { $('#view').innerHTML = `<div class="panel err">${esc(e.message)}</div>`; return; }
  if (g.verdict === 'Not assessed') {                  // үнэлэгдээгүй төхөөрөмж → шалтгаан + засах арга
    const r = await loadReport(id);
    const i = r ? r.not_assessed.findIndex((x) => x.mid === mid) : -1;
    if (i >= 0) { location.replace(`#/na/${id}/${i}`); return; }
  }
  $('#view').innerHTML = `<section class="panel">
    ${panelHead(esc(g.verdict || ''), `${esc(g.name)} ${verdictChip(g.verdict)}`, '', `<a class="btn" href="#/report/${esc(id)}">${I.back} Tech Report</a>`)}
    <div class="stack">${devDetail(g)}</div></section>`;
}

/* =================================================================== 5. ҮНЭЛЭГДЭЭГҮЙ ТӨХӨӨРӨМЖ */
async function viewNA(id, idx) {
  $('#view').innerHTML = '<div class="panel"><div class="empty">Loading…</div></div>';
  const r = await loadReport(id);
  if (!r) return;
  const d = r.not_assessed[idx];
  if (!d) { $('#view').innerHTML = '<div class="panel err">Device not found</div>'; return; }
  $('#view').innerHTML = `<section class="panel">
    ${panelHead('Not assessed', `${esc(d.name)} ${verdictChip('Not assessed')}`, '', `<a class="btn" href="#/report/${esc(id)}">${I.back} Tech Report</a>`)}
    <div class="stack">${naDetail(d)}</div></section>`;
}

/* =================================================================== ТҮҮХ */
const RUN_STATUS = { running: ['run', 'Running'], interrupted: ['bad', 'Interrupted'], error: ['bad', 'Error'] };
const runChip = (st) => { const [c, t] = RUN_STATUS[st] || ['na', st]; return `<span class="chip ${c}">${esc(t)}</span>`; };

async function viewHistory() {
  $('#view').removeEventListener('click', onHistoryClick);
  const runs = await api('/api/runs').catch(() => []);
  const stuck = runs.filter((r) => ['interrupted', 'error'].includes(r.status)).map((r) => r.id);
  $('#view').innerHTML = `<section class="panel">${panelHead('History', 'Previous assessments', `${runs.length}`,
      stuck.length ? `<button class="btn danger" type="button" data-delall="${esc(stuck.join(','))}">Delete interrupted (${stuck.length})</button>` : '')}
    <div class="list">${runs.map((r) => `
      <div class="item" style="grid-template-columns:minmax(150px,1fr) minmax(120px,1fr) minmax(0,1.6fr) auto">
        <div><div class="name mono">${esc(r.id)}</div><div class="meta">${esc(r.started)}</div></div>
        <div class="meta">${esc(r.inventory)} · ${esc(r.engine)}</div>
        <div class="row" style="gap:6px">${r.totals ? `<span class="chip ok">Supported ${r.totals.Supported}</span><span class="chip bad">Unsupported ${r.totals.Unsupported}</span><span class="chip na">Not assessed ${NA(r.totals)}</span>` : runChip(r.status)}</div>
        <div class="row" style="gap:8px"><a class="btn" href="${r.status === 'done' ? '#/report/' : '#/run/'}${esc(r.id)}">Open</a>
          <button class="btn danger" type="button" data-del="${esc(r.id)}" ${r.status === 'running' ? 'disabled title="Running"' : ''}>Delete</button></div>
      </div>`).join('') || '<div class="empty">No assessments yet</div>'}</div></section>`;
  $('#view').addEventListener('click', onHistoryClick);
}

async function onHistoryClick(e) {
  const all = e.target.closest('[data-delall]');
  if (all) {
    if (!all.dataset.sure) {
      all.dataset.sure = '1'; all.textContent = 'Confirm';
      setTimeout(() => { if (all.isConnected) { delete all.dataset.sure; all.textContent = `Delete interrupted (${all.dataset.delall.split(',').length})`; } }, 4000);
      return;
    }
    all.disabled = true;
    const ids = all.dataset.delall.split(',');
    const res = await Promise.allSettled(ids.map((id) => api(`/api/runs/${id}`, { method: 'DELETE' })));
    const bad = res.filter((r) => r.status === 'rejected').length;
    if (ids.includes(S.runId)) S.runId = null;
    toast(bad ? `Deleted ${ids.length - bad}, failed to delete ${bad}` : `Deleted ${ids.length} assessment(s)`);
    $('#view').removeEventListener('click', onHistoryClick);
    refreshLast(); viewHistory();
    return;
  }
  const b = e.target.closest('[data-del]');
  if (!b) return;
  if (!b.dataset.sure) {                 // 1-р дарахад баталгаажуулахыг хүснэ
    b.dataset.sure = '1'; b.textContent = 'Confirm';
    setTimeout(() => { if (b.isConnected) { delete b.dataset.sure; b.textContent = 'Delete'; } }, 4000);
    return;
  }
  b.disabled = true;
  try {
    await api(`/api/runs/${b.dataset.del}`, { method: 'DELETE' });
    if (S.runId === b.dataset.del) S.runId = null;
    toast('Deleted');
    $('#view').removeEventListener('click', onHistoryClick);
    refreshLast(); viewHistory();
  } catch (err) { toast(err.message); b.disabled = false; }
}

/* ---------- эхлэл */
$('#btnRefresh').addEventListener('click', () => { refreshLast(); route(); });
$('#btnStop').addEventListener('click', async () => {
  if (!confirm('Stop the IPv6 Readiness server?')) return;
  try {
    await post('/api/shutdown', {});
    $('#view').innerHTML = `<div class="panel" style="padding:28px">
      <h2 style="margin:0 0 8px">Server stopped</h2>
      <p style="margin:0;opacity:.8">To start it again, double-click <b>IPv6-Readiness.bat</b>. You can close this tab.</p></div>`;
    document.querySelectorAll('.tabs a, #btnRefresh, #btnStop').forEach((el) => { el.classList.add('off'); el.disabled = true; });
  } catch (e) { toast(e.message); }
});
tick(); setInterval(tick, 10000);
refreshLast().then(route);
