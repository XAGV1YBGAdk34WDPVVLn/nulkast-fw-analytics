import { $, esc, fmtBytes, initShell, SortableTable } from './core.js';

const countryTable = new SortableTable({
  tableEl: $('tbl-countries'),
  defaultSortKey: 'bytes_total',
  columns: [
    { key: 'country', label: 'Country', render: (r) => `<span class="badge badge-info">${esc(r.country)}</span>` },
    { key: 'unique_ips', label: 'Unique IPs', type: 'number', render: (r) => `<span class="mono">${r.unique_ips.toLocaleString()}</span>` },
    { key: 'flows', label: 'Flows', type: 'number', render: (r) => `<span class="mono">${r.flows.toLocaleString()}</span>` },
    { key: 'bytes_tx', label: 'Upload (Tx)', type: 'number', render: (r) => `<span class="mono">${fmtBytes(r.bytes_tx)}</span>` },
    { key: 'bytes_rx', label: 'Download (Rx)', type: 'number', render: (r) => `<span class="mono">${fmtBytes(r.bytes_rx)}</span>` },
    { key: 'bytes_total', label: 'Total Traffic', type: 'number', render: (r) => `<strong class="mono">${fmtBytes(r.bytes_total)}</strong>` },
  ],
});

const hallTable = new SortableTable({
  tableEl: $('tbl-hall'),
  defaultSortKey: 'hits',
  columns: [
    { key: 'domain', label: 'Blocked Domain', render: (r) => `<span class="mono">${esc(r.domain)}</span>` },
    { key: 'hits', label: 'Blocked Hits', type: 'number', render: (r) => `<span class="badge badge-danger">${r.hits.toLocaleString()}</span>` },
  ],
});

const vendorTable = new SortableTable({
  tableEl: $('tbl-vendors'),
  defaultSortKey: 'queries',
  columns: [
    { key: 'vendor', label: 'Vendor', render: (r) => `<strong>${esc(r.vendor)}</strong>` },
    { key: 'queries', label: 'Total Queries', type: 'number', render: (r) => `<span class="mono">${r.queries.toLocaleString()}</span>` },
    { key: 'sinkholed', label: 'Sinkholed', type: 'number', render: (r) => r.sinkholed ? `<span class="badge badge-danger">${r.sinkholed.toLocaleString()}</span>` : '<span class="mono">0</span>' },
  ],
});

function fmtNightHeading(nightDate) {
  const parts = String(nightDate || '').split('-').map(Number);
  if (parts.length !== 3) return `Night of ${nightDate}`;
  const d = new Date(parts[0], parts[1] - 1, parts[2]);
  const next = new Date(parts[0], parts[1] - 1, parts[2] + 1);
  const f1 = d.toLocaleDateString(undefined, { weekday: 'short', month: 'short', day: 'numeric', year: 'numeric' });
  const f2 = next.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
  return `Night of ${f1} → ${f2}`;
}

function renderOvernightGroups(history, pinnedDefs) {
  const wrap = $('overnight-groups');
  if (!history || !history.length) {
    const fallback = (pinnedDefs || []).map((p) =>
      `<div class="night-dev-card"><strong>${esc(p.label)}</strong> <span class="mono muted">${esc(p.ip)}</span><div class="muted">Not checked yet — click "Check Last Night".</div></div>`
    ).join('');
    wrap.innerHTML = fallback
      ? `<div class="night-group"><div class="night-group-head"><span>No saved nights yet</span></div><div class="night-devices">${fallback}</div></div>`
      : '<div class="muted" style="padding:8px;">No saved checks yet — click "Check Last Night" above.</div>';
    return;
  }

  // Group rows by night_date (preserving descending date order)
  const byNight = new Map();
  for (const row of history) {
    if (!byNight.has(row.night_date)) byNight.set(row.night_date, []);
    byNight.get(row.night_date).push(row);
  }

  const nights = Array.from(byNight.entries());
  wrap.innerHTML = nights.map(([nightDate, items], idx) => {
    const isLatest = idx === 0;
    const cards = items.map((r) => {
      const sessTxt = (r.sessions && r.sessions.length)
        ? r.sessions.map((s) => `${s.start}–${s.end}`).join(' · ')
        : 'No active sessions';
      return `
        <div class="night-dev-card">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
            <strong>${esc(r.device_label)}</strong>
            <span class="mono muted">${esc(r.ip)}</span>
          </div>
          <div style="display:flex;align-items:baseline;gap:8px;flex-wrap:wrap;">
            <span class="muted">Stopped:</span>
            <span class="badge ${r.stopped_at_ts ? 'badge-warn' : 'badge-ok'}" style="font-size:13px;padding:3px 10px;">${esc(r.stopped_at_local)}</span>
          </div>
          <div class="mono" style="font-size:12px;">Sessions: ${esc(sessTxt)}</div>
          <div class="muted">${Number(r.active_minutes || 0)} active min · ${fmtBytes(r.bytes_rx)} ↓ / ${fmtBytes(r.bytes_tx)} ↑</div>
          <div class="muted" style="font-size:11px;">${esc(r.top_apps || 'Background')}</div>
        </div>`;
    }).join('');

    return `
      <div class="night-group${isLatest ? ' is-latest' : ''}">
        <div class="night-group-head">
          <span>${esc(fmtNightHeading(nightDate))}</span>
          <div style="display:flex;gap:6px;align-items:center;">
            <span class="mono muted">${esc(nightDate)}</span>
            ${isLatest ? '<span class="badge badge-info">Latest</span>' : ''}
          </div>
        </div>
        <div class="night-devices">${cards}</div>
      </div>`;
  }).join('');
}

async function loadPinnedOvernight() {
  try {
    const data = await (await fetch('/api/v1/pinned/overnight?limit=365')).json();
    const dateInput = $('overnight-date');
    if (dateInput && !dateInput.value && data.default_night_date) {
      dateInput.value = data.default_night_date;
    }
    const hist = data.history || [];
    const nightsCnt = new Set(hist.map((h) => h.night_date)).size;
    $('overnight-meta').textContent = `Saved in SQLite (analytics.db) · ${nightsCnt} night${nightsCnt === 1 ? '' : 's'} (${hist.length} device records) · Window: 6:00 PM – 6:00 AM local`;
    renderOvernightGroups(hist, data.pinned || []);
  } catch (e) {
    $('overnight-meta').textContent = `Failed to load pinned overnight data: ${e.message}`;
  }
}

async function runOvernightCheckNow() {
  const btn = $('btn-check-overnight');
  btn.disabled = true;
  btn.textContent = 'Checking…';
  try {
    const tzOffsetHrs = -Math.round(new Date().getTimezoneOffset() / 60);
    const nightDate = ($('overnight-date')?.value || '').trim() || undefined;
    const res = await fetch('/api/v1/pinned/overnight/check', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ night_date: nightDate, tz: tzOffsetHrs, sync_first: true }),
    });
    const data = await res.json();
    if (!res.ok || data.error) throw new Error(data.error || `HTTP ${res.status}`);
    const hist = data.history || [];
    const nightsCnt = new Set(hist.map((h) => h.night_date)).size;
    $('overnight-meta').textContent = `Checked night of ${data.night_date} & saved to SQLite (analytics.db) · ${nightsCnt} night${nightsCnt === 1 ? '' : 's'} stored`;
    renderOvernightGroups(hist, []);
  } catch (e) {
    $('overnight-meta').textContent = `Check failed: ${e.message}`;
  } finally {
    btn.disabled = false;
    btn.textContent = 'Check Last Night';
  }
}

$('btn-check-overnight').addEventListener('click', runOvernightCheckNow);

$('btn-backfill-overnight').addEventListener('click', async () => {
  const btn = $('btn-backfill-overnight');
  btn.disabled = true;
  btn.textContent = 'Backfilling…';
  try {
    const tzOffsetHrs = -Math.round(new Date().getTimezoneOffset() / 60);
    const res = await fetch('/api/v1/pinned/overnight/check', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ tz: tzOffsetHrs, backfill: true, sync_first: false }),
    });
    const data = await res.json();
    if (!res.ok || data.error) throw new Error(data.error || `HTTP ${res.status}`);
    const hist = data.history || [];
    const nights = (data.nights_checked || []).join(', ');
    $('overnight-meta').textContent = `Backfilled nights (${nights || 'none'}) into SQLite (analytics.db) · ${hist.length} total records`;
    renderOvernightGroups(hist, []);
  } catch (e) {
    $('overnight-meta').textContent = `Backfill failed: ${e.message}`;
  } finally {
    btn.disabled = false;
    btn.textContent = 'Backfill All Nights';
  }
});

async function load() {
  const data = await (await fetch('/api/v1/overview')).json();
  const k = data.kpis || {};
  $('k-flows').textContent = (k.flows_total || 0).toLocaleString();
  $('k-dns').textContent = (k.dns_total || 0).toLocaleString();
  $('k-sink').textContent = (k.dns_sinkholed || 0).toLocaleString();
  $('k-enr').textContent = (k.enriched_ips || 0).toLocaleString();
  $('k-tx').textContent = fmtBytes(k.bytes_tx);
  $('k-rx').textContent = fmtBytes(k.bytes_rx);

  // Convert UTC hours from API into browser's local time (0 = 12 AM .. 23 = 11 PM)
  const tzOffsetHrs = -Math.round(new Date().getTimezoneOffset() / 60);
  const localHm = Array.from({ length: 24 }, (_, lh) => ({ hour: lh, flows: 0, tx_mb: 0, rx_mb: 0, dns: 0, sinkholed: 0 }));
  for (const h of (data.hourly_heatmap || [])) {
    const lh = (h.hour + tzOffsetHrs + 24) % 24;
    localHm[lh] = { ...h, hour: lh };
  }
  const fmtHr = (h) => h === 0 ? '12a' : h < 12 ? `${h}a` : h === 12 ? '12p' : `${h - 12}p`;
  const maxAct = Math.max(1, ...localHm.map((h) => h.flows + h.dns));
  $('heatmap').innerHTML = localHm.map((h) => {
    const act = h.flows + h.dns;
    const pct = act === 0 ? 0 : Math.min(1, act / maxAct);
    const alpha = (0.04 + pct * 0.70).toFixed(2);
    const isSleep = h.hour >= 0 && h.hour <= 5;
    const borderStyle = isSleep ? 'border-color:var(--warn);' : '';
    const txLbl = h.tx_mb >= 1024 ? (h.tx_mb / 1024).toFixed(1) + 'G' : h.tx_mb > 0 ? Math.round(h.tx_mb) + 'M' : '-';
    return `<div class="hm-cell" style="background:rgba(56,139,253,${alpha});${borderStyle}"
                 title="${fmtHr(h.hour)} local${isSleep ? ' (Overnight)' : ''} | Flows: ${h.flows.toLocaleString()} | DNS: ${h.dns.toLocaleString()} (${h.sinkholed.toLocaleString()} blocked) | Upload: ${h.tx_mb} MB | Download: ${h.rx_mb} MB">
      <div class="mono"><strong>${fmtHr(h.hour)}</strong></div>
      <div class="muted">${act > 0 ? txLbl : 'quiet'}</div>
    </div>`;
  }).join('');

  countryTable.setRows(data.country_breakdown || []);
  hallTable.setRows(data.tracker_hall_of_shame || []);
  vendorTable.setRows(data.vendor_breakdown || []);
  await loadPinnedOvernight();
}

initShell('overview', load);
load();
