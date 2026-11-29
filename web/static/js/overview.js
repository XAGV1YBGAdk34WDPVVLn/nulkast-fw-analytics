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
}

initShell('overview', load);
load();
