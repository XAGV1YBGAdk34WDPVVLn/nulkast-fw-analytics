import { $, esc, fmtBytes, initShell, SortableTable } from './core.js';

const ipBtn = (ip) => `<button type="button" class="btn mono" data-inv-ip="${esc(ip)}">${esc(ip)}</button>`;

const foreignTbl = new SortableTable({
  tableEl: $('tbl-foreign'), defaultSortKey: 'bytes_total',
  columns: [
    { key: 'dst_ip', label: 'IP', render: (r) => ipBtn(r.dst_ip) },
    { key: 'country', label: 'Country', render: (r) => `<span class="badge badge-info">${esc(r.country)}</span> <span class="muted">${esc(r.city)}</span>` },
    { key: 'app_label', label: 'Owner / App', render: (r) => `<strong>${esc(r.app_label)}</strong>` },
    { key: 'sessions', label: 'Sessions', type: 'number', render: (r) => `<span class="mono">${r.sessions}</span>` },
    { key: 'bytes_total', label: 'Tx / Rx', type: 'number', render: (r) => `<span class="mono">${fmtBytes(r.bytes_tx)} / ${fmtBytes(r.bytes_rx)}</span>` },
  ],
});

const upTbl = new SortableTable({
  tableEl: $('tbl-up'), defaultSortKey: 'bytes_tx',
  columns: [
    { key: 'dst_ip', label: 'IP', render: (r) => ipBtn(r.dst_ip) },
    { key: 'app_label', label: 'Owner / App', render: (r) => `<strong>${esc(r.app_label)}</strong>` },
    { key: 'dst_port', label: 'Port', type: 'number', render: (r) => `<span class="mono">${esc(r.proto)}/${r.dst_port}</span>` },
    { key: 'bytes_tx', label: 'Upload (Tx)', type: 'number', render: (r) => `<strong class="mono">${fmtBytes(r.bytes_tx)}</strong>` },
    { key: 'bytes_rx', label: 'Download (Rx)', type: 'number', render: (r) => `<span class="mono">${fmtBytes(r.bytes_rx)}</span>` },
    { key: 'ratio', label: 'Tx/Rx', type: 'number', render: (r) => `<span class="badge badge-warn">${r.ratio}×</span>` },
  ],
});

const rareTbl = new SortableTable({
  tableEl: $('tbl-rare'), defaultSortKey: 'bytes_total',
  columns: [
    { key: 'dst_ip', label: 'IP', render: (r) => ipBtn(r.dst_ip) },
    { key: 'dst_port', label: 'Port', type: 'number', render: (r) => `<span class="badge badge-warn mono">${esc(r.proto)}/${r.dst_port}</span>` },
    { key: 'country', label: 'CC', render: (r) => r.country ? `<span class="badge badge-info">${esc(r.country)}</span>` : '-' },
    { key: 'app_label', label: 'Owner / App', render: (r) => `<strong>${esc(r.app_label)}</strong>` },
    { key: 'sessions', label: 'Sessions', type: 'number', render: (r) => `<span class="mono">${r.sessions}</span>` },
    { key: 'bytes_total', label: 'Total', type: 'number', render: (r) => `<span class="mono">${fmtBytes(r.bytes_total)}</span>` },
  ],
});

const nightTbl = new SortableTable({
  tableEl: $('tbl-night'), defaultSortKey: 'bytes_tx', emptyText: 'No significant overnight (12a-5a) activity recorded yet',
  columns: [
    { key: 'dst_ip', label: 'IP', render: (r) => ipBtn(r.dst_ip) },
    { key: 'app_label', label: 'Owner / App', render: (r) => `<strong>${esc(r.app_label)}</strong>` },
    { key: 'dst_port', label: 'Port', type: 'number', render: (r) => `<span class="mono">${r.dst_port}</span>` },
    { key: 'sessions', label: 'Sessions', type: 'number', render: (r) => `<span class="mono">${r.sessions}</span>` },
    { key: 'bytes_tx', label: 'Upload', type: 'number', render: (r) => `<span class="mono">${fmtBytes(r.bytes_tx)}</span>` },
    { key: 'bytes_rx', label: 'Download', type: 'number', render: (r) => `<span class="mono">${fmtBytes(r.bytes_rx)}</span>` },
  ],
});

const tldTbl = new SortableTable({
  tableEl: $('tbl-tld'), defaultSortKey: 'queries', emptyText: '0 suspicious TLDs seen',
  columns: [
    { key: 'domain', label: 'Domain', render: (r) => `<span class="mono">${esc(r.domain)}</span>` },
    { key: 'queries', label: 'Queries', type: 'number', render: (r) => `<span class="mono">${r.queries}</span>` },
    { key: 'action', label: 'Status', render: (r) => `<span class="badge ${r.action==='sinkholed'?'badge-danger':'badge-warn'}">${esc(r.action)}</span>` },
  ],
});

const entTbl = new SortableTable({
  tableEl: $('tbl-ent'), defaultSortKey: 'entropy',
  columns: [
    { key: 'domain', label: 'Domain', render: (r) => `<span class="mono">${esc(r.domain)}</span>` },
    { key: 'entropy', label: 'Entropy', type: 'number', render: (r) => `<span class="badge ${r.entropy>=4.2?'badge-danger':'badge-warn'}">${r.entropy}</span>` },
    { key: 'queries', label: 'Queries', type: 'number', render: (r) => `<span class="mono">${r.queries}</span>` },
    { key: 'action', label: 'Status', render: (r) => `<span class="badge ${r.action==='sinkholed'?'badge-danger':'badge-ok'}">${esc(r.action)}</span>` },
  ],
});

const invPortsTbl = new SortableTable({
  tableEl: $('tbl-inv-ports'), defaultSortKey: 'bytes_tx',
  columns: [
    { key: 'dst_port', label: 'Port / Service', type: 'number', render: (r) => `<span class="mono">${esc(r.proto)}/${r.dst_port}</span> <span class="muted">${esc(r.port_label)}</span>` },
    { key: 'sessions', label: 'Sessions', type: 'number', render: (r) => `<span class="mono">${r.sessions}</span>` },
    { key: 'bytes_tx', label: 'Upload', type: 'number', render: (r) => `<span class="mono">${fmtBytes(r.bytes_tx)}</span>` },
    { key: 'bytes_rx', label: 'Download', type: 'number', render: (r) => `<span class="mono">${fmtBytes(r.bytes_rx)}</span>` },
  ],
});

const invDnsTbl = new SortableTable({
  tableEl: $('tbl-inv-dns'), defaultSortKey: 'co_occurrences', emptyText: 'No correlated DNS queries within ±3s',
  columns: [
    { key: 'domain', label: 'Correlated Domain', render: (r) => `<span class="mono">${esc(r.domain)}</span>` },
    { key: 'co_occurrences', label: 'Co-Hits', type: 'number', render: (r) => `<span class="badge badge-info">${r.co_occurrences}</span>` },
    { key: 'action', label: 'Status', render: (r) => `<span class="badge ${r.action==='sinkholed'?'badge-danger':'badge-ok'}">${esc(r.action)}</span>` },
  ],
});

async function runIpInvestigation(ip) {
  $('inv-ip').value = ip;
  const data = await (await fetch(`/api/v1/investigate/ip?ip=${encodeURIComponent(ip)}`)).json();
  const e = data.enrichment || {};
  const t = data.totals || {};
  $('inv-meta').innerHTML = `
    <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;">
      <strong class="mono" style="font-size:15px;">${esc(data.ip)}</strong>
      ${e.country ? `<span class="badge badge-info">${esc(e.country)} · ${esc(e.city || '')}</span>` : ''}
      ${e.app_label ? `<span class="badge badge-ok">${esc(e.app_label)}</span>` : ''}
      ${e.org ? `<span class="muted">${esc(e.org)} ${e.asn ? '(' + esc(e.asn) + ')' : ''}</span>` : ''}
      ${e.ptr ? `<span class="mono muted">PTR: ${esc(e.ptr)}</span>` : ''}
      <span class="badge badge-info">${t.sessions || 0} sessions · Tx ${fmtBytes(t.bytes_tx)} · Rx ${fmtBytes(t.bytes_rx)}</span>
    </div>`;
  invPortsTbl.setRows(data.ports || []);
  invDnsTbl.setRows(data.correlated_dns || []);
  $('inv-result').style.display = 'block';
  $('inv-result').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

$('form-inv').addEventListener('submit', (e) => {
  e.preventDefault();
  const ip = $('inv-ip').value.trim();
  if (ip) runIpInvestigation(ip);
});

document.addEventListener('click', (e) => {
  const btn = e.target.closest('[data-inv-ip]');
  if (btn) runIpInvestigation(btn.dataset.invIp);
});

async function load() {
  const tz = -Math.round(new Date().getTimezoneOffset() / 60);
  const data = await (await fetch(`/api/v1/investigate?tz=${tz}`)).json();
  const s = data.summary || {};
  $('s-foreign').textContent = s.foreign_peers || 0;
  $('s-up').textContent = s.high_upload || 0;
  $('s-rare').textContent = s.rare_ports || 0;
  $('s-night').textContent = s.overnight_active || 0;
  $('s-tld').textContent = s.suspicious_tlds || 0;
  $('s-ent').textContent = s.high_entropy_domains || 0;

  foreignTbl.setRows(data.foreign_peers || []);
  upTbl.setRows(data.high_upload || []);
  rareTbl.setRows(data.rare_ports || []);
  nightTbl.setRows(data.overnight || []);
  tldTbl.setRows(data.suspicious_tlds || []);
  entTbl.setRows(data.high_entropy || []);
}

initShell('investigate', load);
load();
