import { $, esc, fmtBytes, initShell, SortableTable } from './core.js';

const talkersTable = new SortableTable({
  tableEl: $('tbl-talkers'),
  defaultSortKey: 'bytes_total',
  columns: [
    { key: 'dst_ip', label: 'Remote IP', render: (r) => `<strong class="mono">${esc(r.dst_ip)}</strong>` },
    { key: 'country', label: 'Country', render: (r) => r.country ? `<span class="badge badge-info">${esc(r.country)}</span>` : '<span class="muted">-</span>' },
    { key: 'app_label', label: 'Service / App', render: (r) => `<strong>${esc(r.app_label)}</strong>` },
    { key: 'org', label: 'Org / ASN', render: (r) => `${esc(r.org || '-')}${r.asn ? ` <span class="muted mono">${esc(r.asn)}</span>` : ''}` },
    { key: 'ptr', label: 'Reverse DNS', render: (r) => `<span class="mono muted">${esc(r.ptr || '-')}</span>` },
    { key: 'dst_port', label: 'Port / Service', type: 'number', render: (r) => `<span class="mono">${esc(r.proto)}/${r.dst_port}</span> <span class="muted">${esc(r.port_label)}</span>` },
    { key: 'flows', label: 'Flows', type: 'number', render: (r) => `<span class="mono">${r.flows.toLocaleString()}</span>` },
    { key: 'bytes_tx', label: 'Upload (Tx)', type: 'number', render: (r) => `<span class="mono">${fmtBytes(r.bytes_tx)}</span>` },
    { key: 'bytes_rx', label: 'Download (Rx)', type: 'number', render: (r) => `<span class="mono">${fmtBytes(r.bytes_rx)}</span>` },
    { key: 'bytes_total', label: 'Total', type: 'number', render: (r) => `<strong class="mono">${fmtBytes(r.bytes_total)}</strong>` },
  ],
});

$('talkers-q').addEventListener('input', (e) => talkersTable.setFilter(e.target.value));

async function load() {
  const data = await (await fetch('/api/v1/talkers?limit=250')).json();
  $('talkers-meta').textContent = `${(data.talkers || []).length} top talkers · ${data.enriched_ips || 0} enriched IPs cached`;
  talkersTable.setRows(data.talkers || []);
}

initShell('talkers', load);
load();
