import { $, esc, initShell, SortableTable } from './core.js';

const beaconsTable = new SortableTable({
  tableEl: $('tbl-beacons'),
  defaultSortKey: 'jitter_cv',
  defaultSortDir: 'asc',
  columns: [
    { key: 'dst_ip', label: 'Remote IP', render: (r) => `<strong class="mono">${esc(r.dst_ip)}</strong>` },
    { key: 'country', label: 'Country', render: (r) => r.country ? `<span class="badge badge-info">${esc(r.country)}</span>` : '<span class="muted">-</span>' },
    { key: 'app_label', label: 'Service / Owner', render: (r) => `<strong>${esc(r.app_label)}</strong>` },
    { key: 'ptr', label: 'Reverse DNS', render: (r) => `<span class="mono muted">${esc(r.ptr || '-')}</span>` },
    { key: 'dst_port', label: 'Port', type: 'number', render: (r) => `<span class="mono">${esc(r.proto)}/${r.dst_port}</span> <span class="muted">${esc(r.port_label)}</span>` },
    { key: 'hits', label: 'Hits', type: 'number', render: (r) => `<span class="mono">${r.hits}</span>` },
    { key: 'avg_interval_s', label: 'Avg Interval (s)', type: 'number', render: (r) => `<span class="mono">${r.avg_interval_s}s</span>` },
    { key: 'jitter_cv', label: 'Jitter CV', type: 'number', render: (r) => `<span class="badge ${r.jitter_cv < 0.15 ? 'badge-danger' : 'badge-warn'}">${r.jitter_cv}</span>` },
  ],
});

const dgaTable = new SortableTable({
  tableEl: $('tbl-dga'),
  defaultSortKey: 'entropy',
  columns: [
    { key: 'domain', label: 'Domain', render: (r) => `<span class="mono">${esc(r.domain)}</span>` },
    { key: 'entropy', label: 'Entropy', type: 'number', render: (r) => `<span class="badge ${r.entropy >= 4.0 ? 'badge-danger' : 'badge-warn'}">${r.entropy}</span>` },
    { key: 'label_len', label: 'Label Len', type: 'number', render: (r) => `<span class="mono">${r.label_len}</span>` },
    { key: 'queries', label: 'Queries', type: 'number', render: (r) => `<span class="mono">${r.queries}</span>` },
    { key: 'action', label: 'Status', render: (r) => `<span class="badge ${r.action === 'sinkholed' ? 'badge-danger' : 'badge-ok'}">${esc(r.action)}</span>` },
  ],
});

$('beacons-q').addEventListener('input', (e) => beaconsTable.setFilter(e.target.value));
$('dga-q').addEventListener('input', (e) => dgaTable.setFilter(e.target.value));

async function load() {
  const data = await (await fetch('/api/v1/beacons')).json();
  beaconsTable.setRows(data.beacons || []);
  dgaTable.setRows(data.dga_candidates || []);
}

initShell('beacons', load);
load();
