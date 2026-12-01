import { $, esc, fmtBytes, initShell, SortableTable } from './core.js';

const devicesTable = new SortableTable({
  tableEl: $('tbl-devices'),
  defaultSortKey: 'bytes_total',
  columns: [
    {
      key: 'display_name',
      label: 'Device',
      render: (r) =>
        `<strong>${esc(r.display_name)}</strong> <span class="badge badge-info">${esc(r.category || 'other')}</span>`,
    },
    {
      key: 'ip',
      label: 'IP / MAC',
      render: (r) =>
        `<div class="mono"><strong>${esc(r.ip)}</strong></div><div class="mono muted" style="font-size:0.78rem;">${esc(r.mac)} ${r.vendor ? '· ' + esc(r.vendor) : ''}</div>`,
    },
    {
      key: 'connection',
      label: 'Link',
      render: (r) => {
        if (!r.connection) return '<span class="muted">-</span>';
        const sig = r.signal_dbm != null ? ` (${r.signal_dbm} dBm)` : '';
        return `<span class="badge ${r.connection === '5 GHz' ? 'badge-ok' : 'badge-info'}">${esc(r.connection)}</span><span class="muted mono">${esc(sig)}</span>`;
      },
    },
    { key: 'unique_peers', label: 'Unique Peers', type: 'number', render: (r) => `<span class="mono">${r.unique_peers.toLocaleString()}</span>` },
    { key: 'flow_count', label: 'Flows', type: 'number', render: (r) => `<span class="mono">${r.flow_count.toLocaleString()}</span>` },
    { key: 'bytes_tx', label: 'Upload (Tx)', type: 'number', render: (r) => `<span class="mono">${fmtBytes(r.bytes_tx)}</span>` },
    { key: 'bytes_rx', label: 'Download (Rx)', type: 'number', render: (r) => `<span class="mono">${fmtBytes(r.bytes_rx)}</span>` },
    { key: 'bytes_total', label: 'Total Traffic', type: 'number', render: (r) => `<strong class="mono">${fmtBytes(r.bytes_total)}</strong>` },
    { key: 'dns_queries', label: 'DNS Queries', type: 'number', render: (r) => `<span class="mono">${r.dns_queries.toLocaleString()}</span>` },
    {
      key: 'dns_blocked',
      label: 'Blocked DNS',
      type: 'number',
      render: (r) =>
        r.dns_blocked > 0
          ? `<span class="badge badge-danger">${r.dns_blocked.toLocaleString()}</span>`
          : '<span class="muted mono">0</span>',
    },
  ],
});

$('devices-q').addEventListener('input', (e) => devicesTable.setFilter(e.target.value));

async function load() {
  const data = await (await fetch('/api/v1/devices?limit=250')).json();
  const rows = data.devices || [];
  const totalBlk = rows.reduce((a, r) => a + (r.dns_blocked || 0), 0);
  $('devices-meta').textContent = `${rows.length} devices · ${totalBlk.toLocaleString()} total sinkholed DNS queries`;
  devicesTable.setRows(rows);
}

initShell('devices', load);
load();
