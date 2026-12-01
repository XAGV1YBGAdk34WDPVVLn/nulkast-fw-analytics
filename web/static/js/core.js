export const $ = (id) => document.getElementById(id);
export const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
export function fmtBytes(b) {
  const n = Number(b || 0);
  if (n >= 1073741824) return (n / 1073741824).toFixed(2) + ' GB';
  if (n >= 1048576) return (n / 1048576).toFixed(1) + ' MB';
  if (n >= 1024) return (n / 1024).toFixed(1) + ' KB';
  return n + ' B';
}

export function initShell(active, onReload) {
  const cur = document.documentElement.dataset.theme || 'dark';
  $('topbar').innerHTML = `
    <div class="brand">
      <span>NulKast-FW Analytics</span>
      <span class="badge badge-info">DuckDB + Parquet</span>
    </div>
    <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
      <button type="button" id="btn-enrich" class="btn">Enrich IPs</button>
      <button type="button" id="btn-sync" class="btn btn-ok">Sync Now</button>
      <div class="theme-switcher" id="theme-sw">
        <button type="button" class="theme-btn" data-t="dark" aria-pressed="${cur==='dark'}">Dark</button>
        <button type="button" class="theme-btn" data-t="light" aria-pressed="${cur==='light'}">Light</button>
        <button type="button" class="theme-btn" data-t="contrast" aria-pressed="${cur==='contrast'}">Contrast</button>
      </div>
    </div>`;
  $('nav').innerHTML = `
    <a href="/" class="${active==='overview'?'active':''}">Overview &amp; Heatmap</a>
    <a href="/devices" class="${active==='devices'?'active':''}">Devices</a>
    <a href="/talkers" class="${active==='talkers'?'active':''}">Enriched Talkers</a>
    <a href="/beacons" class="${active==='beacons'?'active':''}">Beaconing &amp; DGA</a>
    <a href="/investigate" class="${active==='investigate'?'active':''}">Deep Audit &amp; Investigate</a>
    <a href="http://10.100.0.1:8265" target="_blank" rel="noopener">Live Firewall ↗</a>`;

  $('theme-sw').addEventListener('click', (e) => {
    const b = e.target.closest('[data-t]');
    if (!b) return;
    document.documentElement.dataset.theme = b.dataset.t;
    try { localStorage.setItem('nulkast-theme', b.dataset.t); } catch (_) {}
    $('theme-sw').querySelectorAll('[data-t]').forEach((x) => x.setAttribute('aria-pressed', String(x === b)));
  });

  $('btn-sync').addEventListener('click', async () => {
    const btn = $('btn-sync');
    btn.disabled = true;
    btn.textContent = 'Syncing…';
    try {
      await fetch('/api/v1/sync', { method: 'POST' });
      if (onReload) await onReload();
    } finally {
      btn.disabled = false;
      btn.textContent = 'Sync Now';
    }
  });

  $('btn-enrich').addEventListener('click', async () => {
    const btn = $('btn-enrich');
    btn.disabled = true;
    btn.textContent = 'Enriching…';
    try {
      await fetch('/api/v1/enrich', { method: 'POST' });
      if (onReload) await onReload();
    } finally {
      btn.disabled = false;
      btn.textContent = 'Enrich IPs';
    }
  });
}

/**
 * Universal client-side sortable & filterable table controller.
 * Every column header is clickable for ascending/descending sort.
 */
export class SortableTable {
  constructor({ tableEl, columns, defaultSortKey, defaultSortDir = 'desc', emptyText = 'No rows' }) {
    this.tableEl = tableEl;
    this.columns = columns;
    this.sortKey = defaultSortKey || columns[0].key;
    this.sortDir = defaultSortDir;
    this.emptyText = emptyText;
    this.rows = [];
    this.filterText = '';
    this._buildHeader();
  }

  _buildHeader() {
    let thead = this.tableEl.querySelector('thead');
    if (!thead) {
      thead = document.createElement('thead');
      this.tableEl.prepend(thead);
    }
    thead.innerHTML = `<tr>${this.columns.map((c) =>
      `<th class="sortable" data-sort-key="${esc(c.key)}">${esc(c.label)}</th>`
    ).join('')}</tr>`;
    thead.addEventListener('click', (e) => {
      const th = e.target.closest('th[data-sort-key]');
      if (!th) return;
      const key = th.dataset.sortKey;
      if (this.sortKey === key) {
        this.sortDir = this.sortDir === 'desc' ? 'asc' : 'desc';
      } else {
        this.sortKey = key;
        const col = this.columns.find((c) => c.key === key);
        this.sortDir = col && col.type === 'number' ? 'desc' : 'asc';
      }
      this.render();
    });
  }

  setRows(rows) {
    this.rows = Array.isArray(rows) ? rows : [];
    this.render();
  }

  setFilter(text) {
    this.filterText = String(text || '').trim().toLowerCase();
    this.render();
  }

  render() {
    this.tableEl.querySelectorAll('th[data-sort-key]').forEach((th) => {
      th.classList.remove('sort-asc', 'sort-desc');
      if (th.dataset.sortKey === this.sortKey) {
        th.classList.add(this.sortDir === 'asc' ? 'sort-asc' : 'sort-desc');
      }
    });

    const filtered = this.filterText
      ? this.rows.filter((r) => JSON.stringify(r).toLowerCase().includes(this.filterText))
      : this.rows.slice();

    const col = this.columns.find((c) => c.key === this.sortKey) || this.columns[0];
    const dir = this.sortDir === 'asc' ? 1 : -1;
    filtered.sort((a, b) => {
      const va = col.sortValue ? col.sortValue(a) : a[col.key];
      const vb = col.sortValue ? col.sortValue(b) : b[col.key];
      if (col.type === 'number') {
        return (Number(va || 0) - Number(vb || 0)) * dir;
      }
      return String(va ?? '').localeCompare(String(vb ?? ''), undefined, { numeric: true, sensitivity: 'base' }) * dir;
    });

    let tbody = this.tableEl.querySelector('tbody');
    if (!tbody) {
      tbody = document.createElement('tbody');
      this.tableEl.appendChild(tbody);
    }
    if (!filtered.length) {
      tbody.innerHTML = `<tr><td colspan="${this.columns.length}" class="muted" style="text-align:center;padding:18px;">${esc(this.emptyText)}</td></tr>`;
      return filtered.length;
    }
    tbody.innerHTML = filtered.map((r) =>
      `<tr>${this.columns.map((c) => `<td>${c.render ? c.render(r) : esc(r[c.key])}</td>`).join('')}</tr>`
    ).join('');
    return filtered.length;
  }
}
