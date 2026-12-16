/**
 * Azimane Founder Admin Console (/admin.html)
 * Strict CSP · Zero external dependencies · XSS-safe DOM rendering (textContent only)
 */

const TAB_TOKEN_KEY = 'azimane_admin_token';

const state = {
  theme: localStorage.getItem('azimane_web_theme') === 'light' ? 'light' : 'dark',
  token: '',
  summary: null
};

function applyTheme() {
  document.documentElement.setAttribute('data-theme', state.theme);
  const btn = document.getElementById('btn-theme');
  if (btn) {
    btn.textContent = state.theme === 'dark' ? 'Obsidian' : 'Daylight';
  }
}

function setVisible(el, show) {
  if (!el) return;
  el.classList.toggle('hidden', !show);
}

function showAuthError(msg) {
  const errEl = document.getElementById('admin-auth-error');
  if (!errEl) return;
  if (!msg) {
    errEl.textContent = '';
    errEl.classList.remove('visible');
    return;
  }
  errEl.textContent = msg;
  errEl.classList.add('visible');
}

function setAuthenticatedUi(authed) {
  setVisible(document.getElementById('admin-auth-card'), !authed);
  setVisible(document.getElementById('admin-dashboard'), authed);
  setVisible(document.getElementById('btn-refresh'), authed);
  setVisible(document.getElementById('btn-export-csv'), authed);
  setVisible(document.getElementById('btn-logout'), authed);
}

function clearElement(el) {
  while (el && el.firstChild) {
    el.removeChild(el.firstChild);
  }
}

function formatPct(num, denom) {
  if (!denom || denom <= 0) return '0.0%';
  return `${((num / denom) * 100).toFixed(1)}%`;
}

function formatLocalTime(isoStr) {
  if (!isoStr) return '—';
  try {
    const dt = new Date(isoStr);
    if (Number.isNaN(dt.getTime())) return String(isoStr);
    return dt.toLocaleString(undefined, {
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit'
    });
  } catch {
    return String(isoStr);
  }
}

function renderBreakdownBars(containerId, countsObj, emptyText = '尚無資料') {
  const container = document.getElementById(containerId);
  if (!container) return;
  clearElement(container);

  const entries = Object.entries(countsObj || {}).sort((a, b) => Number(b[1]) - Number(a[1]));
  if (entries.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'admin-empty';
    empty.textContent = emptyText;
    container.appendChild(empty);
    return;
  }

  const total = entries.reduce((acc, [, v]) => acc + Number(v || 0), 0);
  const max = Math.max(1, ...entries.map(([, v]) => Number(v || 0)));

  for (const [label, rawCount] of entries) {
    const count = Number(rawCount || 0);
    const row = document.createElement('div');
    row.className = 'admin-bar-row';

    const meta = document.createElement('div');
    meta.className = 'admin-bar-meta';

    const nameEl = document.createElement('span');
    nameEl.className = 'admin-bar-name';
    nameEl.textContent = label;

    const valEl = document.createElement('span');
    valEl.className = 'admin-bar-val';
    valEl.textContent = `${count} (${formatPct(count, total)})`;

    meta.appendChild(nameEl);
    meta.appendChild(valEl);

    const track = document.createElement('div');
    track.className = 'admin-bar-track';

    const fill = document.createElement('div');
    fill.className = 'admin-bar-fill';
    fill.style.width = `${Math.max(4, Math.round((count / max) * 100))}%`;

    track.appendChild(fill);
    row.appendChild(meta);
    row.appendChild(track);
    container.appendChild(row);
  }
}

function renderFunnelTable(metricsByDay) {
  const tbody = document.getElementById('funnel-tbody');
  if (!tbody) return;
  clearElement(tbody);

  const days = Object.keys(metricsByDay || {}).sort((a, b) => b.localeCompare(a));
  if (days.length === 0) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 9;
    td.className = 'admin-empty-cell';
    td.textContent = '近 14 天尚無互動紀錄（請開啟 azimane.dev 瀏覽或點擊 Copy 測試）。';
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  for (const day of days) {
    const d = metricsByDay[day] || {};
    const submits =
      Number(d.waitlist_submit_pro || 0) +
      Number(d.waitlist_submit_team || 0) +
      Number(d.waitlist_submit_enterprise || 0);

    const cells = [
      day,
      Number(d.page_view || 0),
      Number(d.copy_install || 0),
      Number(d.click_github || 0),
      Number(d.click_npm || 0),
      Number(d.select_pro || 0),
      Number(d.select_team || 0),
      submits,
      Number(d.demo_probe_click || 0)
    ];

    const tr = document.createElement('tr');
    cells.forEach((val, idx) => {
      const td = document.createElement('td');
      td.className = idx === 0 ? 'mono' : 'mono num';
      td.textContent = String(val);
      tr.appendChild(td);
    });
    tbody.appendChild(tr);
  }
}

function renderLeadsTable(recent) {
  const tbody = document.getElementById('leads-tbody');
  const hint = document.getElementById('leads-count-hint');
  if (!tbody) return;
  clearElement(tbody);

  const list = Array.isArray(recent) ? recent : [];
  if (hint) hint.textContent = `顯示最新 ${list.length} 筆`;

  if (list.length === 0) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 6;
    td.className = 'admin-empty-cell';
    td.textContent = '目前尚無 Waitlist 預約名單。';
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  for (const item of list) {
    const tr = document.createElement('tr');

    const tdTime = document.createElement('td');
    tdTime.className = 'mono';
    tdTime.textContent = formatLocalTime(item.submittedAt);

    const tdEmail = document.createElement('td');
    tdEmail.className = 'mono';
    tdEmail.textContent = String(item.email || '');

    const tdPlan = document.createElement('td');
    const badge = document.createElement('span');
    const planKey = String(item.plan || 'pro').toLowerCase();
    badge.className = `admin-plan-pill plan-${planKey}`;
    badge.textContent = planKey.toUpperCase();
    tdPlan.appendChild(badge);

    const tdHarness = document.createElement('td');
    tdHarness.textContent = String(item.harness || 'unknown');

    const tdSource = document.createElement('td');
    tdSource.className = 'mono';
    tdSource.textContent = String(item.source || 'direct');

    const tdNote = document.createElement('td');
    tdNote.className = 'admin-note-cell';
    tdNote.textContent = String(item.note || '—');

    tr.appendChild(tdTime);
    tr.appendChild(tdEmail);
    tr.appendChild(tdPlan);
    tr.appendChild(tdHarness);
    tr.appendChild(tdSource);
    tr.appendChild(tdNote);
    tbody.appendChild(tr);
  }
}

function renderDashboard(data) {
  state.summary = data;
  const waitlist = data.waitlist || {};
  const byPlan = waitlist.byPlan || {};
  const metricsByDay = data.metricsByDay || {};

  const updatedEl = document.getElementById('admin-updated-at');
  if (updatedEl) {
    updatedEl.textContent = `最後更新：${formatLocalTime(data.generatedAt)}`;
  }

  // KPI 1: Total Waitlist
  const totalLeads = Number(waitlist.total || 0);
  document.getElementById('kpi-total-leads').textContent = String(totalLeads);
  document.getElementById('kpi-total-leads-sub').textContent =
    `Pro ${Number(byPlan.pro || 0)} · Team ${Number(byPlan.team || 0)} · Enterprise ${Number(byPlan.enterprise || 0)}`;

  // 14-day sums + today UTC
  const todayStr = new Date().toISOString().slice(0, 10);
  const todayStats = metricsByDay[todayStr] || {};
  document.getElementById('kpi-today-views').textContent =
    `${Number(todayStats.page_view || 0)} / ${Number(todayStats.copy_install || 0)}`;
  document.getElementById('kpi-today-date').textContent = `UTC 日期：${todayStr}`;

  let sumViews = 0;
  let sumCopies = 0;
  let sumSubmits = 0;
  for (const dayObj of Object.values(metricsByDay)) {
    sumViews += Number(dayObj?.page_view || 0);
    sumCopies += Number(dayObj?.copy_install || 0);
    sumSubmits +=
      Number(dayObj?.waitlist_submit_pro || 0) +
      Number(dayObj?.waitlist_submit_team || 0) +
      Number(dayObj?.waitlist_submit_enterprise || 0);
  }

  document.getElementById('kpi-copy-rate').textContent = formatPct(sumCopies, sumViews);
  document.getElementById('kpi-copy-sub').textContent = `${sumCopies} copies / ${sumViews} views`;

  document.getElementById('kpi-conv-rate').textContent = formatPct(sumSubmits, sumViews);
  document.getElementById('kpi-conv-sub').textContent = `${sumSubmits} submits / ${sumViews} views`;

  renderBreakdownBars('breakdown-plan', waitlist.byPlan);
  renderBreakdownBars('breakdown-source', waitlist.bySource);
  renderBreakdownBars('breakdown-harness', waitlist.byHarness);
  renderFunnelTable(metricsByDay);
  renderLeadsTable(waitlist.recent);
}

function sanitizeCsvCell(raw) {
  let str = String(raw ?? '').replace(/\r?\n/g, ' ');
  // Prevent CSV formula injection in Excel / Google Sheets
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  return `"${str.replace(/"/g, '""')}"`;
}

function exportLeadsCsv() {
  const list = state.summary?.waitlist?.recent || [];
  const header = ['submittedAt', 'email', 'plan', 'harness', 'source', 'note'];
  const lines = [header.join(',')];
  for (const row of list) {
    lines.push(
      [
        sanitizeCsvCell(row.submittedAt),
        sanitizeCsvCell(row.email),
        sanitizeCsvCell(row.plan),
        sanitizeCsvCell(row.harness),
        sanitizeCsvCell(row.source),
        sanitizeCsvCell(row.note)
      ].join(',')
    );
  }
  const csvContent = '\uFEFF' + lines.join('\r\n');
  const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `azimane-waitlist-${new Date().toISOString().slice(0, 10)}.csv`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

async function fetchSummary(token) {
  showAuthError('');
  const unlockBtn = document.getElementById('btn-unlock');
  const refreshBtn = document.getElementById('btn-refresh');
  if (unlockBtn) unlockBtn.disabled = true;
  if (refreshBtn) refreshBtn.disabled = true;

  try {
    const res = await fetch('/api/admin/summary', {
      method: 'GET',
      cache: 'no-store',
      headers: {
        Authorization: `Bearer ${token}`
      }
    });

    if (res.status === 401) {
      sessionStorage.removeItem(TAB_TOKEN_KEY);
      state.token = '';
      setAuthenticatedUi(false);
      showAuthError('密碼錯誤（401 Unauthorized），請確認 ADMIN_METRICS_TOKEN 是否完全相符。');
      return false;
    }
    if (res.status === 404) {
      sessionStorage.removeItem(TAB_TOKEN_KEY);
      state.token = '';
      setAuthenticatedUi(false);
      showAuthError('尚未設定 ADMIN_METRICS_TOKEN（404），請先至 Cloudflare Worker Secrets 新增。');
      return false;
    }

    const data = await res.json().catch(() => null);
    if (!res.ok || !data?.ok) {
      showAuthError(`載入失敗（HTTP ${res.status}）`);
      return false;
    }

    state.token = token;
    const remember = document.getElementById('admin-remember-tab')?.checked;
    if (remember) {
      sessionStorage.setItem(TAB_TOKEN_KEY, token);
    } else {
      sessionStorage.removeItem(TAB_TOKEN_KEY);
    }

    setAuthenticatedUi(true);
    renderDashboard(data);
    return true;
  } catch (err) {
    showAuthError(`連線錯誤：${err?.message || err}`);
    return false;
  } finally {
    if (unlockBtn) unlockBtn.disabled = false;
    if (refreshBtn) refreshBtn.disabled = false;
  }
}

function logout() {
  state.token = '';
  state.summary = null;
  sessionStorage.removeItem(TAB_TOKEN_KEY);
  const input = document.getElementById('admin-token-input');
  if (input) input.value = '';
  clearElement(document.getElementById('funnel-tbody'));
  clearElement(document.getElementById('leads-tbody'));
  setAuthenticatedUi(false);
  showAuthError('');
}

function wireEvents() {
  const themeBtn = document.getElementById('btn-theme');
  if (themeBtn) {
    themeBtn.addEventListener('click', () => {
      state.theme = state.theme === 'dark' ? 'light' : 'dark';
      localStorage.setItem('azimane_web_theme', state.theme);
      applyTheme();
    });
  }

  const authForm = document.getElementById('admin-auth-form');
  if (authForm) {
    authForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const token = (document.getElementById('admin-token-input')?.value || '').trim();
      if (!token) return;
      await fetchSummary(token);
    });
  }

  const refreshBtn = document.getElementById('btn-refresh');
  if (refreshBtn) {
    refreshBtn.addEventListener('click', () => {
      if (state.token) fetchSummary(state.token);
    });
  }

  const exportBtn = document.getElementById('btn-export-csv');
  if (exportBtn) {
    exportBtn.addEventListener('click', exportLeadsCsv);
  }

  const logoutBtn = document.getElementById('btn-logout');
  if (logoutBtn) {
    logoutBtn.addEventListener('click', logout);
  }
}

applyTheme();
wireEvents();

const savedTabToken = sessionStorage.getItem(TAB_TOKEN_KEY);
if (savedTabToken) {
  fetchSummary(savedTabToken);
} else {
  setAuthenticatedUi(false);
}
