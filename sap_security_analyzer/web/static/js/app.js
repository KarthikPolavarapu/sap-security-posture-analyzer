/* ============================================================
   app.js — Main SPA logic for SSPA dashboard
   ============================================================ */

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------
let appInfo = null;        // from /api/info
let appDetails = null;     // from /api/details (lazy-loaded)
let scanResult = null;     // from /api/scan
let uploadedFiles = [];    // File objects from drag/drop
let detectedFiles = [];    // results from /api/detect
let fileOverrides = {};    // filename → forced table name

const CATEGORY_PAGES = ['user_security', 'sod', 'critical_access', 'role_design', 'system_config'];

const TABLE_REQUIRED_HINT = {
  user_security:   'USR02',
  sod:             'AGR_USERS, AGR_TCODES',
  critical_access: 'AGR_USERS, AGR_TCODES, AGR_1251',
  role_design:     'AGR_USERS, AGR_TCODES, AGR_DEFINE',
  system_config:   'system_params.json',
};

const HELP_TABLE_DATA = [
  ['User accounts',       'USR02',      'Default users, dormant accounts, lock status'],
  ['Role assignments',    'AGR_USERS',  'SUPER group users, over-shared roles'],
  ['Transactions',        'AGR_TCODES', 'SoD conflicts, critical transaction access'],
  ['Authorizations',      'AGR_1251',   'Critical auth objects (S_DEVELOP, S_TABU_DIS)'],
  ['Role definitions',    'AGR_DEFINE', 'Role definitions and metadata'],
  ['Composite roles',     'AGR_AGRS',   'Composite role hierarchy analysis'],
  ['System params',       'JSON/CSV',   'Password policy, lockout, audit settings'],
  ['User login details',  'USR41',      'Last login timestamps'],
  ['User change history', 'USH02',      'User modification audit trail'],
  ['Password exclusions', 'USR40',      'Password exclusion list'],
  ['Auth check indicators','USOBT_C',   'Authorization object check indicators'],
  ['Auth object txns',    'USOBX_C',    'Authorization object transaction assignments'],
  ['Transaction catalog', 'TSTC/TSTCT', 'Transaction code names and descriptions'],
];

// ---------------------------------------------------------------------------
// Init
// ---------------------------------------------------------------------------
document.addEventListener('DOMContentLoaded', async () => {
  setupUploadZone();
  populateHelpTable();
  await loadInfo();
  handleHashChange();
  window.addEventListener('hashchange', handleHashChange);
});

async function loadInfo() {
  try {
    const resp = await fetch('/api/info');
    appInfo = await resp.json();
    document.getElementById('stat-rules').textContent = appInfo.rules_count;
    document.getElementById('stat-analyzers').textContent = appInfo.analyzers.length;
    document.getElementById('stat-frameworks').textContent = appInfo.frameworks.length;
    document.getElementById('stat-tables').textContent = appInfo.tables_supported;
  } catch (e) {
    console.error('Failed to load info:', e);
  }
}

// ---------------------------------------------------------------------------
// Info Detail Pages (rules, analyzers, frameworks, tables)
// ---------------------------------------------------------------------------
const INFO_PAGES = ['info-rules', 'info-analyzers', 'info-frameworks', 'info-tables'];

async function loadDetails() {
  if (appDetails) return appDetails;
  try {
    const resp = await fetch('/api/details');
    appDetails = await resp.json();
  } catch (e) {
    console.error('Failed to load details:', e);
    appDetails = { rules: [], analyzers: [], frameworks: [], tables: [] };
  }
  return appDetails;
}

const SEV_BADGE = {
  critical: 'badge-critical',
  high: 'badge-high',
  medium: 'badge-medium',
  low: 'badge-low',
  info: 'badge-info',
};

async function renderInfoPage(section) {
  const data = await loadDetails();
  const title = document.getElementById('info-page-title');
  const desc  = document.getElementById('info-page-desc');
  const content = document.getElementById('info-page-content');

  if (section === 'rules') {
    title.textContent = `${data.rules.length} Security Rules`;
    desc.textContent = 'All detection rules organized by category and severity. Each rule checks for a specific security risk.';
    content.innerHTML = renderRulesPage(data.rules);
  } else if (section === 'analyzers') {
    title.textContent = `${data.analyzers.length} Analyzers`;
    desc.textContent = 'Security analysis engines that run rules against uploaded SAP data.';
    content.innerHTML = renderAnalyzersPage(data.analyzers);
  } else if (section === 'frameworks') {
    title.textContent = `${data.frameworks.length} Compliance Frameworks`;
    desc.textContent = 'Industry compliance frameworks mapped to security rules for coverage reporting.';
    content.innerHTML = renderFrameworksPage(data.frameworks);
  } else if (section === 'tables') {
    title.textContent = `${data.tables.length} Supported Tables`;
    desc.textContent = 'SAP tables the tool can ingest. Upload SE16 exports or custom extracts of these tables.';
    content.innerHTML = renderTablesPage(data.tables);
  }
}

function renderRulesPage(rules) {
  // Group by category
  const byCategory = {};
  rules.forEach(r => {
    const cat = r.category_label || r.category;
    if (!byCategory[cat]) byCategory[cat] = [];
    byCategory[cat].push(r);
  });

  let html = '';
  for (const [cat, catRules] of Object.entries(byCategory)) {
    html += `<div class="mb-8">`;
    html += `<h3 class="text-lg font-bold mb-3 flex items-center gap-2">
      <span class="badge badge-table">${catRules.length}</span> ${escapeHtml(cat)}
    </h3>`;
    html += `<div class="space-y-2">`;
    catRules.forEach(r => {
      const tables = r.required_tables.length > 0
        ? r.required_tables.map(t => `<span class="badge badge-table" style="font-size:0.6rem;padding:1px 4px">${t}</span>`).join(' ')
        : '<span class="text-text-muted" style="font-size:0.7rem">No tables required</span>';
      html += `
        <div class="group-card">
          <div class="group-card-header" onclick="toggleGroup(this)">
            <span class="chevron">&#9654;</span>
            <span class="badge ${SEV_BADGE[r.severity] || 'badge-info'}">${r.severity.toUpperCase()}</span>
            <span class="text-sm font-mono text-accent">${escapeHtml(r.id)}</span>
            <span class="text-sm flex-1">${escapeHtml(r.title)}</span>
          </div>
          <div class="group-card-body">
            <p class="text-sm text-text-muted mb-2">${escapeHtml(r.description)}</p>
            <div class="flex items-center gap-2 mt-2">
              <span class="text-xs text-text-muted">Required:</span> ${tables}
            </div>
          </div>
        </div>`;
    });
    html += `</div></div>`;
  }
  return html;
}

function renderAnalyzersPage(analyzers) {
  let html = '<div class="grid grid-cols-1 gap-4">';
  analyzers.forEach(a => {
    const tables = a.required_tables && a.required_tables.length > 0
      ? a.required_tables.map(t => `<span class="badge badge-table">${t}</span>`).join(' ')
      : '<span class="text-text-muted text-xs">Determined per rule</span>';
    html += `
      <div class="bg-bg-card border border-border-color rounded-lg p-5">
        <div class="flex items-center gap-3 mb-2">
          <h3 class="text-lg font-bold">${escapeHtml(a.label)}</h3>
          <span class="badge badge-table">${a.rules_count} rules</span>
        </div>
        <p class="text-sm text-text-muted mb-3">${escapeHtml(a.description)}</p>
        <div class="flex items-center gap-2 flex-wrap">
          <span class="text-xs text-text-muted">Required tables:</span> ${tables}
        </div>
      </div>`;
  });
  html += '</div>';
  return html;
}

function renderFrameworksPage(frameworks) {
  let html = '<div class="grid grid-cols-1 gap-4">';
  frameworks.forEach(f => {
    const pct = f.total_controls > 0
      ? ((f.applicable_controls / f.total_controls) * 100).toFixed(0)
      : 0;
    const barColor = pct >= 70 ? '#28a745' : pct >= 40 ? '#ffc107' : '#dc3545';
    html += `
      <div class="bg-bg-card border border-border-color rounded-lg p-5">
        <div class="flex items-center justify-between mb-3">
          <div>
            <h3 class="text-lg font-bold">${escapeHtml(f.name)}</h3>
            <p class="text-xs text-text-muted">Version ${escapeHtml(f.version)}</p>
          </div>
          <div class="text-right">
            <div class="text-2xl font-bold text-accent">${f.applicable_controls}</div>
            <div class="text-xs text-text-muted">applicable controls</div>
          </div>
        </div>
        <div class="grid grid-cols-3 gap-4 mb-3 text-center">
          <div>
            <div class="text-xl font-bold">${f.total_controls}</div>
            <div class="text-xs text-text-muted">Total Controls</div>
          </div>
          <div>
            <div class="text-xl font-bold">${f.applicable_controls}</div>
            <div class="text-xs text-text-muted">SAP Applicable</div>
          </div>
          <div>
            <div class="text-xl font-bold">${f.total_controls - f.applicable_controls}</div>
            <div class="text-xs text-text-muted">Not Applicable</div>
          </div>
        </div>
        <div class="progress-bar-bg">
          <div class="progress-bar-fill" style="width:${pct}%;background:${barColor}"></div>
        </div>
        <p class="text-xs text-text-muted mt-1">${pct}% of controls applicable to SAP</p>
      </div>`;
  });
  html += '</div>';
  return html;
}

function renderTablesPage(tables) {
  let html = `<table class="data-table">
    <thead><tr>
      <th>Table</th>
      <th>Description</th>
    </tr></thead>
    <tbody>`;
  tables.forEach(t => {
    html += `<tr>
      <td><span class="badge badge-table">${escapeHtml(t.name)}</span></td>
      <td>${escapeHtml(t.description)}</td>
    </tr>`;
  });
  html += '</tbody></table>';
  return html;
}

// ---------------------------------------------------------------------------
// Routing
// ---------------------------------------------------------------------------
function handleHashChange() {
  const hash = (location.hash || '#upload').slice(1);

  // Info pages are always accessible (no scan needed)
  const infoMatch = hash.match(/^info-(rules|analyzers|frameworks|tables)$/);

  // If no scan yet and not an info page, show upload
  if (!scanResult && !infoMatch && hash !== 'upload') {
    location.hash = '#upload';
    return;
  }

  // Hide all pages
  document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));

  // Update nav active state
  document.querySelectorAll('.nav-link').forEach(a => a.classList.remove('active'));
  const activeNav = document.querySelector(`.nav-link[data-page="${hash}"]`);
  if (activeNav) activeNav.classList.add('active');

  if (infoMatch) {
    show('page-info');
    renderInfoPage(infoMatch[1]);
  } else if (hash === 'upload' || !scanResult) {
    show('page-upload');
  } else if (hash === 'overview') {
    show('page-overview');
    renderOverview();
  } else if (hash === 'compliance') {
    show('page-compliance');
    renderCompliance();
  } else if (CATEGORY_PAGES.includes(hash)) {
    show('page-category');
    renderCategory(hash);
  } else {
    show('page-overview');
    renderOverview();
  }
}

function show(pageId) {
  const el = document.getElementById(pageId);
  if (el) el.classList.add('active');
}

function navigateTo(page) {
  location.hash = '#' + page;
}

// ---------------------------------------------------------------------------
// Upload Zone
// ---------------------------------------------------------------------------
function setupUploadZone() {
  const zone = document.getElementById('upload-zone');
  const input = document.getElementById('file-input');

  zone.addEventListener('click', () => input.click());

  zone.addEventListener('dragover', (e) => {
    e.preventDefault();
    zone.classList.add('dragover');
  });
  zone.addEventListener('dragleave', () => {
    zone.classList.remove('dragover');
  });
  zone.addEventListener('drop', (e) => {
    e.preventDefault();
    zone.classList.remove('dragover');
    handleFiles(e.dataTransfer.files);
  });

  input.addEventListener('change', () => {
    if (input.files.length) handleFiles(input.files);
  });
}

async function handleFiles(fileList) {
  // Merge with existing files (avoid duplicates by name)
  const existing = new Set(uploadedFiles.map(f => f.name));
  for (const f of fileList) {
    if (!existing.has(f.name)) {
      uploadedFiles.push(f);
    }
  }

  // Detect tables
  const formData = new FormData();
  for (const f of uploadedFiles) {
    formData.append('files', f);
  }

  try {
    const resp = await fetch('/api/detect', { method: 'POST', body: formData });
    const data = await resp.json();
    detectedFiles = data.files;
    renderDetectedFiles();
  } catch (e) {
    console.error('Detection failed:', e);
  }
}

function renderDetectedFiles() {
  const container = document.getElementById('detected-files');
  container.innerHTML = '';

  let hasRecognized = false;

  detectedFiles.forEach((df, idx) => {
    const card = document.createElement('div');
    card.className = 'file-card';
    card.style.animationDelay = (idx * 0.08) + 's';

    const isRecognized = df.table && df.tier !== 'unknown';
    const isAmbiguous = df.tier === 'content_ambiguous';

    if (isRecognized) hasRecognized = true;

    let statusHtml = '';
    if (isRecognized && !isAmbiguous) {
      statusHtml = `
        <span class="badge badge-table">${df.table}</span>
        <span class="text-xs text-text-muted">${df.description}</span>
      `;
    } else if (isAmbiguous) {
      statusHtml = `
        <span class="badge badge-medium">Ambiguous</span>
        <span class="text-xs text-text-muted">${df.table}?</span>
        ${buildOverrideDropdown(df.filename, df.table)}
      `;
    } else {
      statusHtml = `
        <span class="badge badge-info">Unknown</span>
        ${buildOverrideDropdown(df.filename, null)}
      `;
    }

    card.innerHTML = `
      <span class="file-icon">&#128196;</span>
      <div class="flex-1 min-w-0">
        <p class="text-sm font-medium truncate">${escapeHtml(df.filename)}</p>
        <div class="flex items-center gap-2 mt-1 flex-wrap">
          ${statusHtml}
        </div>
      </div>
      <button class="btn-ghost text-xs px-2 py-1" onclick="removeFile(${idx})" title="Remove">&times;</button>
    `;
    container.appendChild(card);
  });

  // Show/hide scan button
  const btn = document.getElementById('btn-scan');
  if (hasRecognized || detectedFiles.some(df => df.table)) {
    btn.classList.remove('hidden');
    btn.disabled = false;
  } else if (detectedFiles.length > 0) {
    btn.classList.remove('hidden');
    btn.disabled = true;
  } else {
    btn.classList.add('hidden');
  }
}

function buildOverrideDropdown(filename, currentTable) {
  const tables = appInfo ? Object.keys(appInfo.accepted_tables) : [];
  const options = ['Auto-detect', ...tables, 'SYSTEM_PARAMS'];

  let html = `<select class="override-select" onchange="setOverride('${escapeAttr(filename)}', this.value)">`;
  for (const opt of options) {
    const selected = (opt === currentTable) ? 'selected' : '';
    html += `<option value="${opt}" ${selected}>${opt}</option>`;
  }
  html += '</select>';
  return html;
}

function setOverride(filename, value) {
  if (value === 'Auto-detect') {
    delete fileOverrides[filename];
  } else {
    fileOverrides[filename] = value;
  }
  // Re-check scan button
  const btn = document.getElementById('btn-scan');
  const hasRecognized = detectedFiles.some(df => df.table && df.tier !== 'unknown') ||
                        Object.keys(fileOverrides).length > 0;
  btn.disabled = !hasRecognized;
}

function removeFile(idx) {
  const removed = uploadedFiles.splice(idx, 1)[0];
  if (removed) {
    delete fileOverrides[removed.name];
    detectedFiles = detectedFiles.filter(df => df.filename !== removed.name);
  }
  renderDetectedFiles();
  if (uploadedFiles.length === 0) {
    document.getElementById('btn-scan').classList.add('hidden');
  }
}

// ---------------------------------------------------------------------------
// Scan
// ---------------------------------------------------------------------------
async function runScan() {
  const btn = document.getElementById('btn-scan');
  const loading = document.getElementById('scan-loading');

  btn.classList.add('hidden');
  loading.classList.remove('hidden');

  const formData = new FormData();
  for (const f of uploadedFiles) {
    formData.append('files', f);
  }
  formData.append('overrides', JSON.stringify(fileOverrides));

  try {
    const resp = await fetch('/api/scan', { method: 'POST', body: formData });
    if (!resp.ok) {
      const err = await resp.json().catch(() => ({ detail: 'Scan failed' }));
      throw new Error(err.detail || 'Scan failed');
    }
    scanResult = await resp.json();
    onScanComplete();
  } catch (e) {
    console.error('Scan error:', e);
    loading.innerHTML = `
      <p class="text-sev-critical text-lg">Scan failed</p>
      <p class="text-text-muted text-sm mt-1">${escapeHtml(e.message)}</p>
      <button class="btn-secondary mt-4" onclick="resetScanUI()">Try Again</button>
    `;
  }
}

function onScanComplete() {
  // Switch sidebar to scan mode
  document.getElementById('sidebar-stats').classList.add('hidden');
  document.getElementById('sidebar-nav').classList.remove('hidden');
  document.getElementById('sidebar-scan-summary').classList.remove('hidden');

  // Fill sidebar summary
  const summary = scanResult.scan.findings_summary;
  document.getElementById('sidebar-total').textContent = summary.total;
  document.getElementById('sidebar-critical').textContent =
    (summary.by_severity.critical || 0) + ' critical';
  document.getElementById('sidebar-high').textContent =
    (summary.by_severity.high || 0) + ' high';

  // Navigate to overview
  navigateTo('overview');
}

function resetScan() {
  scanResult = null;
  uploadedFiles = [];
  detectedFiles = [];
  fileOverrides = {};

  // Reset sidebar
  document.getElementById('sidebar-stats').classList.remove('hidden');
  document.getElementById('sidebar-nav').classList.add('hidden');
  document.getElementById('sidebar-scan-summary').classList.add('hidden');

  // Reset upload page
  document.getElementById('detected-files').innerHTML = '';
  document.getElementById('btn-scan').classList.add('hidden');
  document.getElementById('scan-loading').classList.add('hidden');
  document.getElementById('scan-loading').innerHTML = `
    <div class="spinner mx-auto mb-4"></div>
    <p class="text-accent text-lg">Running security scan...</p>
    <p class="text-text-muted text-sm mt-1">Analyzing files against security rules</p>
  `;

  // Reset file input
  document.getElementById('file-input').value = '';

  navigateTo('upload');
}

function resetScanUI() {
  document.getElementById('scan-loading').classList.add('hidden');
  document.getElementById('scan-loading').innerHTML = `
    <div class="spinner mx-auto mb-4"></div>
    <p class="text-accent text-lg">Running security scan...</p>
    <p class="text-text-muted text-sm mt-1">Analyzing files against security rules</p>
  `;
  document.getElementById('btn-scan').classList.remove('hidden');
}

// ---------------------------------------------------------------------------
// Report Download
// ---------------------------------------------------------------------------
function downloadReport() {
  if (!scanResult) return;
  const scanId = scanResult.scan.scan_id;
  window.open(`/api/report/${scanId}`, '_blank');
}

// ---------------------------------------------------------------------------
// Overview Page
// ---------------------------------------------------------------------------
function renderOverview() {
  if (!scanResult) return;
  const summary = scanResult.scan.findings_summary;
  const bySev = summary.by_severity;
  const byCat = summary.by_category;
  const labels = appInfo ? appInfo.category_labels : {};

  // Severity cards
  renderSeverityCards('severity-cards', summary.total, bySev);

  // Charts
  renderSeverityChart('chart-severity', bySev);
  renderCategoryChart('chart-category', byCat, labels);

  // Executive summary
  renderExecSummary();

  // Input data breakdown
  renderInputBreakdown();

  // Finding groups
  renderGroupCards('overview-groups', scanResult.groups);
}

function renderSeverityCards(containerId, total, bySev) {
  const container = document.getElementById(containerId);
  container.innerHTML = '';

  const cards = [
    { label: 'Total',    value: total,                    cls: 'card-total' },
    { label: 'Critical', value: bySev.critical || 0,      cls: 'card-critical' },
    { label: 'High',     value: bySev.high || 0,          cls: 'card-high' },
    { label: 'Medium',   value: bySev.medium || 0,        cls: 'card-medium' },
    { label: 'Low',      value: (bySev.low || 0) + (bySev.info || 0), cls: 'card-low' },
  ];

  cards.forEach(c => {
    const div = document.createElement('div');
    div.className = `severity-card ${c.cls}`;
    div.innerHTML = `
      <div class="number" data-target="${c.value}">0</div>
      <div class="label">${c.label}</div>
    `;
    container.appendChild(div);
  });

  // Animate count-up
  container.querySelectorAll('.number[data-target]').forEach(el => {
    animateCount(el, parseInt(el.dataset.target, 10));
  });
}

function animateCount(el, target) {
  if (target === 0) { el.textContent = '0'; return; }
  const duration = 600;
  const start = performance.now();

  function step(ts) {
    const progress = Math.min((ts - start) / duration, 1);
    const eased = 1 - Math.pow(1 - progress, 3); // ease-out cubic
    el.textContent = Math.round(eased * target);
    if (progress < 1) requestAnimationFrame(step);
  }
  requestAnimationFrame(step);
}

function renderExecSummary() {
  const container = document.getElementById('exec-summary');
  container.innerHTML = '';

  const summary = scanResult.scan.findings_summary || {};
  const risk = summary.risk || {};
  const attackPaths = summary.attack_paths || [];
  const criticalGroups = scanResult.groups.filter(g => g.severity === 'critical');
  const highGroups = scanResult.groups.filter(g => g.severity === 'high');

  if (risk.posture_score != null) {
    const score = Number(risk.posture_score);
    const cls = score < 50 ? 'alert-critical' : (score < 75 ? 'alert-high' : 'alert-success');
    const p0 = (risk.priority_counts && risk.priority_counts.P0) || 0;
    const p1 = (risk.priority_counts && risk.priority_counts.P1) || 0;
    container.innerHTML += `<div class="alert-card ${cls}">
      <strong>Risk-based posture score: ${score.toFixed(1)}/100 — ${escapeHtml(risk.posture_band || '')}</strong>
      <p class="mt-1 text-sm">${risk.failed_rules || 0} of ${risk.total_rules || 0} rules failed; ${p0} P0 and ${p1} P1 findings require prioritized remediation.</p>
    </div>`;
  }

  if (attackPaths.length > 0) {
    let html = `<div class="alert-card alert-critical"><strong>${attackPaths.length} correlated attack path(s) detected:</strong><ul class="mt-2 ml-4 list-disc space-y-1">`;
    attackPaths.slice(0, 5).forEach(path => {
      html += `<li><strong>[${escapeHtml(path.priority)}] ${escapeHtml(path.user_id)}</strong> — ${escapeHtml(path.title)} (risk ${Number(path.score).toFixed(1)})</li>`;
    });
    html += '</ul></div>';
    container.innerHTML += html;
  }

  if (criticalGroups.length > 0) {
    let html = '<div class="alert-card alert-critical"><strong>Critical issues requiring immediate attention:</strong><ul class="mt-2 ml-4 list-disc space-y-1">';
    criticalGroups.forEach(g => {
      html += `<li><strong>${escapeHtml(g.rule_title)}</strong> &mdash; ${g.total_count} finding(s). <em>${escapeHtml(truncate(g.remediation_summary, 150))}</em></li>`;
    });
    html += '</ul></div>';
    container.innerHTML += html;
  }

  if (highGroups.length > 0) {
    let html = '<div class="alert-card alert-high"><strong>High-severity issues:</strong><ul class="mt-2 ml-4 list-disc space-y-1">';
    highGroups.forEach(g => {
      html += `<li><strong>${escapeHtml(g.rule_title)}</strong> &mdash; ${g.total_count} finding(s). <em>${escapeHtml(truncate(g.remediation_summary, 150))}</em></li>`;
    });
    html += '</ul></div>';
    container.innerHTML += html;
  }

  if (criticalGroups.length === 0 && highGroups.length === 0) {
    container.innerHTML = '<div class="alert-card alert-success">No critical or high-severity findings detected.</div>';
  }
}

function renderInputBreakdown() {
  const container = document.getElementById('input-breakdown');
  const snap = scanResult.snapshot;
  if (!snap || !snap.tables_present || snap.tables_present.length === 0) {
    container.innerHTML = '';
    return;
  }

  const tableDescriptions = appInfo ? appInfo.accepted_tables : {};

  let html = '<h3 class="text-lg font-bold mb-3">Input Data</h3>';
  html += '<table class="data-table"><thead><tr><th>SAP Table</th><th>Description</th><th>Rows</th></tr></thead><tbody>';
  snap.tables_present.forEach(t => {
    html += `<tr>
      <td><span class="badge badge-table">${t}</span></td>
      <td>${escapeHtml(tableDescriptions[t] || '')}</td>
      <td>${(snap.row_counts[t] || 0).toLocaleString()}</td>
    </tr>`;
  });
  html += '</tbody></table>';

  if (snap.tables_missing && snap.tables_missing.length > 0) {
    html += `<p class="text-xs text-text-muted mt-2">Not loaded: ${snap.tables_missing.join(', ')}</p>`;
  }

  container.innerHTML = html;
}

// ---------------------------------------------------------------------------
// Finding Group Cards (reused by overview + category pages)
// ---------------------------------------------------------------------------
function renderGroupCards(containerId, groups) {
  const container = document.getElementById(containerId);
  container.innerHTML = '';
  const labels = appInfo ? appInfo.category_labels : {};
  const descs = appInfo ? appInfo.category_descriptions : {};

  if (!groups || groups.length === 0) {
    container.innerHTML = '<p class="text-text-muted">No findings to display.</p>';
    return;
  }

  groups.forEach((g, idx) => {
    const card = document.createElement('div');
    card.className = 'group-card';

    const catLabel = labels[g.category] || g.category;
    const maxRisk = Math.max(...(g.findings || []).map(f => Number((f.risk || {}).score || 0)), 0);
    const priorities = (g.findings || []).map(f => (f.risk || {}).priority).filter(Boolean);
    const priorityOrder = {P0: 4, P1: 3, P2: 2, P3: 1, P4: 0};
    const topPriority = priorities.sort((a, b) => (priorityOrder[b] || 0) - (priorityOrder[a] || 0))[0] || 'P4';

    card.innerHTML = `
      <div class="group-card-header" onclick="toggleGroup(this)">
        <span class="chevron">&#9654;</span>
        <span class="badge badge-${g.severity}">${g.severity.toUpperCase()}</span>
        <strong class="text-sm flex-1">${escapeHtml(g.rule_id)} &mdash; ${escapeHtml(g.rule_title)}</strong>
        <span class="text-xs text-text-muted">${g.total_count} findings</span>
        <span class="badge badge-table text-xs">${topPriority} / ${maxRisk.toFixed(1)}</span>
        <span class="badge badge-table text-xs">${catLabel}</span>
      </div>
      <div class="group-card-body">
        <p class="text-xs text-text-muted mb-2"><strong>Remediation:</strong> ${escapeHtml(g.remediation_summary)}</p>
        ${buildFindingsTable(g.findings)}
      </div>
    `;
    container.appendChild(card);
  });
}

function toggleGroup(header) {
  header.classList.toggle('expanded');
  const body = header.nextElementSibling;
  body.classList.toggle('open');
}

function buildFindingsTable(findings) {
  if (!findings || findings.length === 0) return '<p class="text-text-muted text-xs">No details available.</p>';

  // Collect all fact keys across findings (max 4)
  const factKeySet = new Set();
  findings.forEach(f => {
    Object.keys(f.facts || {}).forEach(k => factKeySet.add(k));
  });
  const factKeys = Array.from(factKeySet).slice(0, 4);

  let html = '<table class="data-table"><thead><tr>';
  html += '<th>Entity</th><th>Type</th><th>Risk</th>';
  factKeys.forEach(k => {
    html += `<th>${escapeHtml(k.replace(/_/g, ' '))}</th>`;
  });
  html += '</tr></thead><tbody>';

  const displayFindings = findings.slice(0, 50);
  displayFindings.forEach(f => {
    html += '<tr>';
    html += `<td>${escapeHtml(f.entity_id)}</td>`;
    html += `<td>${escapeHtml(f.entity_type)}</td>`;
    const risk = f.risk || {};
    html += `<td><strong>${escapeHtml(risk.priority || 'P4')}</strong> / ${Number(risk.score || 0).toFixed(1)}</td>`;
    factKeys.forEach(k => {
      const val = f.facts ? f.facts[k] : '';
      html += `<td>${escapeHtml(String(val != null ? val : ''))}</td>`;
    });
    html += '</tr>';
  });
  html += '</tbody></table>';

  if (findings.length > 50) {
    html += `<p class="text-xs text-text-muted mt-2">Showing 50 of ${findings.length} findings.</p>`;
  }

  return html;
}

// ---------------------------------------------------------------------------
// Category Page
// ---------------------------------------------------------------------------
function renderCategory(categoryId) {
  if (!scanResult) return;
  const labels = appInfo ? appInfo.category_labels : {};
  const descs = appInfo ? appInfo.category_descriptions : {};

  document.getElementById('category-title').textContent = labels[categoryId] || categoryId;
  document.getElementById('category-desc').textContent = descs[categoryId] || '';

  // Filter groups
  const catGroups = scanResult.groups.filter(g => g.category === categoryId);

  // Count severities across findings in these groups
  const bySev = {};
  let total = 0;
  catGroups.forEach(g => {
    bySev[g.severity] = (bySev[g.severity] || 0) + g.total_count;
    total += g.total_count;
  });

  renderSeverityCards('category-severity-cards', total, bySev);

  const emptyDiv = document.getElementById('category-empty');
  const groupsDiv = document.getElementById('category-groups');

  if (catGroups.length === 0) {
    groupsDiv.innerHTML = '';
    emptyDiv.classList.remove('hidden');
    const hint = TABLE_REQUIRED_HINT[categoryId];
    document.getElementById('category-empty-hint').textContent =
      hint ? `Required data: ${hint}` : '';
  } else {
    emptyDiv.classList.add('hidden');
    renderGroupCards('category-groups', catGroups);
  }
}

// ---------------------------------------------------------------------------
// Compliance Page
// ---------------------------------------------------------------------------
function renderCompliance() {
  if (!scanResult || !scanResult.compliance) return;
  const container = document.getElementById('compliance-frameworks');
  container.innerHTML = '';

  const frameworks = scanResult.compliance;

  for (const [fwId, fw] of Object.entries(frameworks)) {
    const card = document.createElement('div');
    card.className = 'compliance-card';

    // Header with score
    let html = `
      <div class="flex items-center justify-between mb-4">
        <div>
          <h3 class="text-lg font-bold">${escapeHtml(fw.name)} v${escapeHtml(fw.version)}</h3>
        </div>
      </div>
    `;

    // Metrics row
    html += `
      <div class="grid grid-cols-4 gap-4 mb-4">
        <div class="text-center">
          <div class="text-2xl font-bold" style="color:${fw.score >= 80 ? '#28a745' : fw.score >= 50 ? '#ffc107' : '#dc3545'}">${fw.score.toFixed(0)}%</div>
          <div class="text-xs text-text-muted">Score</div>
        </div>
        <div class="text-center">
          <div class="text-2xl font-bold text-text-main">${fw.passed} / ${fw.failed}</div>
          <div class="text-xs text-text-muted">Pass / Fail</div>
        </div>
        <div class="text-center">
          <div class="text-2xl font-bold text-text-main">${fw.tested}</div>
          <div class="text-xs text-text-muted">Tested</div>
        </div>
        <div class="text-center">
          <div class="text-2xl font-bold text-text-muted">${fw.untested}</div>
          <div class="text-xs text-text-muted">Untested</div>
        </div>
      </div>
    `;

    // Progress bar
    html += `<div class="mb-4" id="compliance-bar-${fwId}"></div>`;

    // Controls table (collapsible)
    html += `
      <details>
        <summary class="cursor-pointer text-accent text-sm hover:text-accent-hover mb-2">
          View ${fw.controls.length} controls
        </summary>
        <table class="data-table">
          <thead><tr><th>Status</th><th>Control</th><th>Name</th><th>Category</th><th>Findings</th></tr></thead>
          <tbody>
    `;

    fw.controls.forEach(ctrl => {
      const statusClass = ctrl.status === 'pass' ? 'status-pass' : ctrl.status === 'fail' ? 'status-fail' : 'status-untested';
      html += `<tr>
        <td><span class="status-icon ${statusClass}"></span> ${ctrl.status.toUpperCase()}</td>
        <td>${escapeHtml(ctrl.id)}</td>
        <td>${escapeHtml(ctrl.name)}</td>
        <td class="text-text-muted">${escapeHtml(ctrl.category)}</td>
        <td>${ctrl.finding_count}</td>
      </tr>`;
    });

    html += '</tbody></table></details>';

    card.innerHTML = html;
    container.appendChild(card);

    // Render progress bar after DOM insertion
    requestAnimationFrame(() => {
      const barContainer = document.getElementById(`compliance-bar-${fwId}`);
      if (barContainer) {
        const coverage = fw.total_applicable > 0
          ? ((fw.tested / fw.total_applicable) * 100)
          : 0;
        renderComplianceBar(barContainer, fw.score, `Compliance score (${fw.tested} of ${fw.total_applicable} controls tested)`);
      }
    });
  }
}

// ---------------------------------------------------------------------------
// Help Table
// ---------------------------------------------------------------------------
function populateHelpTable() {
  const tbody = document.getElementById('help-table-body');
  if (!tbody) return;
  HELP_TABLE_DATA.forEach(([dataType, table, analysis]) => {
    tbody.innerHTML += `<tr>
      <td class="py-2 pr-4">${escapeHtml(dataType)}</td>
      <td class="py-2 pr-4"><span class="badge badge-table">${escapeHtml(table)}</span></td>
      <td class="py-2 text-text-muted">${escapeHtml(analysis)}</td>
    </tr>`;
  });
}

// ---------------------------------------------------------------------------
// Utilities
// ---------------------------------------------------------------------------
function escapeHtml(str) {
  if (!str) return '';
  const div = document.createElement('div');
  div.textContent = str;
  return div.innerHTML;
}

function escapeAttr(str) {
  return str.replace(/'/g, "\\'").replace(/"/g, '&quot;');
}

function truncate(str, len) {
  if (!str) return '';
  return str.length > len ? str.slice(0, len) + '...' : str;
}
