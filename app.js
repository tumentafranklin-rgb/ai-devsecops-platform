const findings = [];

const assets = [];

const policies = [];

const integrations = [
  ['GitHub', 'Source control', 'Pull request checks, code scanning, and repository events.', '◆', false],
  ['Jira', 'Work management', 'Create and synchronize remediation tickets with ownership.', '▣', false],
  ['Slack', 'Collaboration', 'Route critical alerts and approval requests to on-call channels.', '◉', false],
  ['AWS', 'Cloud platform', 'Continuously assess cloud configuration and IAM posture.', '☁', false],
  ['Snyk', 'Security scanner', 'Bring dependency and container intelligence into one view.', 'S', false],
  ['ServiceNow', 'IT service management', 'Send compliance evidence and exception workflows.', 'N', false]
];

let githubDashboard = null;

function severityIcon(level) { return level === 'critical' ? '!' : level === 'high' ? '▲' : '●'; }
function findingMarkup(f, table = false) {
  return `<div class="finding-row clickable" data-finding="${f.title}">
    <span class="severity ${f.severity}">${severityIcon(f.severity)}</span>
    <div class="finding-title"><b>${f.title}</b><small>${f.repo} · ${f.path}</small></div>
    ${table ? `<span class="finding-meta">${f.repo}</span>` : `<span class="finding-meta">${f.path}</span>`}
    <span class="finding-owner"><span class="avatar avatar-indigo">${f.owner}</span>${f.ownerName}</span>
    <span class="risk-score">${f.score} risk</span>
    ${table ? `<span class="status-mini">${f.status}</span>` : ''}
  </div>`;
}
function renderFindings() {
  const list = document.querySelector('#priority-findings');
  list.replaceChildren();

  if (!findings.length) {
    list.textContent = 'No GitHub security findings imported. This does not establish a clean scan.';
    return;
  }

  for (const finding of findings.slice(0, 3)) {
    const row = document.createElement('div');
    row.className = 'finding-row';

    const title = document.createElement('b');
    title.textContent = String(finding.title || 'Unknown finding');

    const details = document.createElement('p');
    details.textContent = [
      finding.severity,
      finding.repo,
      finding.path
    ].filter(Boolean).join(' · ');

    row.append(title, details);
    list.append(row);
  }
}
function renderPipelines(runs, message = 'Loading GitHub Actions…') {
  const list = document.querySelector('#pipeline-runs');
  const counts = runs ? [runs.length, ...['success', 'failure'].map(value =>
    runs.filter(run => run.conclusion === value).length)] : ['—', '—', '—'];
  document.querySelectorAll('.pipeline-kpis strong').forEach((el, i) => el.textContent = counts[i]);
  list.textContent = runs ? (runs.length ? '' : 'No GitHub Actions runs received yet.') : message;
  for (const run of runs || []) {
    const row = document.createElement('div');
    row.className = 'run';
    row.innerHTML = '<span class="run-icon"></span><div><b></b><small></small></div><div><b></b><small class="mono"></small></div><div><time></time><small></small></div><span class="pill"></span>';
    const values = ['#', run.repo, run.branch || '—', run.name || 'Workflow', run.sha.slice(0, 12),
      new Date(run.updated).toLocaleString(), 'Attempt ' + run.attempt, run.conclusion || run.status];
    row.querySelectorAll('span,b,small,time').forEach((el, i) => el.textContent = values[i]);
    row.querySelector('.mono').title = run.sha;
    if (run.conclusion) row.lastElementChild.classList.add(run.conclusion === 'success' ? 'success' : 'warning');
    list.append(row);
  }
}

async function refreshRuns() {
  try {
    const response = await fetch('/api/dashboard', { cache: 'no-store', signal: AbortSignal.timeout(10000) });
    if (!response.ok) throw new Error();
    const { pipelineRuns } = await response.json();
    if (!Array.isArray(pipelineRuns)) throw new Error();
    renderPipelines(pipelineRuns);
  } catch {
    renderPipelines(null, 'Pipeline data unavailable. Retrying in 30 seconds.');
  } finally {
    setTimeout(refreshRuns, 30000);
  }
}
function renderAssets() {
  const grid = document.querySelector('#asset-grid');
  grid.replaceChildren();

  const repositories = githubDashboard?.repositories || [];

  if (!repositories.length) {
    grid.textContent = 'No repository inventory imported.';
    return;
  }

  for (const repo of repositories) {
    const card = document.createElement('article');
    card.className = 'panel asset-card';

    const title = document.createElement('h2');
    title.textContent = String(repo.name || 'Unknown repository');

    const detail = document.createElement('p');
    detail.textContent = 'GitHub repository · Branch: '
      + String(repo.defaultBranch || 'Unknown');

    card.append(title, detail);
    grid.append(card);
  }
}
function renderPolicies() {
  document.querySelector('#policy-list').innerHTML = policies.map(([title, description, applies, enabled], index) => `<div class="policy-row"><span class="policy-symbol">⌘</span><div><b>${title}</b><p>${description}</p></div><span>${applies}</span><button class="toggle ${enabled ? 'on' : ''}" data-policy="${index}" aria-label="Toggle ${title}"><i></i></button></div>`).join('');
}
function renderIntegrations() {
  document.querySelector('#integration-grid').innerHTML = integrations.map(([name, category, description, logo, connected]) => {
    const isGithub = name === 'GitHub'; const isConnected = isGithub ? Boolean(githubDashboard?.integration?.connected) : connected;
    const githubCopy = isGithub && githubDashboard ? `${githubDashboard.integration.repositoryCount} repositories synchronized · ${githubDashboard.integration.findingCount} open findings ingested.` : description;
    return `<article class="panel integration-card"><span class="integration-logo">${logo}</span>${isConnected ? '<span class="connected">● Connected</span>' : ''}<h2>${name}</h2><small>${category}</small><p>${githubCopy}</p><button class="${isConnected ? 'outline-button' : 'primary-button'}" data-integration="${name}">${isConnected ? 'Manage connection' : 'Connect'}</button></article>`;
  }).join('');
}
function renderAudit() {
  document.querySelector('#audit-list').textContent =
    'Authenticated audit evidence is not available in this view.';
}
function showToast(message) { const toast = document.querySelector('#toast'); toast.textContent = message; toast.classList.add('show'); setTimeout(() => toast.classList.remove('show'), 3000); }
function openModal(content) { const modal = document.querySelector('#modal'); document.querySelector('#modal-content').innerHTML = content; modal.classList.add('open'); modal.setAttribute('aria-hidden', 'false'); }
function closeModal() { const modal = document.querySelector('#modal'); modal.classList.remove('open'); modal.setAttribute('aria-hidden', 'true'); }
function remediationModal() { showToast('Automatic remediation is disabled. Review verified findings.'); }
function scanModal() { showToast('Run security scans through GitHub Actions.'); }
async function respondToPrompt(question) {
  const messages = document.querySelector('#chat-messages');
  if (messages.dataset.busy) return;
  messages.dataset.busy = 'true';
  const controls = document.querySelectorAll('#ai-copilot button, #copilot-input');
  controls.forEach(el => el.disabled = true);
  function add(role, text) {
    const box = document.createElement('div');
    box.className = 'message '+role+'-message';
    if (role === 'assistant') box.append('✦');
    const p = document.createElement('p');
    p.style.whiteSpace = 'pre-wrap';
    p.style.overflowWrap = 'anywhere';
    p.textContent = text;
    box.append(p);
    messages.append(box);
    messages.scrollTop = messages.scrollHeight;
    return p;
  }
  add('user', question);
  const reply = add('assistant','Checking the imported report with local Qwen3…');
  try {
    const result = await fetch('/api/copilot',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({question}),signal:AbortSignal.timeout(65000)});
    const data = await result.json();
    reply.textContent = data.answer || data.error || 'No answer available.';
  } catch { reply.textContent = 'Copilot unavailable. Open Findings to review the report.'; }
  finally {
    delete messages.dataset.busy;
    controls.forEach(el => el.disabled = false);
    reply.scrollIntoView({block:'nearest'});
  }
}
function switchView(id) {
  document.querySelectorAll('.view').forEach(v => v.classList.toggle('active-view', v.id === id));
  document.querySelectorAll('[data-view-link]').forEach(link => link.classList.toggle('active', link.dataset.viewLink === id));
  document.querySelector('#breadcrumb').textContent = document.querySelector(`[data-view-link="${id}"]`).textContent.trim().replace(/\d+/g, '').trim();
  location.hash = id;
  document.querySelector('.sidebar').classList.remove('open');
}

function mapGithubFinding(finding) {
  return { severity: finding.severity, title: finding.title, repo: finding.repo, path: finding.path, owner: 'GH', ownerName: 'GitHub Security', score: finding.score, status: finding.status };
}
async function hydrateGithubData() {
  try {
    const response = await fetch('/api/dashboard');
    if (!response.ok) return;
    githubDashboard = await response.json();
    const incoming = githubDashboard.findings.map(mapGithubFinding);
    incoming.reverse().forEach(finding => { if (!findings.some(existing => existing.title === finding.title && existing.repo === finding.repo)) findings.unshift(finding); });
    githubDashboard.repositories.forEach(repo => {
      if (!assets.some(asset => asset[0] === repo.name)) assets.unshift([repo.name, `GitHub · ${repo.defaultBranch || 'main'}`, 'Medium', 'GitHub App connected', 'Scanning enabled']);
    });
    renderFindings(); renderAssets(); renderIntegrations();
    if (githubDashboard.integration.connected) showToast(`GitHub connected: ${githubDashboard.integration.repositoryCount} repositories synchronized.`);
  } catch {
    // The UI intentionally keeps its local seeded data when the API is unavailable.
  }
}

document.addEventListener('DOMContentLoaded', () => {
  renderFindings(); renderPipelines(); refreshRuns(); renderAssets(); renderPolicies(); renderIntegrations(); renderAudit();
  hydrateGithubData();
  const hash = location.hash.slice(1); if (hash && document.querySelector(`#${hash}.view`)) switchView(hash);
  document.querySelectorAll('[data-view-link]').forEach(link => link.addEventListener('click', e => { e.preventDefault(); switchView(link.dataset.viewLink); }));
  document.querySelectorAll('[data-view-target]').forEach(button => button.addEventListener('click', () => switchView(button.dataset.viewTarget)));
  document.querySelectorAll('[data-action="scan"]').forEach(button => button.addEventListener('click', scanModal));
  document.querySelectorAll('[data-action="remediate"]').forEach(button => button.addEventListener('click', remediationModal));
  document.querySelectorAll('[data-action="connect"]').forEach(button => button.addEventListener('click', () => switchView('integrations')));
  document.querySelectorAll('[data-action="policy"]').forEach(button => button.addEventListener('click', () => showToast('Policies are managed by the external security authority.')));
  document.querySelectorAll('[data-action="export"]').forEach(button => button.addEventListener('click', () => showToast('Local evidence export is not implemented.')));
  document.querySelector('.mobile-menu').addEventListener('click', () => document.querySelector('.sidebar').classList.toggle('open'));
  document.querySelector('#copilot-form').addEventListener('submit', e => { e.preventDefault(); const input = document.querySelector('#copilot-input'); if (!input.value.trim()) return; respondToPrompt(input.value.trim()); input.value = ''; });
  document.querySelectorAll('[data-prompt]').forEach(button => button.addEventListener('click', () => respondToPrompt(button.dataset.prompt)));
  document.addEventListener('click', e => {
    if (e.target.matches('.modal-close,.modal-cancel') || e.target.id === 'modal') closeModal();
    if (e.target.id === 'start-scan') { closeModal(); showToast('Run security scans through GitHub Actions.'); }
    if (e.target.id === 'create-pr') { closeModal(); showToast('Automatic remediation PR creation is disabled.'); }
    if (e.target.matches('.inline-remediate')) remediationModal();
    const row = e.target.closest('[data-finding]'); if (row) remediationModal();
    const toggle = e.target.closest('[data-policy]'); if (toggle) { showToast('External security policies are read-only.'); }
    const integration = e.target.closest('[data-integration]'); if (integration) {
      if (integration.dataset.integration === 'GitHub') openModal(`<span class="eyebrow">GitHub App integration</span><h2>Connect GitHub securely</h2><p>Configure a GitHub App with a webhook URL of <code>/api/webhooks/github</code>, set a high-entropy webhook secret in <code>GITHUB_WEBHOOK_SECRET</code>, and subscribe to installation repository, secret-scanning, and code-scanning events.</p><p>See <code>docs/github-app-setup.md</code> for the complete least-privilege setup and local delivery test.</p><div class="modal-actions"><button class="primary-button modal-cancel">Got it</button></div>`);
      else showToast(`${integration.dataset.integration} connection settings opened.`);
    }
  });
});

document.addEventListener('DOMContentLoaded', () => {
  const get = id => document.getElementById(id);
  const level = get('report-level'), search = get('finding-search'), list = get('all-findings');
  let rows = [], scope = 'all', previous;

  function renderSecurity(data) {
    const security = data?.security;
    const policy = security?.policy;
    const counts = policy?.counts;

    const verified = Boolean(
      data?.stale === false &&
      Array.isArray(data?.missing) &&
      data.missing.length === 0 &&
      security?.verification_status === 'VERIFIED_LAB_EVIDENCE' &&
      security?.evidence_integrity_verified === true &&
      security?.policy_recomputed === true &&
      security?.release_authorized === false &&
      security?.production_authorization_enabled === false &&
      ['PASS', 'REVIEW', 'BLOCK'].includes(policy?.decision) &&
      counts &&
      ['CRITICAL', 'HIGH', 'fixable', 'unfixable'].every(
        key => Number.isSafeInteger(counts[key]) && counts[key] >= 0
      )
    );

    const set = (id, value) => {
      const element = get(id);
      if (element) element.textContent = String(value);
    };

    const decision = verified ? policy.decision : 'BLOCK';

    const labels = {
      PASS: 'PASS — Policy passed; release not authorized',
      REVIEW: 'REVIEW — External review required',
      BLOCK: 'BLOCK — Policy blocked release'
    };

    set('security-decision', verified
      ? labels[decision]
      : 'BLOCK — Evidence unavailable, stale or invalid');

    get('security-decision').dataset.decision = decision;

    set('security-critical', verified ? counts.CRITICAL : '—');
    set('security-high', verified ? counts.HIGH : '—');
    set('security-fixable', verified ? counts.fixable : '—');
    set('security-unfixable', verified ? counts.unfixable : '—');

    set('security-integrity',
      'Evidence integrity: ' + (verified ? 'Verified' : 'Unverified'));

    set('security-recomputed',
      'Policy recomputation: ' + (verified ? 'Verified' : 'Unverified'));

    set('security-authority', verified
      ? 'External authority: v' + security.authority.policy_version
        + ' · ' + security.authority.commit.slice(0,12)
      : 'External authority: Unverified');

    set('security-source', verified
      ? 'Workflow: ' + security.source.workflow_run_id
        + ' · Attempt ' + data.run.attempt
        + ' · Source ' + security.source.commit.slice(0,12)
      : 'Workflow evidence: Unavailable');

    set('security-provenance',
      'Provenance authentication: Not established');

    set('security-release',
      'Release authorization: NOT AUTHORIZED');
  }

  function renderSecurity(data) {
    const security = data?.security;
    const policy = security?.policy;
    const counts = policy?.counts;

    const verified = Boolean(
      data?.stale === false &&
      Array.isArray(data?.missing) &&
      data.missing.length === 0 &&
      security?.verification_status === 'VERIFIED_LAB_EVIDENCE' &&
      security?.evidence_integrity_verified === true &&
      security?.policy_recomputed === true &&
      security?.release_authorized === false &&
      security?.production_authorization_enabled === false &&
      ['PASS', 'REVIEW', 'BLOCK'].includes(policy?.decision) &&
      counts &&
      ['CRITICAL', 'HIGH', 'fixable', 'unfixable'].every(
        key => Number.isSafeInteger(counts[key]) && counts[key] >= 0
      )
    );

    const set = (id, value) => {
      const element = get(id);
      if (element) element.textContent = String(value);
    };

    const decision = verified ? policy.decision : 'BLOCK';

    const labels = {
      PASS: 'PASS — Policy passed; release not authorized',
      REVIEW: 'REVIEW — External review required',
      BLOCK: 'BLOCK — Policy blocked release'
    };

    set('security-decision', verified
      ? labels[decision]
      : 'BLOCK — Evidence unavailable, stale or invalid');

    get('security-decision').dataset.decision = decision;

    set('security-critical', verified ? counts.CRITICAL : '—');
    set('security-high', verified ? counts.HIGH : '—');
    set('security-fixable', verified ? counts.fixable : '—');
    set('security-unfixable', verified ? counts.unfixable : '—');

    set('security-integrity',
      'Evidence integrity: ' + (verified ? 'Verified' : 'Unverified'));

    set('security-recomputed',
      'Policy recomputation: ' + (verified ? 'Verified' : 'Unverified'));

    set('security-authority', verified
      ? 'External authority: v' + security.authority.policy_version
        + ' · ' + security.authority.commit.slice(0,12)
      : 'External authority: Unverified');

    set('security-source', verified
      ? 'Workflow: ' + security.source.workflow_run_id
        + ' · Attempt ' + data.run.attempt
        + ' · Source ' + security.source.commit.slice(0,12)
      : 'Workflow evidence: Unavailable');

    set('security-provenance',
      'Provenance authentication: Not established');

    set('security-release',
      'Release authorization: NOT AUTHORIZED');
  }
  function draw() {
    const query = search.value.trim().toLowerCase();
    const shown = rows.filter(r => (scope === 'all' || r.tool === scope) &&
      (!level.value || r.severity === level.value) && Object.values(r).join(' ').toLowerCase().includes(query));
    get('report-status').textContent = 'Showing ' + shown.length + ' of ' + rows.length + ' findings';
    list.replaceChildren();
    for (const r of shown) {
      const item = document.createElement('details');
      item.innerHTML = '<summary><b></b><strong></strong><span></span><small></small></summary><p></p><p></p><p></p>';
      const values = [r.tool,r.code,r.target,r.severity,r.title,r.location,r.fix];
      item.querySelectorAll('b,strong,span,small,p').forEach((el,i) => el.textContent = values[i]);
      list.append(item);
    }
  }
  search.oninput = level.onchange = draw;
  const buttons = document.querySelectorAll('[data-scope]');
  buttons.forEach(btn => btn.onclick = () => {
    scope = btn.dataset.scope;
    buttons.forEach(b => b.classList.toggle('active', b === btn));
    draw();
  });
  async function update() {
    try {
      const response = await fetch('/api/reports', {cache:'no-store', signal:AbortSignal.timeout(10000)});
      if (!response.ok) throw new Error();
      const raw = await response.text();
      if (raw === previous) return;
      const data = JSON.parse(raw), run = data.run;
      renderSecurity(data);
      renderSecurity(data);
      rows = data.rows;
      get('ai-run').textContent = run.branch+' · Run '+run.id+' · '+run.conclusion;
      get('ai-count').textContent = rows.length+' report rows'+(data.missing.length?' · incomplete':'');
      get('report-source').textContent = [run.repo,run.branch,run.sha.slice(0,12),'Run '+run.id,'Attempt '+run.attempt,new Date(run.updated).toLocaleString()].join(' · ');
      const trivy = rows.filter(r => r.tool === 'Trivy');
      get('report-counts').textContent = (data.missing.length ? 'Incomplete reports · Missing '+data.missing.join(', ')+' · ' : '') + trivy.length + ' package findings · ' + new Set(trivy.map(r=>r.code)).size + ' unique vulnerability IDs · ' + 'Failed policy checks · ' + (rows.length-trivy.length);
      get('finding-count').textContent = data.missing.length ? '—' : rows.length;
      level.replaceChildren(new Option('All',''));
      for (const value of new Set(rows.map(r => r.severity))) level.add(new Option(value,value));
      draw(); previous = raw;
    } catch {
      renderSecurity(null);
      renderSecurity(null);
      get('ai-run').textContent = 'Report unavailable'; get('ai-count').textContent = ''; previous = undefined; rows = []; draw();
      get('finding-count').textContent = '—';
      get('report-source').textContent = 'Scanner reports unavailable. Retrying in 30 seconds.';
      get('report-counts').textContent = get('report-status').textContent = '';
    } finally { setTimeout(update,30000); }
  }
  update();
});
