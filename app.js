const findings = [
  { severity: 'critical', title: 'Exposed Stripe live secret key', repo: 'payments-api', path: 'config/production.env', owner: 'JD', ownerName: 'Jordan Diaz', score: '9.8', status: 'Open' },
  { severity: 'critical', title: 'SQL injection in customer lookup', repo: 'identity-service', path: 'src/users/search.ts:84', owner: 'SL', ownerName: 'Sarah Lin', score: '9.4', status: 'In progress' },
  { severity: 'critical', title: 'Public S3 bucket permits object listing', repo: 'infra-live', path: 'terraform/storage.tf:42', owner: 'MK', ownerName: 'Maya Kim', score: '9.1', status: 'Open' },
  { severity: 'high', title: 'Known vulnerable dependency: lodash', repo: 'web-platform', path: 'package-lock.json', owner: 'FM', ownerName: 'Frank Murphy', score: '8.1', status: 'Open' },
  { severity: 'high', title: 'Missing rate limit on password reset', repo: 'identity-service', path: 'src/auth/reset.ts:27', owner: 'SL', ownerName: 'Sarah Lin', score: '7.8', status: 'Accepted risk' },
  { severity: 'high', title: 'Container runs as root', repo: 'payments-api', path: 'Dockerfile:18', owner: 'JD', ownerName: 'Jordan Diaz', score: '7.5', status: 'Open' },
  { severity: 'medium', title: 'Security header is not configured', repo: 'web-platform', path: 'nginx.conf:12', owner: 'FM', ownerName: 'Frank Murphy', score: '5.7', status: 'Open' },
  { severity: 'medium', title: 'IAM role has broad read access', repo: 'infra-live', path: 'terraform/roles.tf:66', owner: 'MK', ownerName: 'Maya Kim', score: '5.3', status: 'In progress' }
];

const pipelineRuns = [
  ['payments-api', 'main', '8 minutes ago', '12 / 12 checks passed', 'Passed', 'success'],
  ['web-platform', 'release/2.8', '32 minutes ago', '11 / 12 checks passed', 'Review needed', 'warning'],
  ['identity-service', 'main', '1 hour ago', '12 / 12 checks passed', 'Passed', 'success'],
  ['infra-live', 'production', '3 hours ago', '10 / 12 checks passed', 'Blocked', 'warning']
];

const assets = [
  ['payments-api', 'Node.js · Production', 'Critical', '12 controls passing', '2 open findings'],
  ['web-platform', 'React · Production', 'High', '11 controls passing', '5 open findings'],
  ['identity-service', 'TypeScript · Production', 'Critical', '12 controls passing', '4 open findings'],
  ['infra-live', 'Terraform · Production', 'High', '10 controls passing', '6 open findings'],
  ['event-worker', 'Python · Staging', 'Low', '12 controls passing', '0 open findings'],
  ['mobile-gateway', 'Go · Production', 'Medium', '12 controls passing', '1 open finding']
];

const policies = [
  ['Production deployment guardrail', 'Blocks production deployment when critical findings are unresolved.', 'Applies to 4 production environments', true],
  ['Secrets prevention', 'Prevents commits containing identifiable credentials and access tokens.', 'Applies to all repositories', true],
  ['Approved dependency sources', 'Restricts packages to trusted registries and approved licenses.', 'Applies to 6 repositories', true],
  ['Infrastructure least privilege', 'Flags IAM permissions broader than required by declared workload.', 'Applies to Terraform projects', false]
];

const integrations = [
  ['GitHub', 'Source control', 'Pull request checks, code scanning, and repository events.', '◆', false],
  ['Jira', 'Work management', 'Create and synchronize remediation tickets with ownership.', '▣', true],
  ['Slack', 'Collaboration', 'Route critical alerts and approval requests to on-call channels.', '◉', true],
  ['AWS', 'Cloud platform', 'Continuously assess cloud configuration and IAM posture.', '☁', true],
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
function renderFindings(items = findings) {
  document.querySelector('#priority-findings').innerHTML = findings.slice(0, 3).map(f => findingMarkup(f)).join('');
  document.querySelector('#all-findings').innerHTML = `<div class="finding-row header"><div></div><div>Finding</div><div>Repository</div><div>Owner</div><div>Risk</div><div>Status</div></div>${items.map(f => findingMarkup(f, true)).join('')}`;
}
function renderPipelines() {
  document.querySelector('#pipeline-runs').innerHTML = pipelineRuns.map(([repo, branch, time, checks, status, type]) => `<div class="run"><span class="run-icon ${type === 'warning' ? 'warn' : ''}">${type === 'warning' ? '!' : '✓'}</span><div><b>${repo}</b><small class="mono">${branch}</small></div><div><b>${checks}</b><small>Security controls</small></div><div><b>${time}</b><small>Most recent run</small></div><span class="pill ${type === 'warning' ? 'warning' : 'success'}">● ${status}</span></div>`).join('');
}
function renderAssets() {
  document.querySelector('#asset-grid').innerHTML = assets.map(([name, stack, risk, controls, open]) => `<article class="panel asset-card"><header><span class="integration-logo">◆</span><div><h2>${name}</h2><small>${stack}</small></div><span class="pill ${risk === 'Critical' ? 'warning' : 'success'}">${risk}</span></header><p>Continuously monitored source, dependencies, infrastructure, and deployment controls.</p><div class="asset-meta"><span><b>${controls}</b><br/>security controls</span><span><b>${open}</b><br/>requiring action</span></div></article>`).join('');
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
  const events = [['✓','AI remediation PR #482 merged into web-platform','Maya Kim approved and merged an AI-generated dependency upgrade.','Today, 09:28'],['⌁','Security scan completed for payments-api','12 controls evaluated; 1 critical secret exposure detected.','Today, 09:12'],['⌘','Production deployment guardrail updated','Sarah Lin required approval for accepted production risks.','Today, 08:37'],['↑','identity-service v2.14.0 approved','Release gate passed with all required security controls.','Yesterday, 16:42'],['◆','Repository infra-live connected','Terraform posture and least privilege scans have started.','Yesterday, 14:18']];
  document.querySelector('#audit-list').innerHTML = events.map(([icon, title, desc, time]) => `<div class="audit-event"><span class="activity-icon policy">${icon}</span><div><b>${title}</b><p>${desc}</p></div><time>${time}</time></div>`).join('');
}
function showToast(message) { const toast = document.querySelector('#toast'); toast.textContent = message; toast.classList.add('show'); setTimeout(() => toast.classList.remove('show'), 3000); }
function openModal(content) { const modal = document.querySelector('#modal'); document.querySelector('#modal-content').innerHTML = content; modal.classList.add('open'); modal.setAttribute('aria-hidden', 'false'); }
function closeModal() { const modal = document.querySelector('#modal'); modal.classList.remove('open'); modal.setAttribute('aria-hidden', 'true'); }
function remediationModal() { openModal(`<span class="eyebrow">AI remediation plan</span><h2>Secure exposed Stripe live secret</h2><p>Sentinel prepared a low-risk, reviewable plan based on the repository’s policies and current pipeline context.</p><ol class="plan-steps"><li>Revoke and rotate the exposed Stripe live secret in the Stripe dashboard.</li><li>Replace the local environment value with a protected CI secret reference.</li><li>Remove the committed secret from Git history and enable push protection.</li><li>Run the payments-api verification pipeline and assign security review.</li></ol><div class="modal-actions"><button class="outline-button modal-cancel">Cancel</button><button class="primary-button" id="create-pr">Create remediation PR</button></div>`); }
function scanModal() { openModal(`<span class="eyebrow">On-demand assessment</span><h2>Run a security scan</h2><p>Selecting a full scan will run secrets, SAST, dependency, container, IaC, and policy checks across all connected repositories.</p><div class="modal-actions"><button class="outline-button modal-cancel">Cancel</button><button class="primary-button" id="start-scan">Start full scan</button></div>`); }
function respondToPrompt(prompt) {
  const messages = document.querySelector('#chat-messages');
  messages.insertAdjacentHTML('beforeend', `<div class="message user-message"><p>${prompt}</p></div>`);
  const lower = prompt.toLowerCase();
  let response = 'I can help investigate that. Based on the connected evidence, I recommend resolving critical issues before the next production release and assigning clear ownership for each remediation.';
  if (lower.includes('critical') || lower.includes('payment')) response = 'The exposed Stripe live secret has a <b>9.8 risk score</b> because it exists in a production-tracked file. Revoke it immediately, replace it with a protected CI secret, then remove it from history. I can generate a remediation PR with the repository’s secret-handling policy attached.';
  if (lower.includes('plan')) response = 'A prioritized plan is ready: <b>1)</b> rotate the Stripe key, <b>2)</b> fix the customer lookup SQL injection, <b>3)</b> restrict the public S3 bucket. This sequence removes the highest production blast radius first. <button class="text-button inline-remediate">Generate remediation PR →</button>';
  if (lower.includes('blocking') || lower.includes('release')) response = 'The <code>web-platform</code> release is awaiting review because of a vulnerable lodash dependency. The production guardrail will also block <code>infra-live</code> until the public S3 configuration is remediated or an approved exception is recorded.';
  setTimeout(() => { messages.insertAdjacentHTML('beforeend', `<div class="message assistant-message"><span>✦</span><p>${response}</p></div>`); messages.scrollTop = messages.scrollHeight; }, 400);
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
  renderFindings(); renderPipelines(); renderAssets(); renderPolicies(); renderIntegrations(); renderAudit();
  hydrateGithubData();
  const hash = location.hash.slice(1); if (hash && document.querySelector(`#${hash}.view`)) switchView(hash);
  document.querySelectorAll('[data-view-link]').forEach(link => link.addEventListener('click', e => { e.preventDefault(); switchView(link.dataset.viewLink); }));
  document.querySelectorAll('[data-view-target]').forEach(button => button.addEventListener('click', () => switchView(button.dataset.viewTarget)));
  document.querySelectorAll('[data-action="scan"]').forEach(button => button.addEventListener('click', scanModal));
  document.querySelectorAll('[data-action="remediate"]').forEach(button => button.addEventListener('click', remediationModal));
  document.querySelectorAll('[data-action="connect"]').forEach(button => button.addEventListener('click', () => switchView('integrations')));
  document.querySelectorAll('[data-action="policy"]').forEach(button => button.addEventListener('click', () => showToast('Policy editor is ready for configuration.')));
  document.querySelectorAll('[data-action="export"]').forEach(button => button.addEventListener('click', () => showToast('Evidence package queued for export.')));
  document.querySelector('.mobile-menu').addEventListener('click', () => document.querySelector('.sidebar').classList.toggle('open'));
  document.querySelector('#finding-search').addEventListener('input', e => { const q = e.target.value.toLowerCase(); renderFindings(findings.filter(f => `${f.title} ${f.repo} ${f.status}`.toLowerCase().includes(q))); });
  document.querySelectorAll('.filter').forEach(button => button.addEventListener('click', () => { document.querySelectorAll('.filter').forEach(b => b.classList.remove('active')); button.classList.add('active'); renderFindings(button.dataset.filter === 'all' ? findings : findings.filter(f => f.severity === button.dataset.filter)); }));
  document.querySelector('#copilot-form').addEventListener('submit', e => { e.preventDefault(); const input = document.querySelector('#copilot-input'); if (!input.value.trim()) return; respondToPrompt(input.value.trim()); input.value = ''; });
  document.querySelectorAll('[data-prompt]').forEach(button => button.addEventListener('click', () => respondToPrompt(button.dataset.prompt)));
  document.addEventListener('click', e => {
    if (e.target.matches('.modal-close,.modal-cancel') || e.target.id === 'modal') closeModal();
    if (e.target.id === 'start-scan') { closeModal(); showToast('Full security scan started across 6 assets.'); }
    if (e.target.id === 'create-pr') { closeModal(); showToast('Remediation PR #483 created and assigned to Jordan Diaz.'); }
    if (e.target.matches('.inline-remediate')) remediationModal();
    const row = e.target.closest('[data-finding]'); if (row) remediationModal();
    const toggle = e.target.closest('[data-policy]'); if (toggle) { toggle.classList.toggle('on'); showToast('Policy state updated.'); }
    const integration = e.target.closest('[data-integration]'); if (integration) {
      if (integration.dataset.integration === 'GitHub') openModal(`<span class="eyebrow">GitHub App integration</span><h2>Connect GitHub securely</h2><p>Configure a GitHub App with a webhook URL of <code>/api/webhooks/github</code>, set a high-entropy webhook secret in <code>GITHUB_WEBHOOK_SECRET</code>, and subscribe to installation repository, secret-scanning, and code-scanning events.</p><p>See <code>docs/github-app-setup.md</code> for the complete least-privilege setup and local delivery test.</p><div class="modal-actions"><button class="primary-button modal-cancel">Got it</button></div>`);
      else showToast(`${integration.dataset.integration} connection settings opened.`);
    }
  });
});