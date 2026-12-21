const http = require('node:http');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = __dirname;
const DATA_DIR = path.join(ROOT, 'data');
const STORE_PATH = path.join(DATA_DIR, 'sentinel-store.json');
const PORT = Number.parseInt(process.env.PORT || '4173', 10);
const MAX_BODY_BYTES = 1_000_000;
const staticFiles = { '/': 'index.html', '/index.html': 'index.html', '/styles.css': 'styles.css', '/app.js': 'app.js' };
const contentTypes = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8' };

function now() { return new Date().toISOString(); }
function defaultStore() { return { repositories: [], findings: [], deliveries: [], audit: [] }; }
function ensureStore() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  if (!fs.existsSync(STORE_PATH)) fs.writeFileSync(STORE_PATH, JSON.stringify(defaultStore(), null, 2));
}
function readStore() {
  ensureStore();
  try {
    const parsed = JSON.parse(fs.readFileSync(STORE_PATH, 'utf8'));
    return { ...defaultStore(), ...parsed };
  } catch {
    return defaultStore();
  }
}
function writeStore(store) {
  ensureStore();
  const temporaryPath = `${STORE_PATH}.${process.pid}.tmp`;
  fs.writeFileSync(temporaryPath, JSON.stringify(store, null, 2));
  fs.renameSync(temporaryPath, STORE_PATH);
}
function respond(res, status, body, headers = {}) {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers });
  res.end(JSON.stringify(body));
}
function readRawBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = []; let size = 0;
    req.on('data', chunk => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) { reject(Object.assign(new Error('Payload too large'), { status: 413 })); req.destroy(); return; }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}
function hasValidSignature(rawBody, signature) {
  const webhookSecret = process.env.GITHUB_WEBHOOK_SECRET || '';
  if (!webhookSecret || !signature || !signature.startsWith('sha256=')) return false;
  const expected = `sha256=${crypto.createHmac('sha256', webhookSecret).update(rawBody).digest('hex')}`;
  const supplied = Buffer.from(signature, 'utf8'); const calculated = Buffer.from(expected, 'utf8');
  return supplied.length === calculated.length && crypto.timingSafeEqual(supplied, calculated);
}
function riskScore(level) { return ({ critical: '9.5', high: '7.8', medium: '5.5', low: '3.2' })[String(level).toLowerCase()] || '5.0'; }
function normalizeSeverity(value) {
  const severity = String(value || 'medium').toLowerCase();
  return ['critical', 'high', 'medium', 'low'].includes(severity) ? severity : 'medium';
}
function repositoryFromPayload(payload) {
  const repo = payload.repository || {};
  return { id: String(repo.id || payload.repository_id || ''), name: repo.name || repo.full_name || 'unknown-repository', fullName: repo.full_name || repo.name || 'unknown-repository', url: repo.html_url || '', private: Boolean(repo.private), defaultBranch: repo.default_branch || 'main', installationId: String(payload.installation?.id || ''), lastSeenAt: now() };
}
function upsertRepository(store, repository) {
  if (!repository.id && repository.name === 'unknown-repository') return;
  const index = store.repositories.findIndex(item => item.id === repository.id || item.fullName === repository.fullName);
  if (index >= 0) store.repositories[index] = { ...store.repositories[index], ...repository };
  else store.repositories.push({ ...repository, connectedAt: now() });
}
function findingFromAlert(event, payload) {
  const alert = payload.alert || {}; const repo = repositoryFromPayload(payload);
  const isSecret = event === 'secret_scanning_alert';
  const level = normalizeSeverity(isSecret ? (alert.secret_type_display_name ? 'critical' : 'high') : (alert.rule?.security_severity_level || alert.rule?.severity));
  const location = alert.most_recent_instance?.location || alert.instances_url || alert.html_url || 'GitHub security alert';
  const title = isSecret ? `Secret scanning: ${alert.secret_type_display_name || alert.secret_type || 'secret detected'}` : (alert.rule?.description || alert.rule?.id || 'Code scanning alert');
  return { id: `${event}:${alert.number || alert.html_url || crypto.createHash('sha256').update(JSON.stringify(alert)).digest('hex').slice(0, 12)}`, source: 'github', sourceEvent: event, severity: level, title, repo: repo.name, repositoryFullName: repo.fullName, path: typeof location === 'string' ? location : (location.path || 'GitHub security alert'), owner: 'GH', ownerName: 'GitHub Security', score: riskScore(level), status: ['resolved', 'dismissed', 'fixed'].includes(String(alert.state || '').toLowerCase()) ? 'Resolved' : 'Open', url: alert.html_url || '', updatedAt: now() };
}
function upsertFinding(store, finding) {
  const index = store.findings.findIndex(item => item.id === finding.id);
  if (index >= 0) store.findings[index] = { ...store.findings[index], ...finding };
  else store.findings.unshift({ ...finding, createdAt: now() });
}
function audit(store, title, detail, event, deliveryId) {
  store.audit.unshift({ id: deliveryId || crypto.randomUUID(), icon: event === 'installation_repositories' ? '◆' : event.includes('scanning') ? '⌁' : '✓', title, detail, event, receivedAt: now() });
  store.audit = store.audit.slice(0, 100);
}
function ingestGithubEvent(store, event, payload, deliveryId) {
  if (payload.repository) upsertRepository(store, repositoryFromPayload(payload));
  if (event === 'installation_repositories') {
    const repos = [...(payload.repositories_added || []), ...(payload.repositories || [])];
    repos.forEach(repo => upsertRepository(store, { id: String(repo.id), name: repo.name, fullName: repo.full_name || repo.name, url: repo.html_url || '', private: Boolean(repo.private), defaultBranch: repo.default_branch || 'main', installationId: String(payload.installation?.id || ''), lastSeenAt: now() }));
    audit(store, 'GitHub repositories synchronized', `${repos.length} repository record(s) received for installation ${payload.installation?.id || 'unknown'}.`, event, deliveryId);
    return;
  }
  if (event === 'secret_scanning_alert' || event === 'code_scanning_alert') {
    const finding = findingFromAlert(event, payload); upsertFinding(store, finding);
    audit(store, `${event === 'secret_scanning_alert' ? 'Secret' : 'Code'} scanning alert ingested`, `${finding.repo}: ${finding.title}`, event, deliveryId);
    return;
  }
  if (event === 'ping') { audit(store, 'GitHub webhook verified', 'GitHub delivered a ping event successfully.', event, deliveryId); return; }
  audit(store, `GitHub ${event} event received`, `Received action: ${payload.action || 'none'}.`, event, deliveryId);
}
function dashboard(store) { return { repositories: store.repositories, findings: store.findings, audit: store.audit, integration: { provider: 'github', connected: store.repositories.length > 0, webhookConfigured: Boolean(process.env.GITHUB_WEBHOOK_SECRET), repositoryCount: store.repositories.length, findingCount: store.findings.filter(item => item.status !== 'Resolved').length } }; }
function serveStatic(res, pathname) {
  const filename = staticFiles[pathname]; if (!filename) return false;
  const filePath = path.join(ROOT, filename);
  res.writeHead(200, { 'content-type': contentTypes[path.extname(filename)], 'cache-control': 'no-cache', 'x-content-type-options': 'nosniff' });
  fs.createReadStream(filePath).pipe(res); return true;
}
async function handler(req, res) {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  if (req.method === 'GET' && staticFiles[url.pathname]) { serveStatic(res, url.pathname); return; }
  if (req.method === 'GET' && url.pathname === '/api/health') { respond(res, 200, { status: 'ok', service: 'sentinel-github-ingestion', timestamp: now(), webhookSecretConfigured: Boolean(process.env.GITHUB_WEBHOOK_SECRET) }); return; }
  if (req.method === 'GET' && url.pathname === '/api/dashboard') { respond(res, 200, dashboard(readStore())); return; }
  if (req.method === 'POST' && url.pathname === '/api/webhooks/github') {
    try {
      const rawBody = await readRawBody(req);
      const event = req.headers['x-github-event']; const deliveryId = req.headers['x-github-delivery']; const signature = req.headers['x-hub-signature-256'];
      if (!event || !deliveryId) { respond(res, 400, { error: 'Missing required GitHub webhook headers.' }); return; }
      if (!hasValidSignature(rawBody, signature)) { respond(res, 401, { error: 'Invalid webhook signature.' }); return; }
      let payload; try { payload = JSON.parse(rawBody.toString('utf8')); } catch { respond(res, 400, { error: 'Webhook payload must be valid JSON.' }); return; }
      const store = readStore();
      if (store.deliveries.includes(deliveryId)) { respond(res, 202, { accepted: true, duplicate: true, deliveryId }); return; }
      ingestGithubEvent(store, event, payload, deliveryId); store.deliveries.push(deliveryId); store.deliveries = store.deliveries.slice(-500); writeStore(store);
      respond(res, 202, { accepted: true, event, deliveryId });
    } catch (error) { respond(res, error.status || 500, { error: error.status ? error.message : 'Unable to process webhook delivery.' }); }
    return;
  }
  respond(res, 404, { error: 'Not found.' });
}
function createServer() { return http.createServer((req, res) => { handler(req, res).catch(() => respond(res, 500, { error: 'Unexpected server error.' })); }); }
if (require.main === module) {
  if (process.env.NODE_ENV === 'production' && !process.env.GITHUB_WEBHOOK_SECRET) throw new Error('GITHUB_WEBHOOK_SECRET is required in production.');
  createServer().listen(PORT, () => console.log(`Sentinel is listening on http://localhost:${PORT}`));
}
module.exports = { createServer, hasValidSignature, ingestGithubEvent, defaultStore };