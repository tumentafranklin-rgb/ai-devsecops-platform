const crypto = require('node:crypto');

const secret = process.env.GITHUB_WEBHOOK_SECRET || 'local-development-secret';
const port = process.env.PORT || '4173';
const payload = {
  action: 'created',
  installation: { id: 123456 },
  repository: { id: 99101, name: 'demo-payments-api', full_name: 'acme-cloud/demo-payments-api', private: true, default_branch: 'main', html_url: 'https://github.com/acme-cloud/demo-payments-api' },
  alert: { number: 42, state: 'open', secret_type: 'stripe_live', secret_type_display_name: 'Stripe live API key', html_url: 'https://github.com/acme-cloud/demo-payments-api/security/secret-scanning/42', most_recent_instance: { location: { path: 'config/production.env' } } }
};
const body = JSON.stringify(payload);
const signature = `sha256=${crypto.createHmac('sha256', secret).update(body).digest('hex')}`;
fetch(`http://127.0.0.1:${port}/api/webhooks/github`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-github-event': 'secret_scanning_alert', 'x-github-delivery': crypto.randomUUID(), 'x-hub-signature-256': signature }, body })
  .then(async response => { console.log(response.status, await response.text()); process.exit(response.ok ? 0 : 1); })
  .catch(error => { console.error(error.message); process.exit(1); });