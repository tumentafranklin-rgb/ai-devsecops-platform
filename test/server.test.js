const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { hasValidSignature, ingestGithubEvent, defaultStore } = require('../server');

test('validates GitHub HMAC SHA-256 signatures', () => {
  const previous = process.env.GITHUB_WEBHOOK_SECRET;
  process.env.GITHUB_WEBHOOK_SECRET = "It's a Secret to Everybody";
  const body = Buffer.from('Hello, World!');
  const signature = 'sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17';
  assert.equal(hasValidSignature(body, signature), true);
  assert.equal(hasValidSignature(body, 'sha256=bad'), false);
  process.env.GITHUB_WEBHOOK_SECRET = previous;
});

test('normalizes a secret scanning webhook into a repository and finding', () => {
  const store = defaultStore();
  ingestGithubEvent(store, 'secret_scanning_alert', { installation: { id: 9 }, repository: { id: 4, name: 'api', full_name: 'acme/api', default_branch: 'main' }, alert: { number: 12, state: 'open', secret_type_display_name: 'GitHub token', most_recent_instance: { location: { path: '.env' } } } }, crypto.randomUUID());
  assert.equal(store.repositories.length, 1);
  assert.equal(store.findings.length, 1);
  assert.equal(store.findings[0].severity, 'critical');
  assert.match(store.findings[0].title, /GitHub token/);
});