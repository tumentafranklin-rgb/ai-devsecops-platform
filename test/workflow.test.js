const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

test('signed workflow deliveries update dashboard without duplicates or stale regressions', async t => {
  const dir = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'sentinel-test-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = path.join(dir, 'server.js');
  fs.copyFileSync(require.resolve('../server'), file);
  const secret = crypto.randomUUID();
  process.env.GITHUB_WEBHOOK_SECRET = secret;
  const server = require(file).createServer();
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  const base = 'http://127.0.0.1:' + server.address().port;
  const runs = async () => (await (await fetch(base + '/api/dashboard')).json()).pipelineRuns;
  async function send(id, attempt, result, key = secret) {
    const body = JSON.stringify({ repository: { id: 1, name: 'lab', full_name: 'demo/lab' },
      workflow_run: { id: 42, run_attempt: attempt, name: 'CI', head_branch: 'main',
        head_sha: 'a'.repeat(40), updated_at: new Date().toISOString(),
        status: result ? 'completed' : 'in_progress', conclusion: result } });
    return fetch(base + '/api/webhooks/github', { method: 'POST', body, headers: {
      'x-github-event': 'workflow_run', 'x-github-delivery': id,
      'x-hub-signature-256': 'sha256=' + crypto.createHmac('sha256', key).update(body).digest('hex')
    }});
  }
  assert.equal((await send('bad', 1, 'success', 'wrong')).status, 401);
  assert.deepEqual(await runs(), []);
  assert.equal((await send('first', 1, 'failure')).status, 202);
  assert.equal((await (await send('first', 2, 'success')).json()).duplicate, true);
  await send('late', 1, null);
  assert.equal((await runs())[0].conclusion, 'failure');
  await send('retry', 2, 'success');
  await send('old', 1, 'failure');
  const rows = await runs();
  assert.equal(rows.length, 1);
  assert.equal(rows[0].conclusion, 'success');
  assert.equal(rows[0].sha, 'a'.repeat(40));
});
