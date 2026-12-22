#!/usr/bin/env bash
set -euo pipefail
repo=${1:?Supply owner/repository}
[[ $repo =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || exit 2
gh api "repos/$repo/actions/runs?per_page=100" --jq '[.workflow_runs[] | {repository:(.repository | {id,name,full_name,private,html_url,default_branch}), workflow_run:{id,name,head_branch,head_sha,run_attempt,status,conclusion,updated_at}}]' |
 docker exec -i sentinel-workflow node -e '
const crypto = require("node:crypto");
const assert = require("node:assert/strict");
(async () => {
  let input = "";
  for await (const chunk of process.stdin.setEncoding("utf8")) input += chunk;
  const events = JSON.parse(input);
  const base = "http://127.0.0.1:4173/api/";
  for (const event of events) {
    const body = JSON.stringify(event);
    const signature = crypto.createHmac("sha256", process.env.GITHUB_WEBHOOK_SECRET).update(body).digest("hex");
    const response = await fetch(base + "webhooks/github", {method:"POST",body,headers:{
      "x-github-delivery":"import-" + crypto.createHash("sha256").update(body).digest("hex"),
      "x-github-event":"workflow_run", "x-hub-signature-256":"sha256=" + signature
    }});
    assert.equal(response.status,202);
    await response.json();
  }
  const {pipelineRuns} = await (await fetch(base + "dashboard")).json();
  for (const {repository, workflow_run:r} of events) {
    const row = pipelineRuns.find(x => x.repo === repository.full_name && x.id === r.id);
    assert.ok(row && row.sha === r.head_sha && row.conclusion === r.conclusion && row.status === r.status);
  }
  console.log("Verified against GitHub:", events.length, "Stored:", pipelineRuns.length,
    "Success:", pipelineRuns.filter(x => x.conclusion === "success").length,
    "Failure:", pipelineRuns.filter(x => x.conclusion === "failure").length);
})();'

python3 "$(dirname "$0")/sync-reports.py" "$repo"
