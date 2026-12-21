# GitHub App and scan-ingestion setup

Sentinel ingests GitHub security telemetry through a GitHub App webhook endpoint:

```text
POST https://YOUR-PUBLIC-HOST/api/webhooks/github
```

## 1. Configure local environment

Copy the environment template and create a high-entropy secret. Do **not** commit the resulting `.env` file.

```bash
cd /home/frank/.cline/data/workspaces/chat/ai-devsecops-platform
cp .env.example .env
```

For local use, export the values before starting the service (the dependency-free prototype does not load `.env` automatically):

```bash
export GITHUB_WEBHOOK_SECRET='use-a-long-random-value'
export PORT=4173
npm start
```

The receiver verifies the raw delivery body with HMAC SHA-256 from `X-Hub-Signature-256`, using timing-safe comparison. It rejects unsigned or invalid requests, caps bodies at 1 MB, and records delivery IDs to make redeliveries idempotent.

## 2. Create a GitHub App

Create a GitHub App owned by the organization that will connect repositories.

**Webhook URL:** your public `/api/webhooks/github` endpoint.

**Webhook secret:** exactly the value in `GITHUB_WEBHOOK_SECRET`.

**Repository permissions (minimum for this MVP):**

- **Metadata: Read-only** — repository identity and installation context.
- **Code scanning alerts: Read-only** — enables `code_scanning_alert` deliveries.
- **Secret scanning alerts: Read-only** — enables `secret_scanning_alert` deliveries.

Enable these webhook subscriptions:

- Installation
- Installation repositories
- Code scanning alert
- Secret scanning alert

GitHub includes an `installation` property in GitHub App webhook payloads. Code-scanning alert deliveries require the GitHub App to have read-level **Code scanning alerts** permission; secret-scanning deliveries similarly require read-level **Secret scanning alerts** permission.

Do not request write permissions until Sentinel implements a separately approved remediation/PR feature. This receiver does not use a GitHub private key or installation access token yet, so it cannot modify repositories.

## 3. Make localhost reachable for GitHub

GitHub cannot deliver to `localhost`. Use your organization’s approved HTTPS tunnel or deploy the receiver to a non-production test environment. Point the App’s webhook URL to that public HTTPS address. Never expose the receiver without a webhook secret.

## 4. Validate end to end locally

With the service running and `GITHUB_WEBHOOK_SECRET` exported:

```bash
npm run sample:webhook
curl http://localhost:4173/api/dashboard
```

The sample sends a correctly signed `secret_scanning_alert`. Refresh the dashboard, then open **Integrations** or **Findings** to see the normalized repository and security finding.

## Current event normalization

| Event | Sentinel behavior |
| --- | --- |
| `ping` | Records successful webhook verification |
| `installation_repositories` | Upserts installation-scoped repositories |
| `secret_scanning_alert` | Normalizes an alert into a critical/high finding |
| `code_scanning_alert` | Normalizes an alert with GitHub’s security severity |
| Any other event | Persists a compact audit record only |

## Production requirements before real customer data

- Replace local JSON persistence with encrypted database storage.
- Put webhook processing onto a durable queue and acknowledge GitHub quickly.
- Enforce tenant/installation authorization on every query.
- Encrypt all integration credentials with a managed key service.
- Add replay windows, delivery retention, structured logs, monitoring, and alerts.
- Add authentication/RBAC before exposing the dashboard beyond local development.