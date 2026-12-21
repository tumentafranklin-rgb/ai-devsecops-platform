# Sentinel — AI DevSecOps MVP

A polished, local-first interactive prototype for an AI DevSecOps command center. It uses only Node.js built-ins, HTML, CSS, and JavaScript. It now includes a secure GitHub App webhook ingestion boundary for repository, secret-scanning, and code-scanning events.

## Run locally

```bash
cd /home/frank/.cline/data/workspaces/chat/ai-devsecops-platform
npm start
```

Open `http://localhost:4173`.

For GitHub webhook setup, local signing tests, permissions, and production-security notes, see [`docs/github-app-setup.md`](docs/github-app-setup.md).

## Validate

```bash
npm run check
npm test
```

## Included MVP areas

- Security posture dashboard and priority findings
- Finding triage, filtering, risk ownership, and remediation entry points
- Pipeline security status and release gates
- AI Copilot with contextual remediation flows
- Software asset inventory
- Toggleable policy controls
- Audit evidence timeline and integration catalog

## Productization path

To convert this prototype into a production platform, add a backend with multi-tenant identity/RBAC, encrypted integration tokens, an append-only audit store, policy evaluation, async scan orchestration, a findings normalization API, and an LLM gateway with retrieval and explicit human approval for code changes.