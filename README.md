# Sentinel — AI-Assisted DevSecOps Security Governance Platform

Sentinel is a local-first DevSecOps engineering lab that
integrates CI/CD security scanning, external policy-as-code,
evidence verification, hardened container deployment, and
local AI-assisted security analysis.

The project demonstrates security governance and release
decision support without granting AI or the dashboard
production deployment authority.

## Engineering capabilities

- GitHub Actions security pipeline integration
- Trivy container vulnerability scanning
- Checkov infrastructure-as-code scanning
- External, commit-pinned security policy evaluation
- Cryptographic risk exception validation in the authority lab
- SHA-256 evidence integrity verification
- Independent policy recomputation against imported reports
- GitHub webhook signature verification
- Fail-closed handling of invalid or stale evidence
- Local Qwen3 4B intent classification through Ollama
- Read-only AI-assisted vulnerability analysis
- Hardened Docker runtime configuration
- Container rollback and service recovery

## Architecture

```mermaid
flowchart TD
    A[GitHub Application Repository] --> B[GitHub Actions]
    B --> C[Trivy and Checkov]
    B --> D[Runtime Security Tests]
    E[External Security Authority] --> F[Policy Evaluation]
    C --> F
    F --> G[Evidence Manifest]
    D --> G
    G --> H[Evidence Verification]
    E --> H
    H --> I[Sentinel Dashboard]
    I <--> J[Local Intent Classifier]
    J <--> K[Ollama Qwen3 4B]
    I --> L[Advisory Security Decisions]
    L --> M[Production Authorization Disabled]
```

## Related repositories

| Repository | Responsibility |
| --- | --- |
| [DevSecOps Pipeline](https://github.com/tumentafranklin-rgb/dod-inspired-devsecops-pipeline) | CI/CD, scanning, runtime security and evidence generation |
| [Sentinel Security Authority](https://github.com/tumentafranklin-rgb/sentinel-security-authority) | Policy evaluation and cryptographic risk exception validation |
| [Sentinel Dashboard](https://github.com/tumentafranklin-rgb/ai-devsecops-platform) | Evidence ingestion, verification, visualization and AI assistance |

The external authority provides logical separation of policy
components. It is not an independently administered production
security authority.

## Release policy

| Condition | Decision |
| --- | --- |
| Any CRITICAL vulnerability | BLOCK |
| HIGH vulnerability with a listed fix | BLOCK |
| HIGH vulnerability without a listed fix | REVIEW |
| Invalid or unverifiable evidence | BLOCK |
| Valid evidence with no blocking or review conditions | PASS |

A policy PASS does not constitute production release approval.

Production authorization remains disabled.

## Technology stack

| Layer | Technology |
| --- | --- |
| Frontend | HTML, CSS, JavaScript |
| Backend | Node.js built-in modules |
| Automation | Python, Bash, GitHub CLI |
| CI/CD | GitHub Actions |
| Security scanning | Trivy, Checkov, Gitleaks |
| Infrastructure security | Terraform, Checkov |
| Container runtime | Docker |
| Policy evaluation | Python, JSON |
| Cryptography | SHA-256, Ed25519, OpenSSL |
| Local AI | Ollama, Qwen3 4B |
| Local AI transport | Unix domain socket |
| Persistence | Local JSON files |

## Quick start

Requirements:

- Node.js 22
- Python 3
- Docker
- Git and GitHub CLI
- OpenSSL
- Access to the related pipeline and authority repositories

Clone the dashboard:

```bash
git clone https://github.com/tumentafranklin-rgb/ai-devsecops-platform.git
cd ai-devsecops-platform
```

Start the local development service:

```bash
export GITHUB_WEBHOOK_SECRET="$(openssl rand -hex 32)"
export PORT=4173
npm start
```

Open http://localhost:4173.

A fresh installation does not contain verified scanner evidence.
The dashboard must not present an authorized release until
evidence is imported, and production authorization remains
disabled even after successful verification.

For the hardened deployment and evidence import procedure,
see the operations runbook.

## Validation

```bash
npm run check
npm test
```

Recorded lab validation results:

- Pipeline and security tests: 171 passed
- Dashboard regression tests: 20 passed
- Total: 191 tests across separate test runs
- Git history and working-directory secret scans passed
- Live local AI classification demonstrated
- Hardened container kernel restrictions verified
- Rollback and service recovery demonstrated

These results describe recorded lab executions, not an
independent certification or guarantee of production security.

## Security boundaries

The AI classifier cannot:

- Authorize a production release
- Override external policy decisions
- Approve risk exceptions
- Modify GitHub repositories
- Execute remediation commands

Invalid, missing or stale evidence prevents the Copilot from
presenting a verified release assessment.

Evidence integrity and policy recomputation are verified.
Cryptographic provenance authentication is not established.

## Documentation

- [Architecture](docs/architecture.md)
- [Security model](docs/security-model.md)
- [Operations runbook](docs/operations-runbook.md)
- [Validation results](docs/validation-results.md)
- [GitHub integration setup](docs/github-app-setup.md)

## Known limitations

- Local JSON persistence is not a production database.
- Multi-tenant authentication and RBAC are not implemented.
- Provenance manifests are not cryptographically authenticated.
- External authority ownership is not organizationally independent.
- Risk exception validation does not authorize production releases.
- AI performance under concurrent workloads is not established.
- Graceful container shutdown requires improvement.
- Automatic container restart is not configured.
- Container rollback does not restore historical data versions.
- The hardened release candidate uses a separate local deployment.

## Project scope

Sentinel is an educational, DoD-inspired DevSecOps portfolio lab.

It is not an officially authorized DoD system, certified security
product, production accreditation, or Authority to Operate (ATO).
