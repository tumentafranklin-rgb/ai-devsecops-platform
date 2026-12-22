# Sentinel System Architecture

## Design objectives

Sentinel separates security scanning, policy evaluation,
evidence verification, visualization, and AI assistance.

The dashboard consumes security decisions rather than
granting deployment authority.

## System components

```mermaid
flowchart LR
    subgraph CI[CI/CD Environment]
        A[Application Source] --> B[GitHub Actions]
        B --> C[Security Scanners]
        B --> D[Runtime Tests]
        C --> E[Policy Evaluation]
        E --> F[Evidence Bundle]
        D --> F
    end

    subgraph Authority[External Authority Repository]
        G[Pinned Policy]
        H[Risk Validation]
        I[Trust Registry]
    end

    G --> E
    F --> J[Artifact Import]
    G --> K[Policy Recalculation]
    J --> K

    subgraph Local[Local Sentinel Environment]
        K --> L[JSON Evidence Store]
        L --> M[Dashboard API]
        M --> N[Browser Dashboard]
        M <--> O[Unix Socket Classifier]
        O <--> P[Local Ollama]
    end
```

## Evidence flow

1. GitHub Actions builds the application container.
2. Trivy generates a vulnerability report.
3. Checkov evaluates infrastructure configuration.
4. Runtime tests evaluate container security restrictions.
5. The pinned external policy evaluates the vulnerability report.
6. The pipeline generates an evidence manifest.
7. The dashboard synchronization script retrieves workflow artifacts.
8. Artifact digests and evidence file hashes are checked.
9. Policy decisions are recomputed using the pinned authority.
10. Verified results are stored locally and displayed.
11. AI classification assists with read-only report queries.

## Evidence bundle

| File | Purpose |
| --- | --- |
| trivy.json | Container vulnerability findings |
| policy-decision.json | External policy evaluation result |
| runtime-security.txt | Runtime assertion results |
| provenance.json | Source, artifact and evidence metadata |

Checkov reports are imported separately.

## Trust boundaries

- GitHub workflow and artifact retrieval boundary
- External authority repository and component integrity boundary
- Local evidence verification boundary
- Dashboard API and persistence boundary
- Unix socket and local model boundary
- Browser presentation boundary

## External authority

The pipeline pins an authority repository commit and verifies
an allowlisted component manifest before executing policy code.

This reduces accidental policy drift and provides reproducible
policy selection. It does not prevent a sufficiently privileged
application repository owner from changing the trust configuration.

## AI integration

Qwen3 4B classifies questions into a restricted set of intents:

- summary
- fix
- release
- other

The backend validates the model output and constructs responses
from imported scanner evidence.

The model is not a release decision engine.

## Persistence

The dashboard uses local JSON files stored in a Docker volume.

Atomic file replacement reduces partial-write exposure.
Production-grade transactional storage and concurrent writer
coordination remain future requirements.

## Deployment topology

The tested hardened dashboard listens on container port 4173,
mapped to localhost port 18084.

The local model runs outside the dashboard container.
Communication uses a Unix domain socket.

Production authorization is disabled throughout the architecture.
