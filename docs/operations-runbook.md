# Sentinel Operations Runbook

## 1. Prerequisites

- Linux development environment
- Docker Engine
- Node.js 22
- Python 3
- Git
- Authenticated GitHub CLI
- OpenSSL
- Ollama with Qwen3 4B for optional AI functionality

The related pipeline and authority repositories must be
available locally for evidence verification.

## 2. Prepare verification dependencies

```bash
export PIPELINE_DIR="$HOME/dod-inspired-devsecops-pipeline"

export AUTHORITY_TEST_DIR="$HOME/sentinel-security-authority"
```

The pipeline checkout must contain the governance and
provenance verification modules.

The authority checkout must match the pipeline authority lock.

Verify the authority before importing evidence:

```bash
cd "$PIPELINE_DIR"

python3 -B -m governance.verify_authority "$AUTHORITY_TEST_DIR"
```

Do not bypass authority verification when it fails.

## 3. Build the dashboard

From the dashboard repository:

```bash
docker build -t sentinel:local .
```

## 4. Prepare local deployment

```bash
docker volume create sentinel-local-data

export SENTINEL_WEBHOOK_SECRET="$(openssl rand -hex 32)"
```

The generated secret is for the local deployment.

Configure the same secret in the GitHub App only when
deliberately establishing an approved webhook integration.

Do not commit or print the real secret.

## 5. Start hardened dashboard

```bash
docker run -d \
  --name sentinel-local \
  --user node \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m \
  --memory 256m \
  --cpus 0.5 \
  --pids-limit 128 \
  -e GITHUB_WEBHOOK_SECRET="$SENTINEL_WEBHOOK_SECRET" \
  -p 127.0.0.1:18084:4173 \
  -v sentinel-local-data:/app/data \
  sentinel:local node server.js
```

This example requires port 18084 to be available.

Do not run it alongside an existing container using that port.

Open http://127.0.0.1:18084.

A fresh volume contains no verified workflow evidence.

## 6. Import scanner evidence

The synchronization process requires a populated workflow
store, authenticated GitHub CLI and compatible pipeline
and authority checkouts.

After ingesting workflow metadata:

```bash
export REPO=tumentafranklin-rgb/dod-inspired-devsecops-pipeline

SENTINEL_CONTAINER=sentinel-local \
python3 -B scripts/sync-reports.py "$REPO"
```

Check the resulting evidence:

```bash
curl -fsS http://127.0.0.1:18084/api/reports | jq '{
  stale,
  missing,
  verification: .security.verification_status,
  decision: .security.policy.decision,
  release_authorized: .security.release_authorized
}'
```

A synchronization failure must not be treated as successful
verification.

## 7. Optional local AI

Install Ollama and obtain the Qwen3 4B model:

```bash
ollama pull qwen3:4b
```

Inspect the supplied classifier implementation and systemd
user service:

- scripts/local-intent.js
- scripts/sentinel-intent.service

The service requires a working local Ollama endpoint.

The tested deployment uses this host socket directory:

```text
/run/user/1000/sentinel-intent
```

For other users, substitute the correct UID.

The dashboard container requires the classifier directory
mounted read-only at /run/sentinel-intent.

Example Docker mount option:

```bash
--mount "type=bind,src=/run/user/$(id -u)/sentinel-intent,dst=/run/sentinel-intent,readonly"
```

Add the mount when creating the container.

Verify socket ownership and permissions before deployment.

Without the model connection, verified evidence can still
support deterministic report-only responses.

## 8. Health checks

```bash
curl -fsS http://127.0.0.1:18084/api/health | jq .

docker ps --filter name=sentinel-local

docker logs --tail 50 sentinel-local
```

A healthy endpoint does not prove that scanner evidence
is available, fresh or authorized.

## 9. Runtime security verification

```bash
docker exec sentinel-local sh -c '
id
grep -E "^(CapPrm|CapEff|CapBnd|NoNewPrivs|Seccomp):" /proc/1/status
'
```

Expected kernel restrictions:

```text
CapPrm: 0000000000000000
CapEff: 0000000000000000
CapBnd: 0000000000000000
NoNewPrivs: 1
Seccomp: 2
```

## 10. Rollback procedure

The tested lab uses these existing containers:

- sentinel-release-v3
- sentinel-release-v2-rollback

Both share a writable evidence volume and port 18084.

Never run both simultaneously.

Pause synchronization and other evidence writers before
capturing data fingerprints.

Capture baseline fingerprints:

```bash
docker exec sentinel-release-v3 \
  sha256sum /app/data/reports.json \
  /app/data/sentinel-store.json \
  > /tmp/sentinel-before-rollback.sha256
```

Switch to the previous candidate:

```bash
docker stop sentinel-release-v3 &&
docker start sentinel-release-v2-rollback
```

Verify health and evidence:

```bash
curl -fsS http://127.0.0.1:18084/api/health | jq .

docker exec sentinel-release-v2-rollback \
  sha256sum /app/data/reports.json \
  /app/data/sentinel-store.json \
  > /tmp/sentinel-after-rollback.sha256

diff -u /tmp/sentinel-before-rollback.sha256 \
  /tmp/sentinel-after-rollback.sha256
```

Restore the final candidate:

```bash
docker stop sentinel-release-v2-rollback &&
docker start sentinel-release-v3
```

Repeat health, evidence and kernel verification.

This procedure rolls back application containers, not
historical database or evidence versions.

## 11. Troubleshooting

| Symptom | Investigation |
| --- | --- |
| Container exited | Inspect Docker state and logs |
| Exit code 137 | Check Docker events and OOMKilled |
| Port already allocated | Identify the existing listener |
| Invalid evidence | Verify artifact hashes and authority checkout |
| AI unavailable | Check Ollama and classifier service |
| Slow AI responses | Inspect CPU, RAM and concurrent workloads |
| HTTP 403 on exception writes | Expected security restriction |
| REVIEW policy decision | External review required; no release approval |

## 12. Known operational incident

During the rollback exercise, Docker sent SIGTERM and then
SIGKILL after a ten-second shutdown interval.

The container exited with code 137.

Service recovery succeeded, but graceful shutdown did not.

The underlying application shutdown behavior requires
further investigation.

Automatic restart is not configured for the tested candidates.

## 13. Operational boundaries

The original deployment on port 18082 was preserved.

The hardened candidate on port 18084 uses a separate
deployment configuration.

The original GitHub webhook integration was not migrated
to the hardened candidate.

The deployment remains a local engineering lab.
