# Sentinel Security Model

## Security objectives

- Preserve the integrity of imported security evidence.
- Enforce deterministic release policy decisions.
- Reject invalid, missing or stale evidence.
- Restrict AI to advisory functionality.
- Reduce container runtime privileges.
- Prevent local risk exception approval.

## Release policy

| Condition | Decision | Exit code |
| --- | --- | --- |
| No blocking or review conditions | PASS | 0 |
| CRITICAL vulnerability | BLOCK | 1 |
| HIGH vulnerability with a listed fix | BLOCK | 1 |
| HIGH vulnerability without a listed fix | REVIEW | 2 |
| Invalid policy input or evidence | BLOCK | 1 |

Blocking conditions take precedence over review conditions.

A PASS decision is not production deployment authorization.

## External security authority

The pipeline pins the external authority repository to a
specific Git commit and verifies an allowlisted SHA-256
component manifest before executing policy code.

Validated authority commit:

[Pinned authority commit](https://github.com/tumentafranklin-rgb/sentinel-security-authority/commit/c5ca07ffc9f9115a589406ddd2a726f849fd6414)

Policy version: 1.0.0

The authority provides logical separation, not independent
organizational control. Both repositories have the same owner.

## Risk exception validation

The related authority lab demonstrates:

- Ed25519 signature verification
- Trusted approver key registration
- Key fingerprint validation
- Revocation and expiration checks
- Requester and approver separation
- Maximum exception duration of 30 days
- Exact vulnerability, package, version and image matching
- Rejection of CRITICAL vulnerability exceptions

The trust registry is default-deny.

Synthetic lab exceptions do not authorize production releases.

The dashboard rejects local exception writes with HTTP 403.

## Evidence integrity

The evidence verification process checks:

- GitHub artifact digest
- Workflow and artifact metadata
- Evidence file SHA-256 hashes
- Evidence file sizes
- Container image configuration identity
- Authority component integrity
- Policy decision recomputation
- Required runtime assertion output

These controls establish consistency within the lab trust model.

The provenance manifest is not cryptographically authenticated.
Runtime evidence is not independently bound to the scanned image.
Artifact metadata does not independently prove the workflow
attempt or actual checkout identity in every case.

## AI security boundary

The local model is restricted to four classification intents:

- summary
- fix
- release
- other

Model output is validated before use.

The backend constructs responses from imported evidence rather
than allowing the model to determine release authorization.

The Copilot rejects invalid evidence before invoking the model.
Evidence changes during inference invalidate the response.

If the model is unavailable or returns invalid output, the
backend can provide a deterministic report-only response.

The AI has no remediation execution or release approval tools.

## Webhook security

GitHub webhook ingestion uses:

- HMAC SHA-256 signature verification
- Timing-safe signature comparison
- Request body size restrictions
- Delivery identifier deduplication
- Mandatory webhook secret in production mode

Production mode does not imply production security readiness.

## Container security

The hardened deployment uses:

| Control | Configuration |
| --- | --- |
| Runtime identity | Non-root UID 1000 |
| Linux capabilities | ALL dropped |
| Privilege escalation | Disabled |
| Root filesystem | Read-only |
| Temporary storage | Restricted tmpfs |
| Memory limit | 256 MiB |
| CPU limit | 0.5 CPU |
| Process limit | 128 |
| Published interface | 127.0.0.1 |
| Seccomp | Filter mode verified |

## Threat model

| Threat | Implemented mitigation | Residual risk |
| --- | --- | --- |
| Report modification | Hash verification | Manifest authenticity not established |
| Fabricated policy result | Policy recomputation | Privileged trust configuration changes |
| Policy drift | Commit and component pinning | Common repository ownership |
| Invalid AI output | Restricted intent validation | Misclassification remains possible |
| Unauthorized exception | Disabled local writes | Host administrator retains control |
| Container privilege escalation | Runtime hardening | Kernel and runtime vulnerabilities |
| Forged webhook | HMAC verification | Secret compromise and replay limitations |
| Evidence replacement during inference | Byte comparison | No transactional consistency guarantee |

## Production security gaps

- Authentication and tenant-aware RBAC
- Independently administered security authority
- Signed and independently verified provenance
- Durable and transactional evidence storage
- Tamper-resistant audit logging
- Evidence freshness and expiration enforcement
- Concurrent writer coordination
- Managed secrets and credential rotation
- Availability monitoring and alerting
- Graceful shutdown and restart management
- Independent security assessment

## Authorization invariant

Production authorization is disabled.

release_authorized = false

Sentinel is a portfolio engineering lab, not an accredited
production security system.
