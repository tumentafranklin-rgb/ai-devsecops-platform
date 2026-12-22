# Sentinel Validation Results

Validation date: December 22, 2026

## Automated tests

| Test suite | Passed |
| --- | ---: |
| Pipeline and security tests | 171 |
| Dashboard regression tests | 20 |
| Combined recorded total | 191 |

The total represents separate test executions across the
related repositories, not a single unified test suite.

## Recorded workflow evidence

| Attribute | Value |
| --- | --- |
| Workflow run | 51104471854 |
| Workflow attempt | 1 |
| Branch | feat/release-policy-engine |
| Workflow conclusion | failure |
| Policy decision | REVIEW |
| Policy exit code | 2 |
| CRITICAL findings | 0 |
| HIGH findings | 53 |
| HIGH findings with listed fixes | 0 |
| HIGH findings without listed fixes | 53 |
| Distinct vulnerability IDs | 16 |
| Production release authorized | false |

The failed workflow conclusion is consistent with the
nonzero REVIEW policy exit code.

Scanner findings are rows, not necessarily unique
vulnerability identifiers.

## Evidence verification

| Validation | Recorded result |
| --- | --- |
| Evidence SHA-256 comparison | PASS |
| Evidence file size comparison | PASS |
| External authority verification | PASS |
| Policy recomputation | PASS |
| Fabricated PASS decision rejection | PASS |
| Invalid authority failure injection | PASS |
| Stale evidence rejection | PASS |
| Evidence synchronization recovery | PASS |
| Provenance authentication | NOT ESTABLISHED |

## AI validation

The dashboard Copilot regression tests covered:

- Invalid model output
- Stale evidence
- Invalid verification status
- Missing scanner evidence
- Unauthorized release flags
- Failed policy recomputation flags
- Failed evidence integrity flags
- Unexpected production authorization flags
- Unknown policy decisions
- PASS, REVIEW and BLOCK response handling
- Evidence modification during inference

All 13 Copilot-specific tests passed.

These tests are included in the 20 dashboard regression tests.

Live Qwen3 4B classification was demonstrated through
the local Unix socket integration.

A recorded release-status request completed in approximately
4.046 seconds after workload isolation and classifier tuning.

This is a single observed result, not a latency benchmark
or production service-level objective.

## Runtime validation

| Assertion | Recorded result |
| --- | --- |
| Non-root user UID 1000 | PASS |
| Zero permitted capabilities | PASS |
| Zero effective capabilities | PASS |
| Zero bounding capabilities | PASS |
| NoNewPrivs enabled | PASS |
| Seccomp filter mode | PASS |
| Read-only root filesystem configuration | PASS |
| Restricted tmpfs configuration | PASS |
| Memory limit configured | PASS |
| CPU limit configured | PASS |
| Process limit configured | PASS |
| Localhost-only published port | PASS |

## Rollback and recovery

The previous dashboard candidate was restored successfully.

The final candidate was subsequently restarted.

Health checks passed and SHA-256 fingerprints of both
local evidence files remained unchanged during restoration.

The original transition to the rollback candidate did not
have a recorded pre-transition fingerprint comparison.

Graceful shutdown failed and required SIGKILL.

Historical data restoration and disaster recovery were
not demonstrated.

## Secret scanning

Pre-documentation Gitleaks results:

| Scan | Result |
| --- | --- |
| Local Git history | 6 commits scanned |
| History leaks detected | 0 |
| History scan exit code | 0 |
| Working directory leaks detected | 0 |
| Working directory scan exit code | 0 |

The exact Gitleaks build version was not established.

Secret scanning reduces exposure risk but does not prove
the absence of all sensitive information.

Final publication requires another scan after documentation
and staging are complete.

## Acceptance conclusion

The recorded results demonstrate the implemented lab
security controls and recovery behavior.

They do not establish production readiness, independent
security certification, authenticated provenance,
high availability or an Authority to Operate.

Production release authorization remains disabled.
