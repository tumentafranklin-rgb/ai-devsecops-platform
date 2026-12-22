"""Validate Sentinel laboratory release evidence."""

import hashlib
import json
import os
import sys
from pathlib import Path

pipeline = Path(os.environ["PIPELINE_DIR"]).resolve()
sys.path.insert(0, str(pipeline))

from provenance.generate import generate

EXPECTED_FILES = {
    "trivy.json",
    "policy-decision.json",
    "runtime-security.txt",
}


def validate(root, source_commit, run_id, authority):
    root = Path(root)

    manifest = json.loads(
        (root / "provenance.json").read_text()
    )

    if set(manifest["evidence"]) != EXPECTED_FILES:
        raise ValueError("Evidence inventory mismatch")

    for name in sorted(EXPECTED_FILES):
        content = (root / name).read_bytes()
        metadata = manifest["evidence"][name]

        if hashlib.sha256(content).hexdigest() != metadata["sha256"]:
            raise ValueError(f"Hash mismatch: {name}")

        if len(content) != metadata["size_bytes"]:
            raise ValueError(f"Size mismatch: {name}")

    recomputed = generate(
        root,
        source_commit,
        str(run_id),
        Path(authority),
    )

    fields = (
        "schema_version",
        "provenance_type",
        "source",
        "artifact",
        "authority",
        "evidence",
        "policy",
        "security",
    )

    for field in fields:
        if manifest[field] != recomputed[field]:
            raise ValueError(
                f"Provenance mismatch: {field}"
            )

    return {
        "verification_status": "VERIFIED_LAB_EVIDENCE",
        "evidence_integrity_verified": True,
        "policy_recomputed": True,
        "source": recomputed["source"],
        "artifact": recomputed["artifact"],
        "authority": recomputed["authority"],
        "policy": recomputed["policy"],
        "provenance_authenticated": False,
        "production_authorization_enabled": False,
        "release_authorized": False,
    }


if __name__ == "__main__":
    try:
        import contextlib

        sys.stdout.flush()
        saved_stdout = os.dup(1)

        try:
            os.dup2(2, 1)
            with contextlib.redirect_stdout(sys.stderr):
                result = validate(*sys.argv[1:])
        finally:
            sys.stderr.flush()
            os.dup2(saved_stdout, 1)
            os.close(saved_stdout)
        print(json.dumps(result, indent=2))
    except Exception as error:
        print(json.dumps({
            "verification_status": "INVALID_EVIDENCE",
            "decision": "BLOCK",
            "release_authorized": False,
            "error": str(error),
        }), file=sys.stderr)
        sys.exit(1)
