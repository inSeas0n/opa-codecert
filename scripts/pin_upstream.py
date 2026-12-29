#!/usr/bin/env python3
"""Read-only upstream pin and LF-canonical SHA-256 verifier for open-policy-agent/opa v1.23.3."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
UPSTREAM_REPO = "https://github.com/open-policy-agent/opa"
UPSTREAM_TAG = "v1.23.3"
UPSTREAM_COMMIT = "709b0ad609bf523d997db014361069a2e2ba56c2"
UPSTREAM_LICENSE = "Apache-2.0"
UPSTREAM_DIR = REPO_ROOT / "third_party" / "opa"
PIN_PATH = REPO_ROOT / "artifacts" / "upstream_pin.json"

CORE_SECURITY_FILES = [
    "go.mod",
    "v1/ast/interning.go",
    "v1/ast/term.go",
    "v1/ast/index.go",
    "v1/topdown/eval.go",
    "v1/topdown/copypropagation/copypropagation.go",
    "v1/topdown/subset.go",
    "v1/server/server.go",
    "v1/server/internal/policyapi/config.go",
    "v1/server/internal/apis/apis.go",
    "v1/server/authorizer/authorizer.go",
    "v1/compile/compile.go",
    "v1/config/config.go",
    "internal/compile/multivalued.go",
    "internal/compile/shapes.go",
]


def lf_sha256(path: Path) -> str:
    data = path.read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()


def compute_pin_record(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    up = repo_root / "third_party" / "opa"
    if not up.is_dir():
        raise FileNotFoundError(f"Missing read-only upstream checkout: {up}")
    commit_sha = subprocess.check_output(
        ["git", "-C", str(up), "rev-parse", "HEAD"], text=True
    ).strip()
    if commit_sha != UPSTREAM_COMMIT:
        raise RuntimeError(f"Upstream HEAD mismatch: got {commit_sha}, expected {UPSTREAM_COMMIT}")
    dirty = subprocess.check_output(
        ["git", "-C", str(up), "status", "--porcelain"], text=True
    ).strip()
    if dirty:
        raise RuntimeError(f"Upstream checkout is dirty: {dirty}")

    file_sha256: dict[str, str] = {}
    missing: list[str] = []
    for rel in CORE_SECURITY_FILES:
        fp = up / rel
        if not fp.is_file():
            missing.append(rel)
            continue
        file_sha256[rel] = lf_sha256(fp)
    if missing:
        raise FileNotFoundError(f"Missing audited OPA files: {missing}")

    return {
        "schema_version": "upstream-pin-v1",
        "project": "open-policy-agent/opa",
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": commit_sha,
        "license": UPSTREAM_LICENSE,
        "local_clone_path": "third_party/opa",
        "hash_normalization": "lf-canonical-sha256",
        "lf_canonical": True,
        "pinned_file_count": len(file_sha256),
        "file_sha256": file_sha256,
    }


def verify_pin(repo_root: Path = REPO_ROOT) -> tuple[bool, dict[str, Any]]:
    pin_path = repo_root / "artifacts" / "upstream_pin.json"
    up = repo_root / "third_party" / "opa"
    if not pin_path.is_file():
        return False, {"ok": False, "error": "MISSING_UPSTREAM_PIN_JSON"}
    expected = json.loads(pin_path.read_text(encoding="utf-8"))
    if not up.is_dir():
        return False, {"ok": False, "error": "MISSING_THIRD_PARTY_CHECKOUT"}
    actual_sha = subprocess.check_output(
        ["git", "-C", str(up), "rev-parse", "HEAD"], text=True
    ).strip()
    dirty = subprocess.check_output(
        ["git", "-C", str(up), "status", "--porcelain"], text=True
    ).strip()
    mismatches: list[dict[str, str]] = []
    for rel, exp_dig in expected["file_sha256"].items():
        fp = up / rel
        if not fp.is_file():
            mismatches.append({"file": rel, "error": "MISSING"})
            continue
        got = lf_sha256(fp)
        if got != exp_dig:
            mismatches.append({"file": rel, "expected": exp_dig, "actual": got})

    ok = (
        actual_sha == expected["upstream_commit"]
        and actual_sha == UPSTREAM_COMMIT
        and dirty == ""
        and len(mismatches) == 0
        and len(expected["file_sha256"]) == len(CORE_SECURITY_FILES)
    )
    return ok, {
        "ok": ok,
        "project": expected["project"],
        "upstream_tag": expected["upstream_tag"],
        "upstream_commit": actual_sha,
        "expected_commit": expected["upstream_commit"],
        "upstream_clean": dirty == "",
        "verified_files": len(expected["file_sha256"]) - len(mismatches),
        "total_files": len(expected["file_sha256"]),
        "mismatches": mismatches,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Pin or verify read-only open-policy-agent/opa v1.23.3 checkout"
    )
    parser.add_argument("--pin", action="store_true", help="Write artifacts/upstream_pin.json")
    parser.add_argument("--verify", action="store_true", help="Verify third_party/opa against artifacts/upstream_pin.json")
    args = parser.parse_args(argv)

    if args.pin:
        rec = compute_pin_record(REPO_ROOT)
        PIN_PATH.parent.mkdir(parents=True, exist_ok=True)
        PIN_PATH.write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8", newline="\n")
        sys.stdout.write(json.dumps(rec, indent=2) + "\n")
        return 0

    if args.verify:
        ok, report = verify_pin(REPO_ROOT)
        sys.stdout.write(json.dumps(report, indent=2) + "\n")
        return 0 if ok else 1

    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
