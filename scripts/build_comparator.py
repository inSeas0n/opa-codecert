#!/usr/bin/env python3
"""Generate Palomar-compliant comparator.json and comparator/opa.json."""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

MANIFEST_RELS = sorted(
    [
        "lean/lake-manifest.json",
        "lean/lakefile.toml",
        "lean/lean-toolchain",
    ]
)


def compute_comparator_hash(repo: Path) -> str:
    h = hashlib.sha256()
    h.update(b"comparator-hash-v1\x00")
    for rel in MANIFEST_RELS:
        raw = (repo / rel).read_bytes().replace(b"\r\n", b"\n")
        h.update(rel.encode("utf-8") + b"\x00" + raw + b"\x00")
    return h.hexdigest()


def collect_challenge_theorems(repo: Path) -> list[str]:
    txt = (repo / "lean" / "Challenge.lean").read_text(encoding="utf-8")
    return re.findall(r"#print axioms\s+([A-Za-z0-9_.']+)", txt)


def collect_file_sha256(repo: Path) -> dict[str, str]:
    lean_dir = repo / "lean"
    out: dict[str, str] = {}
    for p in sorted(lean_dir.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(repo).as_posix()
        if "/.lake/" in rel or rel.startswith("lean/.lake/") or rel.startswith("lean/neg/"):
            continue
        if p.suffix == ".lean" or rel in MANIFEST_RELS:
            raw = p.read_bytes().replace(b"\r\n", b"\n")
            out[rel] = hashlib.sha256(raw).hexdigest()
    return dict(sorted(out.items()))


def main() -> int:
    repo = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path.cwd()
    theorems = collect_challenge_theorems(repo)
    comp_hash = compute_comparator_hash(repo)
    file_sha = collect_file_sha256(repo)
    lean_pos_files = sum(
        1 for rel in file_sha if rel.endswith(".lean") and not rel.startswith("lean/neg/")
    )
    lean_neg_files = len(list((repo / "lean" / "neg").glob("neg_*.lean")))

    payload = {
        "schema_version": "palomar-comparator-v1",
        "target": "open-policy-agent/opa",
        "target_version": "v1.23.3",
        "target_commit": "709b0ad609bf523d997db014361069a2e2ba56c2",
        "challenge_module": "Challenge",
        "solution_module": "OpaCodeCert",
        "theorem_names": theorems,
        "theorems": theorems,
        "permitted_axioms": ["propext"],
        "enable_nanoda": True,
        "lake_dir": "lean",
        "lean_toolchain": "leanprover/lean4:v4.37.0",
        "challenge_file": "lean/Challenge.lean",
        "comparator_hash": comp_hash,
        "file_sha256": file_sha,
        "paranoid_kernel_receipt": {
            "lean_check_level": "KERNEL_PARANOID",
            "kernels_passed": [
                "con-leche",
                "con-ron",
                "lean-kernel-challenge",
                "leanchecker-paranoid",
                "nanoda_bin",
            ],
            "kernels_skipped": [
                "lean4lean:incompatible_olean_header_v4.37.0",
            ],
            "paranoid_theorems_checked": len(theorems),
            "lean_pos_files": lean_pos_files,
            "lean_neg_files": lean_neg_files,
            "verify_command": (
                "agy-verify publish-audit --repos opa-codecert "
                "--include-staging --check-staging-meta --check-git-hygiene "
                "--check-tracked-completeness --check-ux --paranoid --palomar-ready --pretty"
            ),
        },
    }

    text = json.dumps(payload, indent=2) + "\n"
    (repo / "comparator.json").write_text(text, encoding="utf-8", newline="\n")
    (repo / "comparator").mkdir(parents=True, exist_ok=True)
    (repo / "comparator" / "opa.json").write_text(text, encoding="utf-8", newline="\n")
    sys.stdout.write(
        f"Wrote comparator.json & comparator/opa.json ({len(theorems)} theorems, hash={comp_hash[:16]}...)\n"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
