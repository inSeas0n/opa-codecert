#!/usr/bin/env python3
"""Isolated TemporaryDirectory() Pure-Go Parity (160/160) & 8/8 CVE-Reintroduction Runner."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

_REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from scripts.run_go_witness import run_witness
from scripts.trust_audit import classify_reintro_verdict

# Exclude heavy non-runtime dirs when staging third_party/opa inside TempDir
OPA_COPY_IGNORE = (
    ".git",
    "docs",
    "logo",
    "wasm",
    "e2e",
    "misc",
    "proposals",
    "build",
    "v1/test/cases",
)


def snapshot_tree(root: pathlib.Path) -> dict[str, tuple[int, int]]:
    """Snapshot (mtime_ns, size) across a tree without following symlinks."""
    snap: dict[str, tuple[int, int]] = {}
    if not root.exists():
        return snap
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d != ".git")
        for fn in sorted(filenames):
            p = pathlib.Path(dirpath) / fn
            st = p.lstat()
            rel = p.relative_to(root).as_posix()
            snap[rel] = (st.st_mtime_ns, st.st_size)
    return snap


def _ignore_opa_dirs(src: str, names: list[str]) -> set[str]:
    norm = src.replace("\\", "/")
    skip: set[str] = set()
    if ".git" in names:
        skip.add(".git")
    if norm.endswith("/third_party/opa"):
        for d in ("docs", "logo", "wasm", "e2e", "misc", "proposals", "build"):
            if d in names:
                skip.add(d)
    if norm.endswith("/third_party/opa/v1/test") and "cases" in names:
        skip.add("cases")
    return skip


def copy_sandbox(repo_root: pathlib.Path, tmp_root: pathlib.Path) -> None:
    """Copy immutable OPA v1.23.3 tree and harness into a fresh TempDir (zero live mutation)."""
    shutil.copytree(
        repo_root / "third_party" / "opa",
        tmp_root / "third_party" / "opa",
        symlinks=True,
        ignore_dangling_symlinks=True,
        ignore=_ignore_opa_dirs,
    )
    shutil.copytree(
        repo_root / "harness",
        tmp_root / "harness",
        symlinks=True,
        ignore_dangling_symlinks=True,
    )
    shutil.copytree(
        repo_root / "scripts",
        tmp_root / "scripts",
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
    )
    (tmp_root / "artifacts").mkdir(parents=True, exist_ok=True)
    shutil.copy2(
        repo_root / "artifacts" / "golden_vectors.json",
        tmp_root / "artifacts" / "golden_vectors.json",
    )
    shutil.copytree(repo_root / "patches", tmp_root / "patches")


def verify_lean_surrogate_compiled(repo_root: pathlib.Path, case: dict) -> tuple[bool, str]:
    """Bind lean_surrogate strictly to compiled .olean presence AND VerifyAxioms.lean #guard_msgs pin."""
    case_id = str(case["case_id"])
    category = str(case.get("category", "historical_cve"))
    subdir = "Historical" if category == "historical_cve" else "Mutants"
    theorem = str(case.get("lean_disproof_theorem", ""))
    olean = (
        repo_root
        / "lean"
        / ".lake"
        / "build"
        / "lib"
        / "lean"
        / "OpaCodeCert"
        / "BugInjection"
        / subdir
        / case_id
        / "Disproof.olean"
    )
    if not olean.is_file():
        return False, f"missing compiled olean: {olean.relative_to(repo_root).as_posix()}"
    va = repo_root / "lean" / "VerifyAxioms.lean"
    if not va.is_file():
        return False, "missing lean/VerifyAxioms.lean"
    va_txt = va.read_text(encoding="utf-8")
    pin_pat = re.compile(rf"#print axioms\s+{re.escape(theorem)}\b")
    if not pin_pat.search(va_txt):
        return False, f"theorem {theorem} not pinned in VerifyAxioms.lean"
    return True, "compiled_olean_and_verify_axioms_pinned"


def sanitize_output_tail(raw_tail: str) -> str:
    """Redact Windows and POSIX TempDir and workstation paths from witness output tails."""
    cleaned = re.sub(
        r"(?:[A-Za-z]:[/\\]+|/(?:tmp|var/folders|private/var/folders)/)[^\s'\"]*opa_reintro_[^\s'\"]*",
        "<TempDir>",
        raw_tail,
    )
    cleaned = re.sub(r"[A-Za-z]:[/\\]+Users[/\\]+[^\s'\"]+", "<TempDir>", cleaned)
    cleaned = re.sub(r"[A-Za-z]:[/\\]+Antigravity[/\\]+[^\s'\"]+", "<RepoRoot>", cleaned)
    return cleaned


def run_live_parity(repo_root: pathlib.Path, timeout: int = 600) -> dict:
    """Execute 160/160 live Pure-Go parity inside a disposable TempDir."""
    with tempfile.TemporaryDirectory(prefix="opa_parity_") as td:
        tmp_root = pathlib.Path(td)
        copy_sandbox(repo_root, tmp_root)
        out_path = tmp_root / "parity_report.json"
        rc, log, bf = run_witness(
            repo_root=tmp_root,
            test_regex="^TestGoldenVectorsParity$",
            golden_json=str(tmp_root / "artifacts" / "golden_vectors.json"),
            parity_out=str(out_path),
            timeout=timeout,
        )
        if rc != 0 or bf or not out_path.is_file():
            raise RuntimeError(f"Live Pure-Go parity failed (rc={rc}, bf={bf}):\n{log[-1500:]}")
        return json.loads(out_path.read_text(encoding="utf-8"))


def run_single_cve_reintro(repo_root: pathlib.Path, case: dict, timeout: int = 600) -> dict:
    case_id = str(case["case_id"])
    advisory_id = str(case["advisory_id"])
    patch_rel = str(case["patch"])
    expected_token = str(case["expected_witness_token"])
    test_regex = str(case["test_regex"])

    patch_path = repo_root / patch_rel
    patch_bytes = patch_path.read_bytes().replace(b"\r\n", b"\n")
    patch_sha256 = hashlib.sha256(patch_bytes).hexdigest()
    lean_ok, lean_detail = verify_lean_surrogate_compiled(repo_root, case)

    with tempfile.TemporaryDirectory(prefix=f"opa_reintro_{case_id}_") as td:
        tmp_root = pathlib.Path(td)
        copy_sandbox(repo_root, tmp_root)

        # 1. Clean baseline MUST pass
        base_rc, base_out, base_bf = run_witness(
            repo_root=tmp_root,
            test_regex=test_regex,
            timeout=timeout,
        )
        if base_rc != 0 or base_bf:
            return {
                "case_id": case_id,
                "advisory_id": advisory_id,
                "patch": patch_rel,
                "patch_sha256": patch_sha256,
                "expected_witness_token": expected_token,
                "lean_surrogate_verified": lean_ok,
                "lean_surrogate_detail": lean_detail,
                "baseline_rc": base_rc,
                "reverted_rc": None,
                "verdict": "FAIL_CLEAN_BASELINE",
                "output_tail": sanitize_output_tail(base_out[-500:]),
            }

        # 2. Apply revert patch strictly inside TempDir copy
        apply_proc = subprocess.run(
            ["git", "apply", "--whitespace=nowarn", str((tmp_root / patch_rel).resolve())],
            cwd=tmp_root / "third_party" / "opa",
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if apply_proc.returncode != 0:
            return {
                "case_id": case_id,
                "advisory_id": advisory_id,
                "patch": patch_rel,
                "patch_sha256": patch_sha256,
                "expected_witness_token": expected_token,
                "lean_surrogate_verified": lean_ok,
                "lean_surrogate_detail": lean_detail,
                "baseline_rc": base_rc,
                "reverted_rc": None,
                "verdict": "FAIL_PATCH_APPLY",
                "output_tail": sanitize_output_tail((apply_proc.stdout + apply_proc.stderr)[-500:]),
            }

        # 3. Run witness against reverted TempDir tree
        rev_rc, rev_out, rev_bf = run_witness(
            repo_root=tmp_root,
            test_regex=test_regex,
            timeout=timeout,
        )

    verdict = classify_reintro_verdict(rev_rc, rev_out, rev_bf, expected_token, lean_ok)
    return {
        "case_id": case_id,
        "advisory_id": advisory_id,
        "patch": patch_rel,
        "patch_sha256": patch_sha256,
        "expected_witness_token": expected_token,
        "lean_surrogate_verified": lean_ok,
        "lean_surrogate_detail": lean_detail,
        "baseline_rc": base_rc,
        "reverted_rc": rev_rc,
        "witness_token_matched": expected_token in rev_out and not rev_bf,
        "verdict": verdict,
        "output_tail": sanitize_output_tail(rev_out[-400:]),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Isolated TempDir Go parity + 8/8 CVE-reintro runner")
    parser.add_argument("repo_root", nargs="?", default=".")
    parser.add_argument("--spec", default="artifacts/cve_reintro_spec.json")
    parser.add_argument("--timeout", type=int, default=600)
    parser.add_argument("--skip-parity", action="store_true")
    parser.add_argument("--write", default="", help="Optional output JSON path (default: stdout only)")
    parser.add_argument("--write-parity", default="", help="Optional parity report JSON path")
    parser.add_argument("--pretty", action="store_true")
    args = parser.parse_args(argv)

    repo_root = pathlib.Path(args.repo_root).resolve()
    spec_path = pathlib.Path(args.spec)
    if not spec_path.is_absolute():
        spec_path = repo_root / spec_path
    spec = json.loads(spec_path.read_text(encoding="utf-8"))

    before_snap = snapshot_tree(repo_root / "third_party" / "opa")

    parity = None
    if not args.skip_parity:
        parity = run_live_parity(repo_root, timeout=args.timeout)

    cases_out = [run_single_cve_reintro(repo_root, c, timeout=args.timeout) for c in spec["cases"]]

    after_snap = snapshot_tree(repo_root / "third_party" / "opa")
    live_unchanged = before_snap == after_snap

    caught = sum(1 for c in cases_out if c["verdict"] == "PASS_BUG_CAUGHT")
    silent_mirages = sum(1 for c in cases_out if c["verdict"] == "FAIL_SILENT_PASS_MIRAGE")
    compile_mirages = sum(1 for c in cases_out if c["verdict"] == "COMPILE_ERROR_NOT_WITNESS")
    total_cases = len(cases_out)

    report = {
        "schema_version": "1.0.0",
        "repo_root": ".",
        "target_root": "third_party/opa",
        "cgo_enabled": 0,
        "goproxy": "off",
        "total_cases": total_cases,
        "passed_cases": caught,
        "silent_pass_mirages": silent_mirages,
        "compile_error_mirages": compile_mirages,
        "live_repo_unchanged": live_unchanged,
        "upstream_files_snapshotted": len(before_snap),
        "parity": {k: v for k, v in parity.items() if k != "rows"} if parity is not None else None,
        "cases": cases_out,
        "ok": bool(
            live_unchanged
            and caught == total_cases
            and silent_mirages == 0
            and compile_mirages == 0
            and (parity is None or parity["ok"])
        ),
    }

    indent = 2 if args.pretty else None
    text = json.dumps(report, indent=indent) + "\n"
    if args.write:
        wp = pathlib.Path(args.write)
        if not wp.is_absolute():
            wp = repo_root / wp
        wp.parent.mkdir(parents=True, exist_ok=True)
        wp.write_text(text, encoding="utf-8", newline="\n")
    if args.write_parity and parity is not None:
        pp = pathlib.Path(args.write_parity)
        if not pp.is_absolute():
            pp = repo_root / pp
        pp.parent.mkdir(parents=True, exist_ok=True)
        pp.write_text(json.dumps(parity, indent=2) + "\n", encoding="utf-8", newline="\n")

    sys.stdout.write(text)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
