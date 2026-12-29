#!/usr/bin/env python3
"""Clone-safe end-to-end deterministic verification harness for OpaCodeCert.

Supports:
  - Default read-only verification (`--write ""` writes zero files).
  - `--strict`: verifies Challenge.lean, VerifyAxioms.lean, upstream pin, live audit parity
    against artifacts/live_audit_report.json, disk-receipt parity against
    artifacts/trust_boundary_report.json & comparator.json, and live Pure-Go 160/160 parity.
  - `--require-no-remotes`: opt-in local embargo check (never fails GitHub clones/CI).
  - `--check-sha256`: fail-closed SHA256SUMS.txt verification.
  - Zero volatile elapsed_sec fields in emitted JSON (bit-exact replayable).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.audit_live_opa import audit_live
from scripts.pin_upstream import verify_pin
from scripts.run_go_witness import run_witness
from scripts.trust_audit import audit_boundary, run_self_test

SEMANTIC_NEG_MARKERS = (
    "proved that the proposition",
    "Tactic 'rfl' failed",
    "Tactic `rfl` failed",
    "type mismatch",
    "unsolved goals",
)
FORBIDDEN_NEG_ERRORS = (
    "unknown module prefix",
    "expected token",
    "invalid -D",
    "file not found",
)


def _clean_env() -> dict[str, str]:
    env = os.environ.copy()
    env["CUDA_VISIBLE_DEVICES"] = "-1"
    env["HIPPO_TELEMETRY"] = "0"
    env["CONNECTOME_DISABLE_LEDGER"] = "1"
    env["ELAN_NO_UPDATE"] = "1"
    env["PYTHONUTF8"] = "1"
    env["CGO_ENABLED"] = "0"
    env["GOWORK"] = "off"
    env["GOPROXY"] = "off"
    env["GOTOOLCHAIN"] = "local"
    env["GOMAXPROCS"] = "4"
    env["NO_PROXY"] = "127.0.0.1,localhost"
    return env


def _verify_lean_axioms(lean_file: Path) -> dict[str, Any]:
    proc = subprocess.run(
        ["lake", "env", "lean", "-DwarningAsError=true", "-Dwarn.sorry=true", str(lean_file)],
        cwd=str(REPO_ROOT / "lean"),
        env=_clean_env(),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    ok = proc.returncode == 0
    text = lean_file.read_bytes().replace(b"\r\n", b"\n").decode("utf-8")
    info_lines = [ln.strip() for ln in text.splitlines() if ln.strip().startswith("/-- info:")]
    zero_ax = 0
    propext_only = 0
    disallowed = 0
    for ln in info_lines:
        if "does not depend on any axioms" in ln:
            zero_ax += 1
        elif "depends on axioms: [propext]" in ln:
            propext_only += 1
        else:
            disallowed += 1
    return {
        "file": lean_file.relative_to(REPO_ROOT).as_posix(),
        "returncode": proc.returncode,
        "audited_count": len(info_lines),
        "zero_axiom_count": zero_ax,
        "propext_only_count": propext_only,
        "disallowed_count": disallowed,
        "ok": ok and disallowed == 0 and len(info_lines) > 0,
    }


def _verify_neg_controls() -> dict[str, Any]:
    neg_dir = REPO_ROOT / "lean" / "neg"
    files = sorted(neg_dir.glob("neg_*.lean"))
    cases: list[dict[str, Any]] = []
    for f in files:
        proc = subprocess.run(
            ["lake", "env", "lean", "-DwarningAsError=true", "-Dwarn.sorry=true", str(f)],
            cwd=str(REPO_ROOT / "lean"),
            env=_clean_env(),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
        has_semantic = any(m in combined for m in SEMANTIC_NEG_MARKERS)
        has_forbidden = any(e in combined for e in FORBIDDEN_NEG_ERRORS)
        ok = proc.returncode != 0 and has_semantic and not has_forbidden
        cases.append(
            {
                "file": f.name,
                "returncode": proc.returncode,
                "semantic_refutation": has_semantic,
                "ok": ok,
            }
        )
    return {
        "total": len(cases),
        "passed": sum(1 for c in cases if c["ok"]),
        "ok": len(cases) >= 6 and all(c["ok"] for c in cases),
        "cases": cases,
    }


def _verify_golden_emit_parity() -> dict[str, Any]:
    out = subprocess.check_output(
        [
            "lake",
            "env",
            "lean",
            "-DwarningAsError=true",
            "-Dwarn.sorry=true",
            "--run",
            "EmitGoldenVectors.lean",
            "--stdout",
        ],
        cwd=str(REPO_ROOT / "lean"),
        env=_clean_env(),
    )
    disk = (REPO_ROOT / "artifacts" / "golden_vectors.json").read_bytes()
    has_cr = b"\r" in out or b"\r" in disk
    single_lf = out.endswith(b"\n") and not out.endswith(b"\n\n")
    exact_match = out == disk
    parsed = json.loads(out.decode("utf-8"))
    uniq = len({(v["cve"], json.dumps(v["params"], sort_keys=True)) for v in parsed["vectors"]})
    return {
        "exact_lf_byte_match": exact_match and not has_cr and single_lf,
        "total_vectors": parsed["total_vectors"],
        "unique_payload_count": uniq,
        "accept_vectors": parsed["accept_vectors"],
        "reject_vectors": parsed["reject_vectors"],
        "ok": (
            exact_match
            and not has_cr
            and single_lf
            and parsed["total_vectors"] >= 160
            and uniq == parsed["total_vectors"]
        ),
    }


def _verify_go_harness() -> dict[str, Any]:
    rc, combined, bf = run_witness(REPO_ROOT, test_regex=".", timeout=600)
    passed_tests = len(re.findall(r"--- PASS: Test", combined))
    failed_present = "--- FAIL:" in combined or "FAIL\topa_codecert_harness" in combined
    m = re.search(
        r"PARITY_SUMMARY checked_vectors=(\d+) unique_payloads=(\d+) agreed=(\d+) agreement_rate=([0-9.]+) pearson_r=([0-9.]+) mismatches=(\d+)",
        combined,
    )
    checked = int(m.group(1)) if m else 0
    unique_p = int(m.group(2)) if m else 0
    agreed = int(m.group(3)) if m else 0
    pearson = float(m.group(5)) if m else 0.0
    mismatches = int(m.group(6)) if m else -1
    ok = (
        rc == 0
        and not bf
        and not failed_present
        and passed_tests >= 9
        and checked >= 160
        and unique_p == checked
        and agreed == checked
        and mismatches == 0
        and abs(pearson - 1.0) < 1e-9
    )
    return {
        "returncode": rc,
        "build_fail": bf,
        "tests_passed_total": passed_tests,
        "checked_vectors": checked,
        "unique_payloads": unique_p,
        "agreed_vectors": agreed,
        "pearson_r": pearson,
        "mismatches": mismatches,
        "ok": ok,
    }


def _verify_sha256sums() -> dict[str, Any]:
    sha_path = REPO_ROOT / "SHA256SUMS.txt"
    if not sha_path.is_file():
        return {"ok": False, "error": "SHA256SUMS.txt missing", "verified": 0}
    mismatches: list[str] = []
    verified = 0
    for ln in sha_path.read_bytes().replace(b"\r\n", b"\n").decode("utf-8").splitlines():
        if not ln.strip():
            continue
        parts = ln.split("  ", 1)
        if len(parts) != 2:
            mismatches.append(f"malformed:{ln}")
            continue
        exp, rel = parts[0].strip(), parts[1].strip()
        fp = REPO_ROOT / rel
        if not fp.is_file():
            mismatches.append(f"missing:{rel}")
            continue
        got = hashlib.sha256(fp.read_bytes()).hexdigest()
        if got != exp:
            mismatches.append(f"digest:{rel}")
        else:
            verified += 1
    return {"ok": len(mismatches) == 0 and verified > 0, "verified": verified, "mismatches": mismatches}


def verify_all(strict: bool, require_no_remotes: bool, check_sha256: bool) -> dict[str, Any]:
    errors: list[str] = []

    verify_axioms = _verify_lean_axioms(REPO_ROOT / "lean" / "VerifyAxioms.lean")
    if not verify_axioms["ok"]:
        errors.append("VerifyAxioms.lean failed")

    challenge = _verify_lean_axioms(REPO_ROOT / "lean" / "Challenge.lean")
    if strict and not challenge["ok"]:
        errors.append("Challenge.lean failed")

    neg_controls = _verify_neg_controls()
    if not neg_controls["ok"]:
        errors.append("Lean negative controls failed")

    golden = _verify_golden_emit_parity()
    if not golden["ok"]:
        errors.append("Golden vector emission LF parity failed")

    selftest = run_self_test()
    if not (selftest["ok"] and selftest["checks_passed"] == selftest["checks_total"]):
        errors.append("trust_audit self-test failed")

    tcb = audit_boundary(REPO_ROOT)
    if not tcb["ok"]:
        errors.append("Dual-TCB trust boundary check failed")

    tcb_disk_parity = True
    tcb_art = REPO_ROOT / "artifacts" / "trust_boundary_report.json"
    if strict and tcb_art.is_file():
        disk_tcb = json.loads(tcb_art.read_text(encoding="utf-8"))
        for k in ("tier1_spec_loc", "project_owned_loc", "full_repo_loc"):
            if disk_tcb.get(k) != tcb.get(k):
                tcb_disk_parity = False
                errors.append(f"trust_boundary_report.json drift on {k}")

    comp_parity = True
    comp_root = REPO_ROOT / "comparator.json"
    comp_mirror = REPO_ROOT / "comparator" / "opa.json"
    if strict and comp_root.is_file() and comp_mirror.is_file():
        if comp_root.read_bytes() != comp_mirror.read_bytes():
            comp_parity = False
            errors.append("comparator.json != comparator/opa.json")

    z3_path = REPO_ROOT / "artifacts" / "opa_z3_receipts.json"
    z3_ok = False
    if z3_path.is_file():
        z3_doc = json.loads(z3_path.read_text(encoding="utf-8"))
        z3_ok = bool(
            z3_doc.get("ok")
            and z3_doc.get("proved_unsat_count") == 10
            and z3_doc.get("ast_implies_count") == 0
            and z3_doc.get("ablation_rate") == 1.0
        )
    if not z3_ok:
        errors.append("Z3 10-law pre-lock receipt invalid or missing")

    upstream_present = (REPO_ROOT / "third_party" / "opa").is_dir()
    pin_ok = True
    live_audit: dict[str, Any] = {"skipped": True}
    live_disk_parity = True
    go_res: dict[str, Any] = {"skipped": True}

    if upstream_present:
        pin_ok, _pin_rep = verify_pin(REPO_ROOT)
        if not pin_ok:
            errors.append("upstream pin verification failed")
        live_audit = audit_live(REPO_ROOT)
        if not live_audit.get("ok"):
            errors.append("live OPA security audit failed")
        disk_audit_path = REPO_ROOT / "artifacts" / "live_audit_report.json"
        if strict and disk_audit_path.is_file():
            disk_audit = json.loads(disk_audit_path.read_text(encoding="utf-8"))
            if live_audit.get("per_file") != disk_audit.get("per_file"):
                live_disk_parity = False
                errors.append("live_audit_report.json per_file drift")
        go_res = _verify_go_harness()
        if not go_res.get("ok"):
            errors.append("live Pure-Go parity/witness harness failed")
    elif strict:
        pin_ok = False
        errors.append("third_party/opa missing under --strict")

    remotes_ok = True
    if require_no_remotes and (REPO_ROOT / ".git").exists():
        rem = subprocess.check_output(["git", "-C", str(REPO_ROOT), "remote"], text=True).strip()
        if rem:
            remotes_ok = False
            errors.append(f"git remotes present under --require-no-remotes: {rem}")

    sha_res: dict[str, Any] = {"skipped": True}
    if check_sha256:
        sha_res = _verify_sha256sums()
        if not sha_res["ok"]:
            errors.append("SHA256SUMS.txt verification failed")

    return {
        "schema_version": "opa-verify-all-v1",
        "strict": strict,
        "upstream_present": upstream_present,
        "upstream_pin_ok": pin_ok,
        "z3_prelock_ok": z3_ok,
        "verify_axioms": verify_axioms,
        "challenge": challenge,
        "neg_controls": neg_controls,
        "golden_vectors": golden,
        "trust_audit_self_test": {
            "checks_total": selftest["checks_total"],
            "checks_passed": selftest["checks_passed"],
            "ok": selftest["ok"],
        },
        "dual_tcb": {
            "tier1_spec_loc": tcb["tier1_spec_loc"],
            "project_owned_loc": tcb["project_owned_loc"],
            "full_repo_loc": tcb["full_repo_loc"],
            "tier1_owned_pct": tcb["strata_4_project_owned"]["tier1_owned_pct"],
            "ok": tcb["ok"],
            "disk_receipt_parity": tcb_disk_parity,
        },
        "comparator_parity": comp_parity,
        "live_audit": {
            "ok": live_audit.get("ok"),
            "auto_embargo_latched": live_audit.get("auto_embargo_latched"),
            "unpatched_defects_found": live_audit.get("unpatched_defects_found"),
            "checks_passed": live_audit.get("checks_passed"),
            "checks_total": live_audit.get("checks_total"),
            "disk_per_file_parity": live_disk_parity,
        }
        if not live_audit.get("skipped")
        else live_audit,
        "go_harness": go_res,
        "remotes_ok": remotes_ok,
        "sha256sums": sha_res,
        "errors": errors,
        "ok": len(errors) == 0,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="OpaCodeCert deterministic end-to-end verifier")
    parser.add_argument("--strict", action="store_true", help="Require Challenge, pin, live audit, and disk parity")
    parser.add_argument("--require-no-remotes", action="store_true", help="Fail if git remotes are configured")
    parser.add_argument("--check-sha256", action="store_true", help="Fail-closed SHA256SUMS.txt verification")
    parser.add_argument("--write", default="", help="Optional output JSON path (default read-only)")
    args = parser.parse_args(argv)

    report = verify_all(args.strict, args.require_no_remotes, args.check_sha256)
    payload = json.dumps(report, indent=2) + "\n"
    if args.write:
        out = Path(args.write)
        if not out.is_absolute():
            out = REPO_ROOT / out
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(payload, encoding="utf-8", newline="\n")
    sys.stdout.write(payload)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
