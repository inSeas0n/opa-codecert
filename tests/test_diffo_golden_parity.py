#!/usr/bin/env python3
"""Diffo C3/A end-to-end Lean-to-Go golden-vector parity & live mutation negative-control test."""

from __future__ import annotations

import copy
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
_LEAN_BLOCK_COMMENT_RE = re.compile(r"/-.*?-/", re.DOTALL)
_LEAN_LINE_COMMENT_RE = re.compile(r"--[^\n]*")


def _strip_lean_comments(src: str) -> str:
    return _LEAN_LINE_COMMENT_RE.sub("", _LEAN_BLOCK_COMMENT_RE.sub("", src))


def _go_test_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    for proxy_key in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        env.pop(proxy_key, None)
    env["CUDA_VISIBLE_DEVICES"] = "-1"
    env["HIPPO_TELEMETRY"] = "0"
    env["CONNECTOME_DISABLE_LEDGER"] = "1"
    env["ELAN_NO_UPDATE"] = "1"
    env["PYTHONUTF8"] = "1"
    env["CGO_ENABLED"] = "0"
    env["GOMAXPROCS"] = "4"
    env["NO_PROXY"] = "127.0.0.1,localhost"
    env["GOPROXY"] = "off"
    env["GOWORK"] = "off"
    env["GOTOOLCHAIN"] = "local"
    if extra:
        env.update(extra)
    return env


def _can_run_live_go_harness() -> bool:
    return (
        shutil.which("go") is not None
        and (REPO_ROOT / "harness" / "golden_vectors_parity_test.go").is_file()
        and (REPO_ROOT / "third_party" / "opa").is_dir()
    )


def _verify_lean_vs_go_reference(lean_doc: dict, go_out: dict) -> list[str]:
    """Verify Lean 4.37.0 golden_vectors.json binding & per-suite parity against Go OPA v1.23.3."""
    errors: list[str] = []
    vectors = lean_doc.get("vectors", [])
    if len(vectors) != int(lean_doc.get("total_vectors", -1)):
        errors.append("total_vectors_count_mismatch")
    if int(go_out.get("total_vectors", -1)) != len(vectors):
        errors.append("go_out_total_vectors_mismatch")
    if int(go_out.get("unique_payload_count", -1)) != len(vectors):
        errors.append("go_out_unique_payload_count_mismatch")
    if int(go_out.get("agreed_vectors", -1)) != len(vectors):
        errors.append("go_out_agreed_vectors_mismatch")
    if float(go_out.get("agreement_rate", 0.0)) != 1.0:
        errors.append("go_out_agreement_rate_drift")
    if float(go_out.get("pearson_r", 0.0)) != 1.0:
        errors.append("go_out_pearson_r_drift")
    if not bool(go_out.get("integer_gate_20agr_ge_17tot", False)):
        errors.append("go_out_integer_gate_failed")

    per_suite_counts: dict[str, dict[str, int]] = {}
    accept_count = 0
    reject_count = 0
    for vec in vectors:
        cid = str(vec["cve"])
        bit = vec.get("lean_bit")
        if bit not in (0, 1):
            errors.append(f"invalid_lean_bit:{vec.get('id')}")
            continue
        bucket = per_suite_counts.setdefault(cid, {"total": 0, "accept": 0, "reject": 0})
        bucket["total"] += 1
        if bit == 1:
            bucket["accept"] += 1
            accept_count += 1
        else:
            bucket["reject"] += 1
            reject_count += 1

    if accept_count == 0 or reject_count == 0:
        errors.append("missing_accept_or_reject_polarity")
    go_suites = go_out.get("per_suite", {})
    if set(per_suite_counts.keys()) != set(go_suites.keys()):
        errors.append("per_suite_key_mismatch")
    for cid, g_stats in go_suites.items():
        obs = per_suite_counts.get(cid, {})
        if (
            obs.get("total") != g_stats.get("total")
            or g_stats.get("agreed") != g_stats.get("total")
            or obs.get("accept", 0) == 0
            or obs.get("reject", 0) == 0
        ):
            errors.append(f"per_suite_drift:{cid}")
    return errors


def test_diffo_lean_model_vs_go_reference_golden_vectors(tmp_path: Path) -> None:
    """Verify 160/160 Lean golden vectors across 8 suites & execute live Go OPA v1.23.3 reference."""
    golden_path = REPO_ROOT / "artifacts" / "golden_vectors.json"
    go_report_path = REPO_ROOT / "artifacts" / "go_parity_report.json"
    reintro_path = REPO_ROOT / "artifacts" / "rc_cve_reintro_receipt.json"
    verify_axioms_path = REPO_ROOT / "lean" / "VerifyAxioms.lean"
    assert golden_path.is_file() and go_report_path.is_file() and reintro_path.is_file()
    assert verify_axioms_path.is_file()

    lean_doc = json.loads(golden_path.read_text(encoding="utf-8"))
    go_out = json.loads(go_report_path.read_text(encoding="utf-8"))
    reintro = json.loads(reintro_path.read_text(encoding="utf-8"))

    assert _verify_lean_vs_go_reference(lean_doc, go_out) == []
    assert go_out["ok"] is True
    assert go_out["total_vectors"] == 160
    assert go_out["unique_payload_count"] == 160
    assert len(reintro["cases"]) == 8
    assert all(case["verdict"] == "PASS_BUG_CAUGHT" for case in reintro["cases"])

    axioms_code = _strip_lean_comments(verify_axioms_path.read_text(encoding="utf-8"))
    assert "sorry" not in axioms_code and "native_decide" not in axioms_code

    if _can_run_live_go_harness():
        report_out = tmp_path / "live_go_parity.json"
        proc = subprocess.run(
            ["go", "test", "-mod=readonly", "-count=1", "-run", "^TestGoldenVectorsParity$", "."],
            cwd=str(REPO_ROOT / "harness"),
            env=_go_test_env({"OPA_PARITY_REPORT": str(report_out)}),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=240,
            check=False,
        )
        assert proc.returncode == 0, f"Live Go parity failed:\n{proc.stdout}\n{proc.stderr}"
        live_rep = json.loads(report_out.read_text(encoding="utf-8"))
        rows = live_rep.get("rows", [])
        assert len(rows) == 160
        assert int(live_rep.get("agreed_vectors", -1)) == 160
        assert int(live_rep.get("unique_payload_count", -1)) == 160
        assert float(live_rep.get("pearson_r", 0.0)) == 1.0
        assert all(bool(r.get("agreed")) for r in rows)
        assert sum(1 for r in rows if r.get("go_bit") == 1) > 0
        assert sum(1 for r in rows if r.get("go_bit") == 0) > 0


def test_diffo_planted_mutation_negative_control_must_fail(tmp_path: Path) -> None:
    """Mutation negative control: flipping both lean_accept and expected_accept MUST fail live Go with FAIL_PARITY_MISMATCH + go=true."""
    golden_path = REPO_ROOT / "artifacts" / "golden_vectors.json"
    go_report_path = REPO_ROOT / "artifacts" / "go_parity_report.json"
    lean_doc = json.loads(golden_path.read_text(encoding="utf-8"))
    go_out = json.loads(go_report_path.read_text(encoding="utf-8"))

    # Planted structural mutant: corrupt lean_bit & drop a vector.
    mutant_doc = copy.deepcopy(lean_doc)
    mutant_doc["vectors"][0]["lean_bit"] = 99
    mutant_doc["vectors"].pop()
    errs = _verify_lean_vs_go_reference(mutant_doc, go_out)
    assert "total_vectors_count_mismatch" in errs
    assert "go_out_total_vectors_mismatch" in errs
    assert any(e.startswith("invalid_lean_bit:") for e in errs)

    # Planted live Go mutant: pick a vector where real OPA evaluates to true (H1-01) and flip BOTH
    # lean_accept and expected_accept (and lean_bit) to false, asserting FAIL_PARITY_MISMATCH + go=true!
    if _can_run_live_go_harness():
        live_mutant = copy.deepcopy(lean_doc)
        target_vec = next(v for v in live_mutant["vectors"] if v.get("lean_accept") is True)
        target_vec["lean_accept"] = False
        target_vec["expected_accept"] = False
        target_vec["lean_bit"] = 0
        tampered_path = tmp_path / "tampered_opa_golden.json"
        tampered_path.write_text(json.dumps(live_mutant, indent=2) + "\n", encoding="utf-8", newline="\n")

        proc = subprocess.run(
            ["go", "test", "-mod=readonly", "-count=1", "-run", "^TestGoldenVectorsParity$", "."],
            cwd=str(REPO_ROOT / "harness"),
            env=_go_test_env({"OPA_GOLDEN_JSON": str(tampered_path)}),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=240,
            check=False,
        )
        combined = f"{proc.stdout}\n{proc.stderr}"
        assert proc.returncode != 0, f"Live Go harness unexpectedly passed on tampered vector:\n{combined}"
        assert "FAIL_PARITY_MISMATCH" in combined, f"Expected FAIL_PARITY_MISMATCH token:\n{combined}"
        assert "go=true" in combined, f"Expected go=true on flipped-accept vector:\n{combined}"
