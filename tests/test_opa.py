#!/usr/bin/env python3
"""Comprehensive offline verification & fail-closed regression test suite for OpaCodeCert."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.audit_live_opa import audit_live
from scripts.build_comparator import compute_comparator_hash
from scripts.pin_upstream import verify_pin
from scripts.trust_audit import audit_boundary, run_self_test
from scripts.verify_opa_laws import canonical_receipt_sha256, verify_all_laws

ALLOWED_PUBLIC_CODECERT_SLUGS = {
    "opa-codecert",
    "libcrux-codecert",
    "wasmtime-codecert",
    "caddy-codecert",
    "etcd-codecert",
    "catsim-codecert",
}

HOST_LEAK_RE = re.compile(
    r"(?:[A-Za-z]:[/\\]+(?:Users|Antigravity)|AppData[/\\]+Local[/\\]+Temp)"
)
GHSA_RE = re.compile(r"^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$")


def test_upstream_pin_lf_canonical() -> None:
    pin_path = REPO_ROOT / "artifacts" / "upstream_pin.json"
    assert pin_path.is_file()
    pin = json.loads(pin_path.read_text(encoding="utf-8"))
    assert pin["upstream_tag"] == "v1.23.3"
    assert pin["upstream_commit"] == "709b0ad609bf523d997db014361069a2e2ba56c2"
    assert pin["license"] == "Apache-2.0"
    assert len(pin["file_sha256"]) == 15
    for dig in pin["file_sha256"].values():
        assert len(dig) == 64 and all(c in "0123456789abcdef" for c in dig)
    if (REPO_ROOT / "third_party" / "opa").is_dir():
        ok, rep = verify_pin(REPO_ROOT)
        assert ok, f"Upstream pin mismatch: {rep}"


def test_z3_ten_law_prelock_deterministic() -> None:
    receipt_path = REPO_ROOT / "artifacts" / "opa_z3_receipts.json"
    assert receipt_path.is_file()
    disk = json.loads(receipt_path.read_text(encoding="utf-8"))
    assert canonical_receipt_sha256(disk) == disk["receipt_sha256"]

    live = verify_all_laws()
    live_replay = verify_all_laws()
    assert live["ok"] is True
    assert live["ast_implies_count"] == 0
    assert live["total_laws"] == 10
    assert live["proved_unsat_count"] == 10
    assert live["anti_vacuity_sat_count"] == 10
    assert live["ablation_rate"] == 1.0
    assert live["receipt_sha256"] == live_replay["receipt_sha256"]
    assert live["laws"] == disk["laws"]
    assert canonical_receipt_sha256(live, z3_version=disk["z3_version"]) == disk["receipt_sha256"]
    if live["z3_version"] == disk["z3_version"]:
        assert live["receipt_sha256"] == disk["receipt_sha256"]


def test_z3_semantic_digest_normalizes_version_and_catches_tampering() -> None:
    disk = json.loads((REPO_ROOT / "artifacts" / "opa_z3_receipts.json").read_text(encoding="utf-8"))
    bumped = json.loads(json.dumps(disk))
    bumped["z3_version"] = "5.5.0"
    assert canonical_receipt_sha256(bumped, z3_version=disk["z3_version"]) == disk["receipt_sha256"]
    assert canonical_receipt_sha256(bumped) != disk["receipt_sha256"]

    tampered = json.loads(json.dumps(disk))
    tampered["laws"][0]["verdict"] = "FAILED_SAT"
    assert canonical_receipt_sha256(tampered, z3_version=disk["z3_version"]) != disk["receipt_sha256"]


def test_trust_audit_self_test_and_dual_tcb() -> None:
    st = run_self_test()
    assert st["ok"] is True, f"trust_audit self-test failed: {st}"
    assert st["checks_passed"] == st["checks_total"] >= 14

    live_tcb = audit_boundary(REPO_ROOT)
    assert live_tcb["ok"] is True, f"Dual-TCB audit failed: {live_tcb['violations']}"
    assert live_tcb["tier1_gate_pass"] is True
    assert live_tcb["strata_4_project_owned"]["tier1_owned_pct"] <= 5.0
    assert live_tcb["strata_4_project_owned"]["partition_sum_exact"] is True

    disk_tcb = json.loads((REPO_ROOT / "artifacts" / "trust_boundary_report.json").read_text(encoding="utf-8"))
    assert live_tcb["tier1_spec_loc"] == disk_tcb["tier1_spec_loc"]
    assert live_tcb["project_owned_loc"] == disk_tcb["project_owned_loc"]
    assert live_tcb["full_repo_loc"] == disk_tcb["full_repo_loc"]


def test_lean_axioms_zero_choice_and_lowercase_neg_controls() -> None:
    va_txt = (REPO_ROOT / "lean" / "VerifyAxioms.lean").read_text(encoding="utf-8")
    ch_txt = (REPO_ROOT / "lean" / "Challenge.lean").read_text(encoding="utf-8")

    va_info = [ln.strip() for ln in va_txt.splitlines() if ln.strip().startswith("/-- info:")]
    ch_info = [ln.strip() for ln in ch_txt.splitlines() if ln.strip().startswith("/-- info:")]
    assert len(va_info) == 66
    assert len(ch_info) == 37
    for ln in va_info + ch_info:
        assert "Classical.choice" not in ln
        assert "Quot.sound" not in ln
        assert "sorryAx" not in ln
        assert "native_decide" not in ln
        assert "does not depend on any axioms" in ln or "depends on axioms: [propext]" in ln

    neg_dir = REPO_ROOT / "lean" / "neg"
    neg_names = sorted(p.name for p in neg_dir.iterdir() if p.suffix == ".lean")
    assert len(neg_names) == 6
    assert [n for n in neg_names if n.startswith("Neg")] == []
    assert all(n.startswith("neg_") for n in neg_names)


def test_comparator_hash_mirror_and_formalization_yaml() -> None:
    comp_root = REPO_ROOT / "comparator.json"
    comp_mirror = REPO_ROOT / "comparator" / "opa.json"
    assert comp_root.read_bytes() == comp_mirror.read_bytes()

    comp = json.loads(comp_root.read_text(encoding="utf-8"))
    assert comp["comparator_hash"] == compute_comparator_hash(REPO_ROOT)
    assert comp["solution_module"] == "OpaCodeCert"
    assert len(comp["theorem_names"]) == 37

    form_txt = (REPO_ROOT / "formalization.yaml").read_text(encoding="utf-8")
    assert 'version: "v0.4"' in form_txt and "sorry_count: 0" in form_txt
    assert "golden_vectors: 160" in form_txt and "lean_neg_files: 6" in form_txt
    decls = re.findall(r'declaration:\s*"([^"]+)"', form_txt)
    files = re.findall(r'(?m)^\s+file:\s*"([^"]+)"', form_txt)
    assert len(decls) >= 9 and len(decls) == len(files)
    for decl, frel in zip(decls, files, strict=True):
        assert decl in comp["theorem_names"]
        assert (REPO_ROOT / frel).is_file()


def test_live_audit_and_esc03_unmocked_embargo_wall() -> None:
    disk_audit = json.loads((REPO_ROOT / "artifacts" / "live_audit_report.json").read_text(encoding="utf-8"))
    assert disk_audit["ok"] is True
    assert disk_audit["status"] == "CLEAR_PUBLIC_PATCHED_UPSTREAM"
    assert disk_audit["auto_embargo_latched"] is False
    assert disk_audit["unpatched_defects_found"] == 0

    if (REPO_ROOT / "third_party" / "opa").is_dir():
        live = audit_live(REPO_ROOT)
        assert live["ok"] is True
        assert live["per_file"] == disk_audit["per_file"]

    # Unmocked ESC-03 Test 1: missing upstream checkout MUST fail closed
    with tempfile.TemporaryDirectory(prefix="opa_esc03_missing_") as td:
        tmp = Path(td)
        rep_missing = audit_live(tmp)
        assert rep_missing["ok"] is False
        assert rep_missing["auto_embargo_latched"] is True
        assert rep_missing["upstream_checkout_present"] is False
        assert rep_missing["unpatched_defects_found"] > 0

    # Unmocked ESC-03 Test 2: unpatched surface file MUST latch auto_embargo_latched=True
    with tempfile.TemporaryDirectory(prefix="opa_esc03_unpatched_") as td:
        tmp = Path(td)
        (tmp / "third_party" / "opa" / "v1" / "ast").mkdir(parents=True)
        (tmp / "artifacts").mkdir(parents=True)
        (tmp / "artifacts" / "upstream_pin.json").write_text("{}\n", encoding="utf-8", newline="\n")
        (tmp / "third_party" / "opa" / "v1" / "ast" / "term.go").write_text(
            "package ast\n// unpatched stub\nfunc (obj *object) insert() { obj.elems[hash] = curr }\n",
            encoding="utf-8",
            newline="\n",
        )
        rep_unpatched = audit_live(tmp)
        assert rep_unpatched["ok"] is False
        assert rep_unpatched["auto_embargo_latched"] is True
        assert rep_unpatched["unpatched_defects_found"] > 0

        # Unmocked ESC-03 Test 3: direct CLI subprocess with PYTHONPATH stripped MUST exit rc=2 & emit 0 rows
        hf_out = tmp / "embargo_hf.json"
        clean_env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        clean_env["PYTHONUTF8"] = "1"
        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(REPO_ROOT / "scripts" / "emit_exports.py"),
                str(tmp),
                "--write-hf",
                str(hf_out),
            ],
            env=clean_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 2, f"Expected rc=2 on latched embargo, got {proc.returncode}: {proc.stdout}\n{proc.stderr}"
        emb_doc = json.loads(hf_out.read_text(encoding="utf-8"))
        assert emb_doc["row_count"] == 0
        assert emb_doc["rows"] == []
        assert emb_doc["auto_embargo_latched"] is True
        assert emb_doc["embargo_status"] == "embargo_unpatched_or_missing"


def test_hf_export_harbor_seeds_and_studio_counterexamples() -> None:
    hf = json.loads((REPO_ROOT / "artifacts" / "hf_bug_injection_export.json").read_text(encoding="utf-8"))
    seeds = json.loads((REPO_ROOT / "artifacts" / "codecert_bench_seeds.json").read_text(encoding="utf-8"))
    studio = json.loads(
        (REPO_ROOT / "artifacts" / "verified_counterexamples_for_studio.json").read_text(encoding="utf-8")
    )

    assert hf["row_count"] == 8 and len(hf["rows"]) == 8
    assert hf["embargo_status"] == "clear_public_patched_upstream"
    core_ghsas: set[str] = set()
    for row in hf["rows"]:
        assert row["language"] == "go"
        assert row["cve_reintro_status"] == "PASS_BUG_CAUGHT"
        patch_bytes = (REPO_ROOT / row["patch"]).read_bytes().replace(b"\r\n", b"\n")
        file_sha = hashlib.sha256(patch_bytes).hexdigest()
        diff_sha = hashlib.sha256(row["patch_diff"].encode("utf-8")).hexdigest()
        assert row["patch_sha256"] == file_sha == diff_sha
        if row["ghsa_id"] is not None:
            assert GHSA_RE.match(row["ghsa_id"])
            core_ghsas.add(row["ghsa_id"])

    assert seeds["total_seeds"] == 4 and seeds["core_overlap_count"] == 0
    for s in seeds["seeds"]:
        assert s["ghsa_id"] is None or (GHSA_RE.match(s["ghsa_id"]) and s["ghsa_id"] not in core_ghsas)

    assert studio["sanitized"] is True
    assert studio["counterexample_count"] >= 3
    ce_ids = {ce["case_id"] for ce in studio["counterexamples"]}
    assert {"H1", "H2", "H4"}.issubset(ce_ids)
    va_txt = (REPO_ROOT / "lean" / "VerifyAxioms.lean").read_text(encoding="utf-8")
    for ce in studio["counterexamples"]:
        assert ce["lean_disproof_theorem"] in va_txt
        assert ce["lean_soundness_theorem"] in va_txt


def test_docs_report_theorems_and_zero_host_leaks() -> None:
    report_txt = (REPO_ROOT / "docs" / "REPORT.md").read_text(encoding="utf-8")
    va_txt = (REPO_ROOT / "lean" / "VerifyAxioms.lean").read_text(encoding="utf-8")
    for m in re.finditer(r"`(OpaCodeCert\.[A-Za-z0-9_.']+)`", report_txt):
        ident = m.group(1)
        leaf = ident.rsplit(".", 1)[-1]
        if leaf != "lean" and not leaf[0].isupper():
            assert ident in va_txt, f"Unverified theorem reference in docs/REPORT.md: {ident}"

    # Verify negative control for HOST_LEAK_RE catches JSON-escaped Windows paths
    sample_leak = json.dumps({"repo_root": "C:" + "\\" + "Antigravity" + "\\" + "opa-codecert"})
    assert HOST_LEAK_RE.search(sample_leak) is not None

    # Scan tracked files (or non-ignored workspace text files) for host path leaks & CRLF
    ls = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "ls-files"],
        capture_output=True,
        text=True,
        check=False,
    )
    tracked = [ln.strip() for ln in ls.stdout.splitlines() if ln.strip()]
    for rel in tracked:
        fp = REPO_ROOT / rel
        if not fp.is_file():
            continue
        raw = fp.read_bytes()
        assert b"\r" not in raw, f"CR byte found in tracked file: {rel}"
        if rel == "tests/test_opa.py":
            continue
        txt = raw.decode("utf-8", errors="ignore")
        assert HOST_LEAK_RE.search(txt) is None, f"Host path leak in {rel}"
        for slug_m in re.finditer(r"\b([a-z0-9_-]+-codecert)\b", txt):
            slug = slug_m.group(1)
            assert slug in ALLOWED_PUBLIC_CODECERT_SLUGS, f"Unexpected codecert slug {slug} in {rel}"


def test_verify_all_report_zero_volatile_elapsed_sec() -> None:
    va_rep = REPO_ROOT / "artifacts" / "verify_all_report.json"
    if va_rep.is_file():
        txt = va_rep.read_text(encoding="utf-8")
        assert "elapsed_sec" not in txt
        doc = json.loads(txt)
        assert doc["ok"] is True
