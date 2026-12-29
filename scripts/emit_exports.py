#!/usr/bin/env python3
"""Emit canonical HF bug-injection export (8 rows), isolated Harbor 1.3 seeds (S1-S4),
and Cross-Track Studio counterexamples (artifacts/verified_counterexamples_for_studio.json).

Fail-closed ESC-03 embargo wall: invokes scripts.audit_live_opa.audit_live(repo) LIVE.
If auto_embargo_latched or unpatched_defects_found > 0 or upstream missing or ok is False,
writes a 0-row embargo receipt and exits with rc = 2.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import sys
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.audit_live_opa import audit_live

UPSTREAM_REPO = "https://github.com/open-policy-agent/opa"
UPSTREAM_TAG = "v1.23.3"
UPSTREAM_COMMIT = "709b0ad609bf523d997db014361069a2e2ba56c2"

BUG_METADATA: dict[str, dict[str, Any]] = {
    "H1": {"severity": "CRITICAL", "cvss": None, "patched_version": "1.23.2", "companion_commit": None},
    "H2": {"severity": "HIGH", "cvss": None, "patched_version": "1.23.3", "companion_commit": "ca941005dfee0000000000000000000000000000"},
    "H3": {"severity": "HIGH", "cvss": None, "patched_version": "1.23.3", "companion_commit": None},
    "H4": {"severity": "HIGH", "cvss": None, "patched_version": "1.23.3", "companion_commit": None},
    "H5": {"severity": "MEDIUM", "cvss": None, "patched_version": "1.23.3", "companion_commit": None},
    "H6": {"severity": "MEDIUM", "cvss": None, "patched_version": "1.23.3", "companion_commit": None},
    "H7": {"severity": "MEDIUM", "cvss": None, "patched_version": "1.23.3", "companion_commit": "d37b26e4044f3c5cb752765369cf58f17e16c953"},
    "M1": {"severity": "MUTANT", "cvss": None, "patched_version": "1.23.3", "companion_commit": None},
}

HARBOR_SEEDS_SPEC: list[dict[str, Any]] = [
    {
        "seed_id": "seed-go-r1-opa-wasm-json-is-valid-free",
        "short_id": "S1",
        "advisory_id": "GHSA-7f3v-xhx9-r8wj",
        "ghsa_id": "GHSA-7f3v-xhx9-r8wj",
        "severity": "HIGH",
        "cvss": None,
        "patched_version": "1.23.3",
        "language": "go",
        "domain": "go_policy_engine",
        "harbor_schema_version": "1.3",
        "target_files": ["wasm/src/encoding.c"],
        "target_symbols": ["opa_value_free", "opa_json_parse"],
        "summary": "Compiled Wasm json.is_valid leaked/corrupted heap without freeing parse result via opa_value_free.",
    },
    {
        "seed_id": "seed-go-r2-opa-decimal-trailing-zeros-cmp",
        "short_id": "S2",
        "advisory_id": "GHSA-pf4h-74fx-87r6",
        "ghsa_id": "GHSA-pf4h-74fx-87r6",
        "severity": "HIGH",
        "cvss": None,
        "patched_version": "1.20.1",
        "language": "go",
        "domain": "go_policy_engine",
        "harbor_schema_version": "1.3",
        "target_files": ["v1/ast/term.go"],
        "target_symbols": ["type Number", "Compare", "Hash"],
        "summary": "Decimal numbers with trailing zeros compared inconsistently in ast.Number ordering and hashing.",
    },
    {
        "seed_id": "seed-go-r3-opa-unsigned-bundle-missing-keyid",
        "short_id": "S3",
        "advisory_id": "GHSA-g2pf-6v5v-qcc8",
        "ghsa_id": "GHSA-g2pf-6v5v-qcc8",
        "severity": "HIGH",
        "cvss": None,
        "patched_version": "1.21.3",
        "language": "go",
        "domain": "go_policy_engine",
        "harbor_schema_version": "1.3",
        "target_files": ["v1/bundle/verify.go"],
        "target_symbols": ["VerifyBundleSignature", "VerificationConfig"],
        "summary": "Unsigned bundles were accepted when signature verification was configured without an explicit keyid.",
    },
    {
        "seed_id": "seed-go-r4-opa-data-api-path-injection",
        "short_id": "S4",
        "advisory_id": "CVE-2025-46569",
        "ghsa_id": "GHSA-6m8w-jc87-6cr7",
        "severity": "HIGH",
        "cvss": None,
        "patched_version": "1.4.0",
        "language": "go",
        "domain": "go_policy_engine",
        "harbor_schema_version": "1.3",
        "target_files": ["v1/server/server.go"],
        "target_symbols": ["stringPathToDataRef", "v1DataGet"],
        "summary": "OPA server Data API HTTP path injection of Rego via unescaped URL segments in stringPathToDataRef.",
    },
]


def build_studio_counterexamples(spec: dict[str, Any]) -> dict[str, Any]:
    """Build sanitized, machine-checked counterexamples for Track 3 CatsimCodeCert Lab 1 ingestion."""
    by_id = {c["case_id"]: c for c in spec["cases"]}
    entries = [
        {
            "counterexample_id": "OPA-CE-H1",
            "case_id": "H1",
            "ghsa_id": "GHSA-3286-9922-cjp3",
            "severity": "CRITICAL",
            "title": "In-Place Mutation of Interned Empty Set Leaks Across Unrelated Policies",
            "lean_disproof_theorem": by_id["H1"]["lean_disproof_theorem"],
            "lean_soundness_theorem": "OpaCodeCert.Proofs.h1_reduceFixed_isolates_shared_and_bob",
            "witness_token": by_id["H1"]["expected_witness_token"],
            "policy_snippet": (
                'package app\nimport rego.v1\n'
                'm[u] := ({"x"} & {"y"}) if some u in data.users\n'
                'm.alice contains "admin" if input.feature == "x"\n'
                '---\npackage gate\nimport rego.v1\n'
                'default decision := "allow"\n'
                'decision := "deny" if "admin" in ({"a"} & {"b"})'
            ),
            "concrete_input": {
                "data": {"users": ["alice", "bob"]},
                "step1_query": "data.gate.decision",
                "step2_query": "data.app.m",
                "step2_input": {"feature": "x"},
                "step3_query": "data.gate.decision",
            },
            "buggy_outcome": {
                "step1_gate_decision": "allow",
                "step2_app_m": {"alice": ["admin"], "bob": ["admin"]},
                "step3_gate_decision": "deny",
                "violation": "Shared process-wide internedEmptySet mutated in-place; bob gained admin and unrelated gate policy permanently flipped to deny.",
            },
            "fixed_outcome": {
                "step1_gate_decision": "allow",
                "step2_app_m": {"alice": ["admin"], "bob": []},
                "step3_gate_decision": "allow",
                "invariant": "evalVirtualPartial.reduce copies unowned set leaves and set.Add panics if internedEmptySet is mutated.",
            },
            "category_theory_hook": "Naturality / monoidal tensor isolation: tenant evaluation endofunctor must not mutate shared initial object empty_set in the global process store.",
        },
        {
            "counterexample_id": "OPA-CE-H2",
            "case_id": "H2",
            "ghsa_id": "GHSA-9fg8-2894-vcxm",
            "severity": "HIGH",
            "title": "Partial Evaluation -O=2 Drops Authored Definedness Check for Negation-Only Binding",
            "lean_disproof_theorem": by_id["H2"]["lean_disproof_theorem"],
            "lean_soundness_theorem": "OpaCodeCert.Proofs.h2_optimizedEvalFixed_satisfies_spec",
            "witness_token": by_id["H2"]["expected_witness_token"],
            "policy_snippet": (
                'package policy\nimport rego.v1\n'
                'default allow := false\n'
                'allow if {\n'
                '    role := input.user.role\n'
                '    not role == "banned"\n'
                '}'
            ),
            "concrete_input": {
                "optimization_level": 2,
                "entrypoint": "policy/allow",
                "input": {},
            },
            "buggy_outcome": {
                "unoptimized_allow": False,
                "optimized_O2_allow": True,
                "violation": "Copy propagation eliminated role := input.user.role without emitting _ = input.user.role; missing input.user.role failed open to allow=true.",
            },
            "fixed_outcome": {
                "unoptimized_allow": False,
                "optimized_O2_allow": False,
                "invariant": "CopyPropagator.Apply emits wildcard presence assertion _ = input.user.role when a bound value is used only under negation.",
            },
            "category_theory_hook": "Partial-evaluation functor preservation: compiler optimization F: Policy -> Policy must preserve semantic evaluation [[F(P)]] = [[P]] on partial/undefined inputs.",
        },
        {
            "counterexample_id": "OPA-CE-H4",
            "case_id": "H4",
            "ghsa_id": "GHSA-vr2q-gvqr-8546",
            "severity": "HIGH",
            "title": "Policy API Takeover of Authorization Policy via system.authz Package Upload",
            "lean_disproof_theorem": by_id["H4"]["lean_disproof_theorem"],
            "lean_soundness_theorem": "OpaCodeCert.Proofs.h4_policyApiAllowFixed_satisfies_spec",
            "witness_token": by_id["H4"]["expected_witness_token"],
            "policy_snippet": "package system.authz\nimport rego.v1\nallow := true",
            "concrete_input": {
                "http_method": "PUT",
                "http_path": "/v1/policies/app/takeover",
                "server_config": "default (server.apis.policy.protected_packages = [\"system\"])",
                "uploaded_package": "system.authz",
            },
            "buggy_outcome": {
                "http_status": 200,
                "system_authz_overwritten": True,
                "violation": "Policy API accepted package system.authz under an arbitrary policy ID, allowing privilege escalation over OPA's own control plane.",
            },
            "fixed_outcome": {
                "http_status": 400,
                "system_authz_overwritten": False,
                "invariant": "Default longest-prefix matcher protects system and all system.* subpackages (tie goes to protected) with HTTP 400 rejection.",
            },
            "category_theory_hook": "Subobject/authority boundary classifier: longest-prefix poset lattice over package paths enforces non-escalation into protected system.* namespace.",
        },
        {
            "counterexample_id": "OPA-CE-H3",
            "case_id": "H3",
            "ghsa_id": "GHSA-23v7-jj5x-3vqm",
            "severity": "HIGH",
            "title": "Multi-Entrypoint Optimized Bundle Evaluates Wrong Negation Support Rule",
            "lean_disproof_theorem": by_id["H3"]["lean_disproof_theorem"],
            "lean_soundness_theorem": "OpaCodeCert.Proofs.h3_compileTwoEntrypointsFixed_satisfies_spec",
            "witness_token": by_id["H3"]["expected_witness_token"],
            "policy_snippet": (
                'package authz\nimport rego.v1\n'
                'default allow := false\nallow if not deny\n'
                'deny if input.user.disabled\ndeny if input.user.locked\n'
                'default audit_ok := false\naudit_ok if not suspicious\n'
                'suspicious if input.request.method == "DELETE"\nsuspicious if input.request.path[0] == "admin"'
            ),
            "concrete_input": {
                "optimization_level": 1,
                "entrypoints": ["authz/allow", "authz/audit_ok"],
                "query": "data.authz.allow",
                "input": {
                    "user": {"disabled": True, "locked": False, "roles": ["viewer"]},
                    "request": {"method": "GET", "path": ["users"]},
                },
            },
            "buggy_outcome": {
                "allow": True,
                "violation": "Second entrypoint overwrote data.partial.__not1_0_2__, making allow evaluate not suspicious instead of not deny.",
            },
            "fixed_outcome": {
                "allow": False,
                "invariant": "evalNotPartialSupport probes RuleTree.Find and appends a fresh suffix whenever a support rule name is already occupied.",
            },
            "category_theory_hook": "Coproduct disjointness: merging per-entrypoint partial-evaluation artifacts must preserve disjoint coproduct injections in data.partial.",
        },
        {
            "counterexample_id": "OPA-CE-H5",
            "case_id": "H5",
            "ghsa_id": "GHSA-j899-53v3-qr3r",
            "severity": "MEDIUM",
            "title": "object.subset(array, set) Counts Repeated Array Elements as Distinct Set Members",
            "lean_disproof_theorem": by_id["H5"]["lean_disproof_theorem"],
            "lean_soundness_theorem": "OpaCodeCert.Proofs.h5_arraySetSubsetFixed_satisfies_spec",
            "witness_token": by_id["H5"]["expected_witness_token"],
            "policy_snippet": 'allow if object.subset(input.approvals, {"security", "legal"})',
            "concrete_input": {"approvals": ["security", "security"], "required_set": ["security", "legal"]},
            "buggy_outcome": {"allow": True, "violation": "Repeated 'security' decremented unmatched twice, bypassing missing 'legal' approval."},
            "fixed_outcome": {"allow": False, "invariant": "arraySetSubset deduplicates matched elements into a set and checks matched.Len() == sub.Len()."},
            "category_theory_hook": "Image factorization: subset inclusion must factor through the set-image quotient of the input array rather than list length.",
        },
        {
            "counterexample_id": "OPA-CE-H6",
            "case_id": "H6",
            "ghsa_id": "GHSA-5g9p-48c5-fv9h",
            "severity": "MEDIUM",
            "title": "glob.match Rule Indexer Treats Backslash in Value as Delimiter Escape",
            "lean_disproof_theorem": by_id["H6"]["lean_disproof_theorem"],
            "lean_soundness_theorem": "OpaCodeCert.Proofs.h6_globIndexerEvalFixed_sound",
            "witness_token": by_id["H6"]["expected_witness_token"],
            "policy_snippet": 'deny contains "executables are not allowed" if glob.match("*.exe", [], input.filename)',
            "concrete_input": {"filename": "setup\\.exe"},
            "buggy_outcome": {"deny": [], "violation": "splitStringEscaped merged segments across '\\.', causing rule index to skip deny rule."},
            "fixed_outcome": {"deny": ["executables are not allowed"], "invariant": "splitString splits values without backslash escaping, matching glob.match semantics."},
            "category_theory_hook": "Indexed lookup faithfulness: rule-index preimage filter must be a sound over-approximation of ground semantic matching.",
        },
        {
            "counterexample_id": "OPA-CE-H7",
            "case_id": "H7",
            "ghsa_id": "GHSA-3vxw-p2w9-mgrj",
            "severity": "MEDIUM",
            "title": "Object Comprehension Duplicate Key Overwrite Unlinks Colliding Hash-Bucket Sibling",
            "lean_disproof_theorem": by_id["H7"]["lean_disproof_theorem"],
            "lean_soundness_theorem": "OpaCodeCert.Proofs.h7_bucketInsertFixed_satisfies_spec",
            "witness_token": by_id["H7"]["expected_witness_token"],
            "policy_snippet": 'requested := {[r.resource, r.action]: true | some r in input.requests}\ndeny if requested[["db", "delete"]]',
            "concrete_input": {
                "requests": [
                    {"resource": "delete", "action": "db"},
                    {"resource": "db", "action": "delete"},
                    {"resource": "delete", "action": "db"},
                ]
            },
            "buggy_outcome": {"deny": [], "violation": "obj.elems[hash] = curr truncated bucket head on repeated decoy, hiding colliding key [db, delete]."},
            "fixed_outcome": {"deny": ["deleting the db is not allowed"], "invariant": "In-place curr.value = v preserves entire bucket chain and recomputes full-chain hash."},
            "category_theory_hook": "Finite map update law (McCarthy read-after-write): lookup k1 (insert m k2 v) = lookup k1 m for all k1 != k2 even under hash collisions.",
        },
        {
            "counterexample_id": "OPA-CE-M1",
            "case_id": "M1",
            "ghsa_id": None,
            "advisory_id": "MUTANT-DEFAULT-DENY-PARTIAL-EVAL",
            "severity": "MUTANT",
            "title": "Basic Authorizer Empty/Undefined Policy Result Fail-Closed Default-Deny Guard",
            "lean_disproof_theorem": by_id["M1"]["lean_disproof_theorem"],
            "lean_soundness_theorem": "OpaCodeCert.Proofs.m1_authorizerDecisionFixed_satisfies_spec",
            "witness_token": by_id["M1"]["expected_witness_token"],
            "policy_snippet": 'package system.authz\nimport rego.v1\nallow if { input.identity == "never" }',
            "concrete_input": {"http_method": "GET", "http_path": "/v1/data/app", "decision_result_len": 0},
            "buggy_outcome": {"http_status": 200, "violation": "Mutated authorizer forwarded request to inner handler when len(rs) == 0 (fail-open)."},
            "fixed_outcome": {"http_status": 500, "invariant": "authorizer.Basic.ServeHTTP fails closed (HTTP 500) on empty/undefined authorization ResultSet."},
            "category_theory_hook": "Default-deny bottom element: undefined partial evaluation maps strictly to bottom (reject), never top (allow).",
        },
    ]
    return {
        "schema_version": "1.0.0",
        "source_campaign": "OpaCodeCert",
        "target_consumer": "CatsimCodeCert Lab 1 (Verified Counterexample Ingestion)",
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "author": "Jordan D. Endres",
        "orcid": "0009-0007-1081-324X",
        "sanitized": True,
        "counterexample_count": len(entries),
        "counterexamples": entries,
    }


def emit_hf_export(repo_root: pathlib.Path, write_hf: str = "", write_seeds: str = "", write_studio: str = "") -> tuple[int, dict[str, Any]]:
    """Invoke live audit fail-closed and emit HF rows, Harbor seeds, and Studio counterexamples."""
    live_audit = audit_live(repo_root)
    embargo_latched = (
        bool(live_audit.get("auto_embargo_latched", True))
        or int(live_audit.get("unpatched_defects_found", 1)) > 0
        or live_audit.get("upstream_checkout_present") is False
        or live_audit.get("ok") is False
    )

    if embargo_latched:
        hf_export = {
            "schema_version": "1.0.0",
            "dataset": "opa-codecert-bug-injection",
            "language": "go",
            "domain": "go_policy_engine",
            "upstream_repo": UPSTREAM_REPO,
            "upstream_tag": UPSTREAM_TAG,
            "upstream_commit": UPSTREAM_COMMIT,
            "auto_embargo_latched": True,
            "embargo_status": "embargo_unpatched_or_missing",
            "row_count": 0,
            "total_rows": 0,
            "rows": [],
        }
        if write_hf:
            hp = pathlib.Path(write_hf)
            if not hp.is_absolute():
                hp = repo_root / hp
            hp.parent.mkdir(parents=True, exist_ok=True)
            hp.write_text(json.dumps(hf_export, indent=2) + "\n", encoding="utf-8", newline="\n")
        return 2, {
            "ok": False,
            "auto_embargo_latched": True,
            "embargo_status": "embargo_unpatched_or_missing",
            "row_count": 0,
        }

    spec = json.loads((repo_root / "artifacts" / "cve_reintro_spec.json").read_text(encoding="utf-8"))
    reintro_path = repo_root / "artifacts" / "rc_cve_reintro_receipt.json"
    if not reintro_path.is_file():
        reintro_path = repo_root / "artifacts" / "cve_reintro_report.json"
    reintro = json.loads(reintro_path.read_text(encoding="utf-8"))
    reintro_by_id = {c["case_id"]: c for c in reintro["cases"]}

    hf_rows: list[dict[str, Any]] = []
    core_advisories: set[str] = set()
    for c in spec["cases"]:
        cid = str(c["case_id"])
        category = str(c["category"])
        subdir = "Historical" if category == "historical_cve" else "Mutants"
        core_advisories.add(str(c["advisory_id"]))
        wpath = repo_root / "lean" / "OpaCodeCert" / "BugInjection" / subdir / cid / "witness.json"
        wmeta = json.loads(wpath.read_text(encoding="utf-8"))
        ppath = repo_root / c["patch"]
        pbytes = ppath.read_bytes().replace(b"\r\n", b"\n")
        psha = hashlib.sha256(pbytes).hexdigest()
        if psha != c["patch_sha256"]:
            raise RuntimeError(f"patch sha mismatch on {cid}")
        pdiff = pbytes.decode("utf-8")
        r_case = reintro_by_id[cid]
        if r_case["verdict"] != "PASS_BUG_CAUGHT":
            raise RuntimeError(f"{cid} did not pass cve-reintro: {r_case['verdict']}")
        bmeta = BUG_METADATA[cid]
        comp_commit = bmeta["companion_commit"]
        if comp_commit == "ca941005dfee0000000000000000000000000000":
            comp_commit = None
        hf_rows.append(
            {
                "bug_id": cid,
                "case_id": cid,
                "category": category,
                "domain": "go_policy_engine",
                "advisory_id": c["advisory_id"],
                "ghsa_id": c["ghsa_id"],
                "severity": bmeta["severity"],
                "cvss": bmeta["cvss"],
                "patched_version": bmeta["patched_version"],
                "fix_commit": wmeta["upstream_fix_commit"],
                "companion_commit": comp_commit,
                "upstream_repo": UPSTREAM_REPO,
                "upstream_tag": UPSTREAM_TAG,
                "upstream_commit": UPSTREAM_COMMIT,
                "language": "go",
                "target_files": c["target_files"],
                "patch": c["patch"],
                "patch_sha256": psha,
                "patch_diff": pdiff,
                "lean_file": c["lean_file"],
                "lean_disproof_theorem": c["lean_disproof_theorem"],
                "witness_token": c["expected_witness_token"],
                "cve_reintro_status": r_case["verdict"],
                "license": "MIT",
                "embargo_status": "clear_public_patched_upstream",
            }
        )

    hf_export = {
        "schema_version": "1.0.0",
        "dataset": "opa-codecert-bug-injection",
        "language": "go",
        "domain": "go_policy_engine",
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "auto_embargo_latched": False,
        "embargo_status": "clear_public_patched_upstream",
        "row_count": len(hf_rows),
        "total_rows": len(hf_rows),
        "rows": hf_rows,
    }

    up = repo_root / "third_party" / "opa"
    seeds_out: list[dict[str, Any]] = []
    for s in HARBOR_SEEDS_SPEC:
        if s["advisory_id"] in core_advisories or (s["ghsa_id"] and s["ghsa_id"] in core_advisories):
            raise RuntimeError(f"Harbor seed overlaps core advisory: {s['advisory_id']}")
        verified_symbols: dict[str, list[str]] = {}
        for rel in s["target_files"]:
            txt = (up / rel).read_bytes().replace(b"\r\n", b"\n").decode("utf-8", errors="replace")
            verified_symbols[rel] = [sym for sym in s["target_symbols"] if sym in txt]
        all_found = {sym for hits in verified_symbols.values() for sym in hits}
        missing = [sym for sym in s["target_symbols"] if sym not in all_found]
        if missing:
            raise RuntimeError(f"Harbor seed {s['short_id']} missing symbols at v1.23.3 HEAD: {missing}")
        row = dict(s)
        row["upstream_repo"] = UPSTREAM_REPO
        row["upstream_tag"] = UPSTREAM_TAG
        row["upstream_commit"] = UPSTREAM_COMMIT
        row["verified_symbols_at_head"] = verified_symbols
        seeds_out.append(row)

    seeds_doc = {
        "schema_version": "1.0.0",
        "harbor_schema_version": "1.3",
        "holdout_firewall": "strictly_disjoint_from_hf_bug_injection_export",
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "total_seeds": len(seeds_out),
        "core_overlap_count": 0,
        "seeds": seeds_out,
    }

    studio_doc = build_studio_counterexamples(spec)

    if write_hf:
        hp = pathlib.Path(write_hf)
        if not hp.is_absolute():
            hp = repo_root / hp
        hp.parent.mkdir(parents=True, exist_ok=True)
        hp.write_text(json.dumps(hf_export, indent=2) + "\n", encoding="utf-8", newline="\n")
    if write_seeds:
        sp = pathlib.Path(write_seeds)
        if not sp.is_absolute():
            sp = repo_root / sp
        sp.parent.mkdir(parents=True, exist_ok=True)
        sp.write_text(json.dumps(seeds_doc, indent=2) + "\n", encoding="utf-8", newline="\n")
    if write_studio:
        stp = pathlib.Path(write_studio)
        if not stp.is_absolute():
            stp = repo_root / stp
        stp.parent.mkdir(parents=True, exist_ok=True)
        stp.write_text(json.dumps(studio_doc, indent=2) + "\n", encoding="utf-8", newline="\n")

    return 0, {
        "ok": True,
        "auto_embargo_latched": False,
        "embargo_status": "clear_public_patched_upstream",
        "row_count": len(hf_rows),
        "harbor_total_seeds": len(seeds_out),
        "core_overlap_count": 0,
        "studio_counterexamples": len(studio_doc["counterexamples"]),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Emit HF bug-injection rows, Harbor 1.3 seeds, and Studio counterexamples")
    parser.add_argument("repo_root", nargs="?", default=".")
    parser.add_argument("--write-hf", default="", help="Output path for hf_bug_injection_export.json")
    parser.add_argument("--write-seeds", default="", help="Output path for codecert_bench_seeds.json")
    parser.add_argument("--write-studio", default="", help="Output path for verified_counterexamples_for_studio.json")
    parser.add_argument("--pretty", action="store_true")
    args = parser.parse_args(argv)

    repo_root = pathlib.Path(args.repo_root).resolve()
    rc, summary = emit_hf_export(
        repo_root=repo_root,
        write_hf=args.write_hf,
        write_seeds=args.write_seeds,
        write_studio=args.write_studio,
    )
    sys.stdout.write(json.dumps(summary, indent=2 if args.pretty else None) + "\n")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
