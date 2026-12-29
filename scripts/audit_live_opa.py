#!/usr/bin/env python3
"""Comment-stripped 1:1 per-patched-file live security audit for open-policy-agent/opa v1.23.3.

Fail-closed embargo latch: computes `unpatched_defects_found` and `auto_embargo_latched`
dynamically from actual comment-stripped Go surface checks (never hardcoded).
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys

_REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from scripts.trust_audit import strip_go_comments

UPSTREAM_REPO = "https://github.com/open-policy-agent/opa"
UPSTREAM_TAG = "v1.23.3"
UPSTREAM_COMMIT = "709b0ad609bf523d997db014361069a2e2ba56c2"

SURFACE_CHECKS: list[tuple[str, str, list[str]]] = [
    (
        "H1_term_singleton_guard",
        "v1/ast/term.go",
        [
            "var internedEmptySet = newset(0)",
            "if s == internedEmptySet",
            'panic("ast: attempt to mutate the shared interned set")',
        ],
    ),
    (
        "H1_interning_binding",
        "v1/ast/interning.go",
        [
            "InternedEmptySetValue",
            "internedEmptySet",
        ],
    ),
    (
        "H1_eval_cow_ownership",
        "v1/topdown/eval.go",
        [
            "if leaves.ownsSet(leaf)",
            "cpy := s.Copy()",
            "leaves.addOwnedSet(owned)",
        ],
    ),
    (
        "H2_copyprop_neg_definedness",
        "v1/topdown/copypropagation/copypropagation.go",
        [
            "positive, negated := usedIn(b.v, result)",
            "if !providesSafety && !safevarRef && !positive && negated",
            "result.Append(ast.Equality.Expr(p.wildcard(), ast.NewTerm(b.v)))",
        ],
    ),
    (
        "H3_entrypoint_support_fresh",
        "v1/topdown/eval.go",
        [
            "e.compiler.RuleTree.Find(term.Value.(ast.Ref)) != nil",
            '"__not%d_%d_%d_%d__"',
        ],
    ),
    (
        "H4_server_protected_pkg",
        "v1/server/server.go",
        [
            "s.initPolicyAPI()",
            "s.checkProtectedPackage(ctx, parsedMod.Package)",
            "s.checkStoredPolicyProtected(",
            "s.getPackageMatcher().Protected(path)",
        ],
    ),
    (
        "H4_policyapi_matcher",
        "v1/server/internal/policyapi/config.go",
        [
            'var DefaultProtectedPackages = []string{"system"}',
            "p >= longestPrefix(m.allowed, path)",
        ],
    ),
    (
        "H5_subset_distinct_match",
        "v1/topdown/subset.go",
        [
            "if sub.Len() == 0",
            "matched := ast.NewSetWithCapacity(sub.Len())",
            "return matched.Len() == sub.Len()",
        ],
    ),
    (
        "H6_glob_index_unescaped",
        "v1/ast/index.go",
        [
            "splitString(string(s), delim)",
            "if strings.ContainsRune(string(s), '\\\\')",
            "func splitString(s string, delim string) []string",
        ],
    ),
    (
        "H7_obj_insert_bucket_chain",
        "v1/ast/term.go",
        [
            "curr.value = v",
            "for ; elem != nil; elem = elem.next",
            "obj.hash += ehash + elem.value.Hash()",
        ],
    ),
    (
        "M1_authorizer_fail_closed",
        "v1/server/authorizer/authorizer.go",
        [
            "if len(rs) == 0",
            "http.StatusInternalServerError",
            "types.MsgUnauthorizedUndefinedError",
        ],
    ),
]


def run_live_audit(repo_root: pathlib.Path) -> dict:
    """Audit pinned OPA v1.23.3 sources using comment-stripped Go lexing; fail closed on any gap."""
    up = repo_root / "third_party" / "opa"
    pin_path = repo_root / "artifacts" / "upstream_pin.json"
    upstream_present = up.is_dir()
    pin_present = pin_path.is_file()

    checks: list[dict] = []
    per_file: dict[str, dict] = {}
    unpatched_findings: list[str] = []

    if not upstream_present:
        unpatched_findings.append("MISSING_UPSTREAM_CHECKOUT:third_party/opa")
    if not pin_present:
        unpatched_findings.append("MISSING_UPSTREAM_PIN:artifacts/upstream_pin.json")

    for cid, rel, needles in SURFACE_CHECKS:
        fp = up / rel
        if not fp.is_file():
            missing = list(needles)
            ok = False
        else:
            raw = fp.read_bytes().replace(b"\r\n", b"\n").decode("utf-8")
            code_only, _ = strip_go_comments(raw)
            missing = [n for n in needles if n not in code_only]
            # Extra H7 negative check: buggy `obj.elems[hash] = curr` MUST NOT appear in comment-stripped code
            h7_buggy_present = cid == "H7_obj_insert_bucket_chain" and "obj.elems[hash] = curr" in code_only
            if h7_buggy_present:
                missing.append("FORBIDDEN_BUGGY_LINE:obj.elems[hash] = curr")
            ok = len(missing) == 0

        if not ok:
            unpatched_findings.append(f"{cid}:{rel}:missing={missing}")

        checks.append(
            {
                "check_id": cid,
                "file": rel,
                "ok": ok,
                "missing_guards": missing,
            }
        )
        pf = per_file.setdefault(rel, {"checks_total": 0, "checks_passed": 0, "ok": True})
        pf["checks_total"] += 1
        if ok:
            pf["checks_passed"] += 1
        else:
            pf["ok"] = False

    checks_total = len(checks)
    checks_passed = sum(1 for c in checks if c["ok"])
    unpatched_defects_found = len(unpatched_findings)
    auto_embargo_latched = (not upstream_present) or (not pin_present) or (unpatched_defects_found > 0)
    ok = (not auto_embargo_latched) and (checks_passed == checks_total) and (checks_total > 0)

    return {
        "schema_version": "1.0.0",
        "upstream_repo": UPSTREAM_REPO,
        "upstream_tag": UPSTREAM_TAG,
        "upstream_commit": UPSTREAM_COMMIT,
        "upstream_checkout_present": upstream_present,
        "upstream_pin_present": pin_present,
        "audit_mode": "comment_stripped_go_surface_and_witness",
        "crash_or_dos_payloads_authored": 0,
        "checks_total": checks_total,
        "checks_passed": checks_passed,
        "unpatched_defects_found": unpatched_defects_found,
        "unpatched_findings": unpatched_findings,
        "auto_embargo_latched": auto_embargo_latched,
        "ghsa_patched_verified": ok,
        "upstream_security_url": "https://www.openpolicyagent.org/security",
        "upstream_advisories_url": "https://github.com/open-policy-agent/opa/security/advisories",
        "status": "EMBARGOED_UNPATCHED_OR_MISSING" if auto_embargo_latched else "CLEAR_PUBLIC_PATCHED_UPSTREAM",
        "per_file": per_file,
        "checks": checks,
        "ok": ok,
    }


def audit_live(repo_root: pathlib.Path) -> dict:
    """Alias matching canonical emit_exports / verify_all interface."""
    return run_live_audit(repo_root)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Comment-stripped offline live audit for OPA v1.23.3")
    parser.add_argument("repo_root", nargs="?", default=".")
    parser.add_argument("--write", default="", help="Optional output path (default: stdout only)")
    parser.add_argument("--pretty", action="store_true")
    args = parser.parse_args(argv)

    repo_root = pathlib.Path(args.repo_root).resolve()
    report = run_live_audit(repo_root)
    text = json.dumps(report, indent=2 if args.pretty else None) + "\n"
    if args.write:
        wp = pathlib.Path(args.write)
        if not wp.is_absolute():
            wp = repo_root / wp
        wp.parent.mkdir(parents=True, exist_ok=True)
        wp.write_text(text, encoding="utf-8", newline="\n")
    sys.stdout.write(text)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
