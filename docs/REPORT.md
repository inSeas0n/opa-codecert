# OpaCodeCert Verification Report (`v1.0.0`)

## Executive Summary

`OpaCodeCert` is a standalone Pure-`Init` Lean `4.37.0` and Pure-Go (`CGO_ENABLED=0`) real-code formal verification campaign targeting [`open-policy-agent/opa`](https://github.com/open-policy-agent/opa) pinned read-only at release tag **`v1.23.3`** (commit `709b0ad609bf523d997db014361069a2e2ba56c2`, SPDX `Apache-2.0`). The campaign formally models, proves, and differentially tests 7 freshly patched historical GitHub Security Advisories (`H1`–`H7`, spanning CRITICAL, HIGH, and MEDIUM severity) plus 1 fail-closed default-deny server authorizer invariant mutant (`M1`).

All verification gates pass end-to-end with zero warnings, zero `sorry`, zero external Lean dependencies, zero `Classical.choice`, zero `Quot.sound`, zero `partial`/`unsafe`/`@[extern]`/`@[implemented_by]` definitions in compiled `.olean` binaries, `160/160` live Pure-Go parity (`r = 1.0`), `8/8 PASS_BUG_CAUGHT` isolated `TemporaryDirectory()` CVE-reintroduction catches (`live_repo_unchanged = true`), and Palomar `7/7` certification.

## Phase-0 Deterministic Z3 `5.4.1` Pre-Lock

Before Lean proof authoring, [scripts/verify_opa_laws.py](../scripts/verify_opa_laws.py) locked 10 SMT refutation laws (`OPA-01`..`OPA-10`) in Z3 `5.4.1` under pure refutation encoding (`0` AST `Implies` nodes) and archived the deterministic receipt at [artifacts/opa_z3_receipts.json](../artifacts/opa_z3_receipts.json):

- **Refutation proofs:** `10/10 PROVED_UNSAT`
- **Anti-vacuity witnesses:** `10/10 SAT` (every law's guard conjunction is satisfiable)
- **Single-guard drop ablation:** `48/48` (`100.0%`) individual guard drops flip `UNSAT` to `SAT`
- **Determinism replay (`--verify-determinism`):** byte-identical canonical `receipt_sha256` (`497c7277e2a49583b741155cb7b576dcf2c551acddbaf31c2e7f7ad669a704f1`)

## Pure-`Init` Lean `4.37.0` Theorem Ledger

Every public theorem across all `37` positive `.lean` files is axiom-audited via `#guard_msgs (whitespace := lax) in #print axioms` in [lean/VerifyAxioms.lean](../lean/VerifyAxioms.lean) (`66/66` public project theorems: **`66` zero-axiom `[]`, `0` `[propext]`, `0` `Classical.choice`, `0` `Quot.sound`**), with `37` headline theorems pinned `1:1` in [lean/Challenge.lean](../lean/Challenge.lean) and [comparator.json](../comparator.json):

| Module | Public (`[]`) | Public (`[propext]`) | Private | Headline Soundness / Disproof Theorems |
|---|---:|---:|---:|---|
| `OpaCodeCert/Proofs/EvaluatorProofs.lean` | `17` | `0` | `9` | `OpaCodeCert.Proofs.h1_reduceFixed_isolates_shared_and_bob`, `OpaCodeCert.Proofs.h5_arraySetSubsetFixed_satisfies_spec`, `OpaCodeCert.Proofs.h6_globIndexerEvalFixed_sound`, `OpaCodeCert.Proofs.h7_bucketInsertFixed_satisfies_spec` |
| `OpaCodeCert/Proofs/CompilerProofs.lean` | `10` | `0` | `2` | `OpaCodeCert.Proofs.h2_optimizedEvalFixed_satisfies_spec`, `OpaCodeCert.Proofs.h3_compileTwoEntrypointsFixed_satisfies_spec` |
| `OpaCodeCert/Proofs/PolicyApiProofs.lean` | `10` | `0` | `1` | `OpaCodeCert.Proofs.h4_policyApiAllowFixed_satisfies_spec`, `OpaCodeCert.Proofs.m1_authorizerDecisionFixed_satisfies_spec` |
| `OpaCodeCert/Proofs/CompositionProofs.lean` | `4` | `0` | `0` | `OpaCodeCert.Proofs.master_control_plane_isolation`, `OpaCodeCert.Proofs.master_partial_eval_soundness`, `OpaCodeCert.Proofs.master_evaluator_builtin_soundness`, `OpaCodeCert.Proofs.opa_v1233_eight_pillar_crown` |
| `OpaCodeCert/BugInjection/{Historical,Mutants}/*` | `25` | `0` | `0` | `OpaCodeCert.BugInjection.Historical.H1.h1_reverted_violates_spec`, `OpaCodeCert.BugInjection.Historical.H1.h1_reverted_leaks_within_policy_literal`, `OpaCodeCert.BugInjection.Historical.H2.h2_reverted_violates_spec`, `OpaCodeCert.BugInjection.Historical.H3.h3_reverted_violates_spec`, `OpaCodeCert.BugInjection.Historical.H4.h4_reverted_violates_spec`, `OpaCodeCert.BugInjection.Historical.H5.h5_reverted_violates_spec`, `OpaCodeCert.BugInjection.Historical.H6.h6_reverted_violates_spec`, `OpaCodeCert.BugInjection.Historical.H7.h7_reverted_violates_spec`, `OpaCodeCert.BugInjection.Mutants.M1.m1_mutated_violates_spec` |
| **Total (Project-Owned)** | **`66`** | **`0`** | **`12`** | **`78` total project theorems (`37` Palomar pins)** |

Six standalone negative controls under `lean/neg/neg_01..06.lean` test refutation of reverted or violated security claims (`H1`–`H5`, `M1`) and fail typechecking `6/6` with `rc = 1` and genuine kernel refutation (`proved that the proposition`).

## Live Pure-Go C3/A Parity (`160/160`) & Isolated CVE-Reintroduction (`8/8`)

[lean/EmitGoldenVectors.lean](../lean/EmitGoldenVectors.lean) emits `160` structurally unique vectors (`20` per suite across `H1`–`H7` + `M1`; `78` accept, `82` reject) directly from the verified Tier-2 Lean evaluators into [artifacts/golden_vectors.json](../artifacts/golden_vectors.json). [harness/golden_vectors_parity_test.go](../harness/golden_vectors_parity_test.go) links directly to `third_party/opa` via `replace github.com/open-policy-agent/opa => ../third_party/opa` and executes real exported OPA Go APIs (`v1/rego`, `v1/compile`, `v1/server`, `v1/server/authorizer`, `v1/plugins`, `v1/storage/inmem`) under `CGO_ENABLED=0`, `GOWORK=off`, `GOPROXY=off`, `-mod=readonly`:

- **Live Parity Result ([artifacts/go_parity_report.json](../artifacts/go_parity_report.json)):** `160/160` agreed (`100.0%`), `160` unique payloads, Pearson `r = 1.0`, `20 * agreed >= 17 * total` integer gate passed.
- **Tampered-Vector Negative Control ([tests/test_diffo_golden_parity.py](../tests/test_diffo_golden_parity.py)):** Flips both `lean_accept` and `expected_accept` on a live-accept vector and verifies `go test` fails closed with `FAIL_PARITY_MISMATCH` and `go=true`.
- **Isolated `TemporaryDirectory()` CVE-Reintro ([artifacts/rc_cve_reintro_receipt.json](../artifacts/rc_cve_reintro_receipt.json)):** Both `scripts/run_cve_reintro.py` and `rc trust-audit cve-reintro` catch `8/8 PASS_BUG_CAUGHT` (`0` silent mirages, `0` compile mirages, `live_repo_unchanged = true`).

## Cross-Track Studio Counterexamples & Benchmark Exports

- **Studio Export:** [artifacts/verified_counterexamples_for_studio.json](../artifacts/verified_counterexamples_for_studio.json) exports `8` concrete sanitized counterexamples (`H1`–`H7` + `M1`, including `H1` interned empty-set leak, `H2` partial-eval dropped definedness check, and `H4` `system.authz` Policy API takeover) with exact policy snippets, inputs, buggy vs. fixed outcomes, GHSA IDs, and Lean disproof theorems for downstream Lab 1 ingestion.
- **HF Export & Disjoint Harbor 1.3 Seeds:** [artifacts/hf_bug_injection_export.json](../artifacts/hf_bug_injection_export.json) (`8` rows with 3-way `patch_sha256` parity) and [artifacts/codecert_bench_seeds.json](../artifacts/codecert_bench_seeds.json) (`4` disjoint Harbor `1.3` seeds `S1`–`S4` verified at `v1.23.3` HEAD, `0` overlap with `H1`–`H7`/`M1`), guarded live by [scripts/audit_live_opa.py](../scripts/audit_live_opa.py)'s fail-closed embargo wall.

## Palomar `7/7` Multi-Kernel Verification Summary

1. **Kernels `#1`–`#5` (`agy-verify publish-audit --paranoid --palomar-ready`):** `5/5 KERNEL_PARANOID` (`lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`, `con-leche`, `con-ron`), `palomar_ready = true`, `0` violations ([artifacts/paranoid_audit_receipt.json](../artifacts/paranoid_audit_receipt.json)).
2. **Kernel `#6` (`agent_evolve.trusted_closure_audit`):** `PASS_TRUSTED_CLOSURE`, `smuggled_outside_tier1_count = 0` across all `37` comparator theorems.
3. **Kernel `#7` (`QED_LEAF` compiled `.olean` audit):** `PASS_KERNEL7_QED_LEAF`, `0` `trust_critical` and `0` `cli_driver_only` violations across `334` compiled `.olean` constants ([artifacts/kernel7_qedleaf_receipt.json](../artifacts/kernel7_qedleaf_receipt.json)).

## References

[1] Open Policy Agent Authors, *Open Policy Agent (OPA) v1.23.3*, GitHub repository `open-policy-agent/opa`, commit `709b0ad609bf523d997db014361069a2e2ba56c2`, 2026. https://github.com/open-policy-agent/opa/tree/v1.23.3

[2] Open Policy Agent Security Advisories: `GHSA-3286-9922-cjp3`, `GHSA-9fg8-2894-vcxm`, `GHSA-23v7-jj5x-3vqm`, `GHSA-vr2q-gvqr-8546`, `GHSA-j899-53v3-qr3r`, `GHSA-5g9p-48c5-fv9h`, and `GHSA-3vxw-p2w9-mgrj`, December 2026. https://github.com/open-policy-agent/opa/security/advisories

[3] L. de Moura and S. Ullrich, "The Lean 4 Theorem Prover and Programming Language," in *Automated Deduction – CADE 28*, Lecture Notes in Computer Science, vol. 12699, Springer, pp. 625–635, 2021. DOI: 10.1007/978-3-030-79876-5_37.

[4] L. de Moura and N. Bjørner, "Z3: An Efficient SMT Solver," in *Tools and Algorithms for the Construction and Analysis of Systems (TACAS 2008)*, Lecture Notes in Computer Science, vol. 4963, Springer, pp. 337–340, 2008. DOI: 10.1007/978-3-540-78800-3_24.
