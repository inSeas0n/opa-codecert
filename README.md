# OpaCodeCert

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
  <img alt="OpaCodeCert v1.0.0 Verification Summary" src="assets/hero-light.svg" width="100%">
</picture>

**Standalone Pure-Init Lean `4.37.0` real-code formal verification of [`open-policy-agent/opa` `v1.23.3`](https://github.com/open-policy-agent/opa/tree/v1.23.3)** (`709b0ad609bf523d997db014361069a2e2ba56c2`, `Apache-2.0`). `OpaCodeCert` proves 8 authorization, evaluator, partial-evaluation, and Policy API security invariants with `66` zero-axiom public theorems, `160/160` live Pure-Go (`CGO_ENABLED=0`) parity vectors (`r = 1.0`), `8/8` isolated `TemporaryDirectory()` CVE-reintroduction catches, and Palomar `7/7` verification.

<!-- fleet:constellation:start -->
Part of the independent **Constellation CodeCert** real-code formal verification series by Jordan D. Endres (`ORCID 0009-0007-1081-324X`, [jordanendres.com](https://jordanendres.com)), alongside verified Zenodo-archived campaigns including [`libcrux-codecert`](https://doi.org/10.5281/zenodo.25614585), [`wasmtime-codecert`](https://doi.org/10.5281/zenodo.25615091), [`caddy-codecert`](https://doi.org/10.5281/zenodo.25621350), and [`etcd-codecert`](https://doi.org/10.5281/zenodo.25631977).
<!-- fleet:constellation:end -->

## Verification Matrix (`H1`–`H7` + `M1`)

| Slot | Advisory / ID | Severity | Audited OPA `v1.23.3` File(s) | Lean Soundness Theorem | Live Go Witness Token (`PASS_BUG_CAUGHT`) |
|---|---|---|---|---|---|
| **H1** | `GHSA-3286-9922-cjp3` | CRITICAL | `v1/ast/term.go`, `v1/ast/interning.go`, `v1/topdown/eval.go` | `h1_reduceFixed_isolates_shared_and_bob` | `WITNESS_H1_INTERNED_EMPTY_SET_LEAK` |
| **H2** | `GHSA-9fg8-2894-vcxm` | HIGH | `v1/topdown/copypropagation/copypropagation.go` | `h2_optimizedEvalFixed_satisfies_spec` | `WITNESS_H2_PARTIAL_EVAL_DROPPED_DEFINED_CHECK` |
| **H3** | `GHSA-23v7-jj5x-3vqm` | HIGH | `v1/topdown/eval.go` | `h3_compileTwoEntrypointsFixed_satisfies_spec` | `WITNESS_H3_MULTI_ENTRYPOINT_NEGATION_COLLISION` |
| **H4** | `GHSA-vr2q-gvqr-8546` | HIGH | `v1/server/server.go`, `v1/server/internal/policyapi/config.go` | `h4_policyApiAllowFixed_satisfies_spec` | `WITNESS_H4_POLICY_API_SYSTEM_TAKEOVER` |
| **H5** | `GHSA-j899-53v3-qr3r` | MEDIUM | `v1/topdown/subset.go` | `h5_arraySetSubsetFixed_satisfies_spec` | `WITNESS_H5_OBJECT_SUBSET_REPEATED_ELEM_BYPASS` |
| **H6** | `GHSA-5g9p-48c5-fv9h` | MEDIUM | `v1/ast/index.go` | `h6_globIndexerEvalFixed_sound` | `WITNESS_H6_GLOB_MATCH_INDEXER_BACKSLASH_SKIP` |
| **H7** | `GHSA-3vxw-p2w9-mgrj` | MEDIUM | `v1/ast/term.go` | `h7_bucketInsertFixed_satisfies_spec` | `WITNESS_H7_OBJ_COMPREHENSION_COLLISION_KEY_DROP` |
| **M1** | `MUTANT-DEFAULT-DENY-PARTIAL-EVAL` | MUTANT | `v1/server/authorizer/authorizer.go` | `m1_authorizerDecisionFixed_satisfies_spec` | `WITNESS_M1_AUTHORIZER_UNDEFINED_FAIL_OPEN` |

## Key Verified Metrics

- **Pure-Init Lean `4.37.0`:** `66` public theorems (`66 []`, `0 [propext]`, `78` total including `12` private helpers across `37` positive files), `0` Mathlib, `0` external Lake dependencies, `0 Classical.choice`, `0 Quot.sound`, `0 sorryAx`, `0 native_decide`, and `6/6` failing negative controls (`lean/neg/neg_01..06.lean`).
- **Palomar `7/7` Gates:** `5/5` independent Lean kernels (`lean-kernel-challenge`, `leanchecker-paranoid`, `nanoda_bin`, `con-leche`, `con-ron`) over `37` axiom-pinned headlines in [lean/Challenge.lean](lean/Challenge.lean), Kernel #6 `PASS_TRUSTED_CLOSURE` (`0` smuggled defs), and Kernel #7 `PASS_KERNEL7_QED_LEAF` (`0` `partial`/`unsafe`/`@[extern]`/`@[implemented_by]` across `334` compiled `.olean` constants).
- **Phase-0 Deterministic Z3 `5.4.1`:** `10/10 PROVED_UNSAT`, `10/10` anti-vacuity `SAT`, `48/48` (`100%`) single-guard drop ablation `SAT`, `0` AST `Implies`, byte-identical `--verify-determinism` replay.
- **Live Pure-Go C3/A Parity (`CGO_ENABLED=0`):** `160/160` exact Lean-vs-Go matches (`78` accept, `82` reject, `160` unique payloads, Pearson `r = 1.0`) driving real exported OPA APIs (`v1/rego`, `v1/compile`, `v1/server`, `v1/server/authorizer`) with `0` inline stubs and a live tampered-vector control in [tests/test_diffo_golden_parity.py](tests/test_diffo_golden_parity.py).
- **Isolated `TemporaryDirectory()` CVE-Reintroduction:** `8/8 PASS_BUG_CAUGHT` (`0` silent mirages, `0` compile mirages, `live_repo_unchanged = true`) across all 8 LF-normalized revert patches under [patches/](patches/).
- **Anti-Goodhart Dual-TCB:** Tier-1 [lean/OpaCodeCert/Spec/SecuritySpec.lean](lean/OpaCodeCert/Spec/SecuritySpec.lean) is `26 / 6,026 LOC` (`0.4315% <= 5.0%`), with exact `0`-residual `rc` reconciliation (`4,859 + 75 + 1,092 = 6,026 LOC`, `0`-LOC Lean delta). See [docs/TRUSTED_BASE.md](docs/TRUSTED_BASE.md).
- **Cross-Track Studio Counterexamples:** Concrete sanitized counterexamples (`H1`–`H7` + `M1`) exported at [artifacts/verified_counterexamples_for_studio.json](artifacts/verified_counterexamples_for_studio.json).

## Quickstart

Run from the repository root (`opa-codecert/`):

```bash
# 1. Verify tracked SHA-256 digests and build the standalone Pure-Init Lean 4.37.0 tower
sha256sum -c SHA256SUMS.txt
(cd lean && lake build)
(cd lean && lake env lean -D warningAsError=true -D warn.sorry=true --run EmitGoldenVectors.lean --stdout | diff -u ../artifacts/golden_vectors.json -)

# 2. Run Phase-0 deterministic Z3 pre-lock and Dual-TCB self-tests
python3 -B scripts/verify_opa_laws.py --verify-determinism
python3 -B scripts/trust_audit.py self-test --pretty
python3 -B scripts/trust_audit.py boundary . --pretty

# 3. With read-only third_party/opa pinned at v1.23.3, run live 160/160 Go parity, 8/8 CVE-reintro, and pytest
(cd harness && CGO_ENABLED=0 GOTOOLCHAIN=local GOWORK=off GOPROXY=off go test -mod=readonly -v -count=1 .)
python3 -B scripts/run_cve_reintro.py . --spec artifacts/cve_reintro_spec.json --skip-parity --pretty
python3 -B scripts/verify_all.py --strict --check-sha256
uv run --no-project --with pytest --with pyyaml --with z3-solver pytest tests/ -v -p no:cacheprovider
uv run --no-project --with ruff ruff check --no-cache scripts/ tests/
```

## Documentation & Attribution

- [docs/REPORT.md](docs/REPORT.md): Full verification report, theorem ledger, and references.
- [docs/TRUSTED_BASE.md](docs/TRUSTED_BASE.md): Dual-TCB accounting, `rc` bridge, and explicit modeling boundaries.
- [SECURITY.md](SECURITY.md): Defensive-only verification posture and upstream OPA vulnerability reporting.

Independent personal research authored for **Jordan D. Endres** (`Independent Researcher`, Madison, WI; ORCID `0009-0007-1081-324X`; [jordanendres.com](https://jordanendres.com); `@inSeas0n`) with AI assistance from Antigravity. Not affiliated with Open Policy Agent, Styra, CNCF, the Linux Foundation, Google LLC, Google DeepMind, or Alphabet Inc. Licensed under [MIT](LICENSE).
