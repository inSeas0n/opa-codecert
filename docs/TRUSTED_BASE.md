# Trusted Computing Base & Modeling Boundaries (`OpaCodeCert v1.0.0`)

## Anti-Goodhart Dual-TCB Partition

`OpaCodeCert` enforces the strict Anti-Goodhart Dual-TCB budget (`<= 5.0%` Tier-1 specification LOC over the 4-strata project-owned denominator, excluding any vendored libraries) via [scripts/trust_audit.py](../scripts/trust_audit.py) and locks the frozen report at [artifacts/trust_boundary_report.json](../artifacts/trust_boundary_report.json). Because `OpaCodeCert` is `100%` standalone Pure-`Init` Lean `4.37.0` (`0` Mathlib, `0` external Lake dependencies, `0` vendored canon), the 4-strata project-owned total equals the 5-strata full-repo total (`6,026 LOC`).

| Stratum | Scope | Files | Stripped LOC | Share (Owned) | Trust Posture |
|---|---|---:|---:|---:|---|
| **Stratum 1** | Tier-1 Normative Spec (`lean/OpaCodeCert/Spec/SecuritySpec.lean`) | 1 | `26` | **`0.4315%`** | Human-audited (`<= 5.0%` gate: **PASS**) |
| **Stratum 2** | Tier-2 Executable Models (`EvaluatorSpec`, `CompilerSpec`, `PolicyApiSpec`) | 3 | `231` | `3.8334%` | Kernel-checked Lean 4.37.0 + `160/160` Go parity |
| **Stratum 3** | Disjoint Proofs, BugInjection, Challenge, VerifyAxioms, Emitter | 33 | `1,233` | `20.4613%` | Kernel-checked (`66 []` public theorems, `0` axioms) |
| **Stratum 4** | Safe Host (`harness/*.go`: `1,092` + `scripts/*.py` & `tests/*.py`: `3,444`) | 14 | `4,536` | `75.2738%` | `0` Go `unsafe`/`C`/`linkname`; `0` Python `eval`/`exec`/`ctypes` |
| **Owned Total** | **4-Strata Project-Owned Partition** | **51** | **`6,026`** | **`100.0000%`** | `partition_sum_exact = true` |
| **Stratum 5** | Vendored Canon (`lean/Vendor/`, standalone `0` deps) | 0 | `0` | `0.0000%` | Excluded from Tier-1 denominator (`anti_goodhart_vendor_excluded`) |

### Tier-2 Per-Module LOC Breakdown

| Module | Stripped LOC | Covered OPA `v1.23.3` Subsystems |
|---|---:|---|
| `lean/OpaCodeCert/Spec/EvaluatorSpec.lean` | `113` | `H1` set COW, `H5` `object.subset`, `H6` `glob.match` indexer, `H7` hash-bucket chain |
| `lean/OpaCodeCert/Spec/CompilerSpec.lean` | `71` | `H2` copy-propagation definedness, `H3` multi-entrypoint support-rule freshness |
| `lean/OpaCodeCert/Spec/PolicyApiSpec.lean` | `47` | `H4` Policy API `protected_packages`/`allowed_packages` matcher, `M1` basic authorizer |

## Exact Zero-Residual `rc trust-audit boundary` Reconciliation

`rc trust-audit boundary . --exclude-dir third_party --exclude-dir neg` audits Lean (`37` files) and Python code excluding AST docstrings (`12` files), while `scripts/trust_audit.py` additionally counts the Pure-Go verification harness (`2` files, `1,092` comment-stripped LOC) and non-blank Python docstring lines (`75` LOC):

- **Lean LOC delta:** `1,490` (`scripts/trust_audit.py`: `26 + 231 + 1,233`) vs. `1,490` (`rc trust-audit boundary`: `machine_verified_loc`) -> **`0`-LOC delta**.
- **Python code LOC delta:** `3,369` (`scripts/trust_audit.py`: `3,444 - 75`) vs. `3,369` (`rc trust-audit boundary`: `safe_host_loc`) -> **`0`-LOC delta**.
- **Full-repo bridge equation:** `4,859 (rc total_loc) + 75 (Python docstrings) + 1,092 (Pure-Go harness) = 6,026 LOC` (**`0` residual**).
- **`rc` verdict:** `PASS_BOUNDARY_WITHIN_BUDGET` (`beta_audit = 0.0%`, `sorry_count = 0`, `boundary_loc = 0`, `boundary_count = 0`).

## Palomar Kernel #6 & Kernel #7 Trust Posture

- **Kernel #6 (`#trusted_closure`):** Every definition referenced in any theorem statement lives strictly under `lean/OpaCodeCert/Spec/*.lean`; `Proofs/*.lean` contains strictly theorems (`0` `def`, `0` `abbrev`, `0` `structure`, `0` `inductive`, `0` `BugInjection` imports). Live `agent_evolve.trusted_closure_audit` verdict: **`PASS_TRUSTED_CLOSURE`**, `smuggled_outside_tier1_count = 0`, `checked_theorems = 37`.
- **Kernel #7 (`QED_LEAF`):** `0` `initialize` / `builtin_initialize`, `0` `@[implemented_by]`, `0` `@[extern]`, `0` `unsafe`, and `0` `partial` definitions across all `334` compiled `.olean` constants (`PASS_KERNEL7_QED_LEAF`, `trust_critical_count = 0`, `cli_driver_only_count = 0`).
- **Purple Escape Audit:** `rc purple audit-escapes --repo . --strict --kernel7` reports **`0` findings** across `ESC-01..ESC-14` (`lean_trust_profile = "C3/A"`, `is_end_to_end_c3a = true`).

## Modeling Boundaries & Explicit Assumptions

1. **Finite-Key & Symbolic Abstraction vs. Full Go Runtime:** The Lean `4.37.0` Tier-2 models capture the exact decision algorithms of the 8 audited OPA `v1.23.3` guards using `Nat`-encoded identifiers, byte lists, and linked hash-bucket chains, rather than verifying the Go compiler, Go standard library, garbage collector, or Rego lexer/parser. Semantic fidelity to live Go code is empirically anchored by `160/160` live Pure-Go (`CGO_ENABLED=0`) parity vectors (`r = 1.0`, `0` inline stubs) and `8/8` isolated `TemporaryDirectory()` CVE-reintroduction checks against unmodified `open-policy-agent/opa v1.23.3`.
2. **ABI-Preserving Revert Patches (`patches/*.diff`):** Each revert diff in [patches/](../patches/) surgically disables the exact security guard fixed in `v1.23.2`/`v1.23.3` while preserving Go package signatures and referenced identifiers so untouched upstream packages compile cleanly without triggering `COMPILE_ERROR_NOT_WITNESS`. Specifically: `H1` disables both `set.Add`'s `internedEmptySet` panic guard (`v1/ast/term.go`) and `evalVirtualPartial.reduce`'s unowned-leaf copy-on-write (`v1/topdown/eval.go`); `H2` disables the negation-only wildcard definedness branch in `CopyPropagator.Apply` (`v1/topdown/copypropagation/copypropagation.go`) and restores pre-fix `!positive && !negated` retention; `H3` disables the `RuleTree.Find` collision loop in `evalNotPartialSupport` (`v1/topdown/eval.go`); `H4` short-circuits `checkProtectedPackage` (`v1/server/server.go`); `H5` restores the pre-fix `unmatched--` loop in `arraySetSubset` (`v1/topdown/subset.go`); `H6` restores backslash escaping in `splitString` (`v1/ast/index.go`); `H7` restores the exact 1-line `obj.elems[hash] = curr` bucket-head truncation (`v1/ast/term.go`); and `M1` mutates `authorizer.Basic.ServeHTTP`'s `len(rs) == 0` guard to fail open (`v1/server/authorizer/authorizer.go`).
3. **In-Memory Server Execution (`httptest.NewRecorder`):** `H4` (`v1/server`) and `M1` (`v1/server/authorizer`) exercise live compiled OPA HTTP handlers directly through `httptest.NewRecorder()` with `inmem.New()` stores under `CGO_ENABLED=0` and `GOPROXY=off`, avoiding TCP socket flakiness and external network dependencies while executing the real production routing, plugin config parsing, Policy API package protection, and basic authorizer logic.
4. **Glob Segment Model Scope (`H6`):** The Lean `globSegMatch` function models delimiter-separated literal and full-segment `*` wildcard patterns matching OPA's rule indexer (`v1/ast/index.go:globPatternToArray`); character classes (`[...]`), `?`, and `{...}` bypass OPA's rule indexer directly (falling back to unindexed `glob.match`) and are outside the indexer-skip attack surface of `GHSA-5g9p-48c5-fv9h`.
5. **Defensive-Only Scope:** All 7 historical GHSAs were patched upstream in `open-policy-agent/opa` `v1.23.2`/`v1.23.3`. `scripts/audit_live_opa.py` enforces a fail-closed embargo latch (`auto_embargo_latched`) verified by unmocked `TemporaryDirectory()` tests in [tests/test_opa.py](../tests/test_opa.py).
