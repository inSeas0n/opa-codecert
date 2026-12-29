# AGENTS.md — OpaCodeCert

Repo: `opa-codecert` (`v1.0.0`, standalone Pure-Init Lean `4.37.0` + Pure-Go `CGO_ENABLED=0` verification of `open-policy-agent/opa v1.23.3`, `709b0ad609bf523d997db014361069a2e2ba56c2`).

## Invariants

- **Read-Only Upstream:** Never edit `third_party/opa/`. Apply `patches/{H1..H7,M1}*.diff` strictly inside disposable `TemporaryDirectory()` sandboxes (`live_repo_unchanged: true`).
- **Zero-Axiom Pure-Init Lean:** Build under `lean/` (`-DwarningAsError=true -Dwarn.sorry=true`); keep `0` Mathlib, `0` external deps, `0` `Classical.choice`/`Quot.sound`/`sorryAx`/`native_decide`, `0` `partial`/`unsafe`/`@[extern]`/`@[implemented_by]` in compiled `.olean`s, and `0` `Proofs/`-resident `def`s across all `66` public project theorems (`37` Palomar pins).
- **Dual-TCB & Safe Host:** Keep Tier-1 (`SecuritySpec.lean`) `<= 5.0%` of project-owned LOC (`26 / 6,026 = 0.4315%`), `0` Go `"unsafe"`/`"C"`/`//go:linkname`, and `0` Python `eval`/`exec`/`ctypes`.
- **Embargo Wall:** If `scripts/audit_live_opa.py` latches `auto_embargo_latched: true`, emit `0` HF rows (`rc = 2`), keep `0` remotes, and follow `SECURITY.md`.

## Verification Commands (Run from Repository Root)

```bash
(cd lean && lake build && lake env lean -D warningAsError=true -D warn.sorry=true --run EmitGoldenVectors.lean --stdout | diff -u ../artifacts/golden_vectors.json -)
(cd harness && CGO_ENABLED=0 GOTOOLCHAIN=local GOWORK=off GOPROXY=off go test -mod=readonly -v -count=1 .)
python3 -B scripts/verify_opa_laws.py --verify-determinism
python3 -B scripts/run_cve_reintro.py . --spec artifacts/cve_reintro_spec.json --skip-parity --pretty
python3 -B scripts/trust_audit.py self-test --pretty
python3 -B scripts/trust_audit.py boundary . --pretty
python3 -B scripts/verify_all.py --strict --check-sha256
uv run --no-project --with pytest --with pyyaml --with z3-solver pytest tests/ -v -p no:cacheprovider
uv run --no-project --with ruff ruff check --no-cache scripts/ tests/
sha256sum -c SHA256SUMS.txt
```
