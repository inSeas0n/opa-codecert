# M1 — MUTANT-DEFAULT-DENY-PARTIAL-EVAL

- **Category:** `mutant`
- **Target File(s):** `v1/server/authorizer/authorizer.go`
- **Revert Patch:** [`patches/M1_mutant_default_deny_authorizer_fail_open.diff`](../../../../../patches/M1_mutant_default_deny_authorizer_fail_open.diff) (SHA-256 `3775b55563980a4cfbb99fcfacfac1ae0e37dbf1e7ae54eaf96935d34feb8547`)
- **Witness Token:** `WITNESS_M1_AUTHORIZER_UNDEFINED_FAIL_OPEN`
- **Lean Disproof:** `OpaCodeCert.BugInjection.Mutants.M1.m1_mutated_violates_spec`
