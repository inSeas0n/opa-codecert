# H1 — GHSA-3286-9922-cjp3

- **Category:** `historical_cve`
- **Target File(s):** `v1/ast/term.go`, `v1/topdown/eval.go`
- **Revert Patch:** [`patches/H1_ghsa_3286_9922_cjp3_interned_empty_set_leak.diff`](../../../../../patches/H1_ghsa_3286_9922_cjp3_interned_empty_set_leak.diff) (SHA-256 `33dbacd19ed0a880290ff006e514b8fdb965bb34f4087a5616de5af5124d64c3`)
- **Witness Token:** `WITNESS_H1_INTERNED_EMPTY_SET_LEAK`
- **Lean Disproof:** `OpaCodeCert.BugInjection.Historical.H1.h1_reverted_violates_spec`
