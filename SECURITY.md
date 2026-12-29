# Security Policy

## Scope & Defensive-Only Verification Posture

`OpaCodeCert` is an independent, defensive-only formal verification and regression-audit repository targeting historical, already-patched vulnerabilities (`H1`–`H7`) and a fail-closed default-deny authorization invariant (`M1`) in `open-policy-agent/opa` (`v1.23.3`, commit `709b0ad609bf523d997db014361069a2e2ba56c2`).

- **Zero unpatched live defects disclosed:** All 7 historical GitHub Security Advisories (`GHSA-3286-9922-cjp3`, `GHSA-9fg8-2894-vcxm`, `GHSA-23v7-jj5x-3vqm`, `GHSA-vr2q-gvqr-8546`, `GHSA-j899-53v3-qr3r`, `GHSA-5g9p-48c5-fv9h`, `GHSA-3vxw-p2w9-mgrj`) studied in this campaign were fixed upstream in or prior to `OPA v1.23.3`, and `M1` verifies OPA's existing fail-closed `authorizer.Basic` guard (`artifacts/live_audit_report.json`: `status = "CLEAR_PUBLIC_PATCHED_UPSTREAM"`, `auto_embargo_latched = false`, `unpatched_defects_found = 0`).
- **Zero exploit or DoS payloads:** All formal witnesses and Go regression checks are benign in-process unit tests (`v1/rego`, `v1/compile`, `v1/server` via `httptest.NewRecorder`) running strictly inside isolated ephemeral `TemporaryDirectory()` sandboxes (`0` network attacks, `0` crash/DoS payloads).
- **Non-affiliation:** Independent personal research by Jordan D. Endres (`ORCID 0009-0007-1081-324X`, `https://jordanendres.com`). Zero affiliation with Open Policy Agent, Styra, CNCF, the Linux Foundation, or Google.

## Reporting a Security Vulnerability

### Upstream `open-policy-agent/opa` Vulnerabilities

If you discover a **new, unpatched vulnerability in `open-policy-agent/opa`**, please report it privately following the official upstream OPA Security Policy:

- **OPA Security Policy:** https://www.openpolicyagent.org/security
- **GitHub Security Advisories:** https://github.com/open-policy-agent/opa/security/advisories

Do **not** open a public GitHub issue or public pull request for an undisclosed upstream OPA vulnerability.

### Issues in `OpaCodeCert` Verification Artifacts

For soundness bugs, TCB scanner gaps, or reproducibility defects in `OpaCodeCert` itself, contact **Jordan D. Endres** (`jdendres93@gmail.com`).
