/-
  neg_04_h4_system_pkg_allowed_false.lean — Negative control: clean Policy API does NOT allow PUT to package system.authz.
  MUST fail typechecking under Lean 4.37.0 kernel.
-/

import OpaCodeCert

open OpaCodeCert.Spec

theorem neg_04_h4_system_authz_allowed_false :
    policyApiAllowFixed defaultProtectedPackages [] [1, 2] = true := by
  decide
