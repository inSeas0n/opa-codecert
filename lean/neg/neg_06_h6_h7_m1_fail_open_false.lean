/-
  neg_06_h6_h7_m1_fail_open_false.lean — Negative control: clean M1 Basic Authorizer does NOT allow emptyUndefined decision.
  MUST fail typechecking under Lean 4.37.0 kernel.
-/

import OpaCodeCert

open OpaCodeCert.Spec

theorem neg_06_m1_empty_undefined_allowed_false :
    authorizerDecisionFixed .emptyUndefined = true := by
  decide
