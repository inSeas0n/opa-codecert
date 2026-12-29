/-
  neg_02_h2_dropped_defined_check_false.lean — Negative control: reverted H2 does NOT match authored semantics on missing role.
  MUST fail typechecking under Lean 4.37.0 kernel.
-/

import OpaCodeCert

open OpaCodeCert.Spec
open OpaCodeCert.BugInjection.Historical.H2

theorem neg_02_h2_reverted_matches_authored_false :
    h2OptimizedEvalReverted 0 0 = h2AuthoredEval 0 0 := by
  decide
