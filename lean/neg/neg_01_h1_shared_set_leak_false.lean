/-
  neg_01_h1_shared_set_leak_false.lean — Negative control: reverted H1 does NOT satisfy H1InternedSetIsolated.
  MUST fail typechecking under Lean 4.37.0 kernel.
-/

import OpaCodeCert

open OpaCodeCert.Spec
open OpaCodeCert.BugInjection.Historical.H1

theorem neg_01_h1_reverted_safe_false :
    (h1ReduceReverted 0 true h1WitnessElevElem).internedEmpty = [] := by
  decide
