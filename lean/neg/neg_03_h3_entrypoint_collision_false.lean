/-
  neg_03_h3_entrypoint_collision_false.lean — Negative control: reverted H3 does NOT preserve allow negation on disabled user.
  MUST fail typechecking under Lean 4.37.0 kernel.
-/

import OpaCodeCert

open OpaCodeCert.Spec
open OpaCodeCert.BugInjection.Historical.H3

theorem neg_03_h3_reverted_denies_disabled_false :
    evalCompiledEntrypoint (compileTwoEntrypointsReverted h3WitnessBaseId) 0 true false false false false = false := by
  decide
