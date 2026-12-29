/-
  neg_05_h5_repeated_subset_bypass_false.lean — Negative control: clean object.subset rejects repeated-element array ["security", "security"] against {"security", "legal"}.
  MUST fail typechecking under Lean 4.37.0 kernel.
-/

import OpaCodeCert

open OpaCodeCert.Spec

theorem neg_05_h5_repeated_array_accepted_false :
    arraySetSubsetFixed [1, 1] [1, 2] = true := by
  decide
