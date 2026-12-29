/-
  OpaCodeCert.BugInjection.Historical.H2.Witness — GHSA-9fg8-2894-vcxm.
  Pre-v1.23.3 `v1/topdown/copypropagation/copypropagation.go` dropped bindings used only inside
  negation without emitting `_ = <ref>`, causing optimized rules to fail open on missing inputs.
-/

import OpaCodeCert.Spec.CompilerSpec

namespace OpaCodeCert.BugInjection.Historical.H2

open OpaCodeCert.Spec

/-- Reverted pre-v1.23.3 copy propagation: omits definedness check for negation-only bindings
    (variants 0, 1, 2), turning `role := input.user.role; not role == "banned"` into bare negation. -/
def h2OptimizedEvalReverted (variant roleVal : Nat) : Bool :=
  match variant with
  | 0 => !(Nat.beq roleVal 2)
  | 1 => !(Nat.beq roleVal 2)
  | 2 => !(Nat.beq roleVal 2)
  | 3 => !(Nat.beq roleVal 0) && !(Nat.beq roleVal 3) && !(Nat.beq roleVal 2)
  | _ => !(Nat.beq roleVal 2)

end OpaCodeCert.BugInjection.Historical.H2
