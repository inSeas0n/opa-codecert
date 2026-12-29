/-
  OpaCodeCert.BugInjection.Historical.H3.Disproof — Machine-checked disproof that reverted
  multi-entrypoint support naming violates Tier-1 H3EntrypointIsolation.
-/

import OpaCodeCert.BugInjection.Historical.H3.Witness
import OpaCodeCert.BugInjection.Historical.H3.NonVacuity
import OpaCodeCert.Spec.SecuritySpec

namespace OpaCodeCert.BugInjection.Historical.H3

open OpaCodeCert.Spec

theorem h3_reverted_violates_spec :
    evalCompiledEntrypoint (compileTwoEntrypointsReverted h3WitnessBaseId) 0 true false false false false = true ∧
    h3UnoptimizedEval 0 true false false false false = false ∧
    ¬ H3EntrypointIsolation (compileTwoEntrypointsReverted h3WitnessBaseId) := by
  refine ⟨rfl, rfl, ?_⟩
  intro hspec
  exact hspec.1 rfl

end OpaCodeCert.BugInjection.Historical.H3
