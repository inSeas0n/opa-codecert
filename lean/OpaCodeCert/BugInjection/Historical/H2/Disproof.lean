/-
  OpaCodeCert.BugInjection.Historical.H2.Disproof — Machine-checked disproof that reverted
  copy propagation violates Tier-1 H2PartialEvalEquiv on missing `input.user.role`.
-/

import OpaCodeCert.BugInjection.Historical.H2.Witness
import OpaCodeCert.BugInjection.Historical.H2.NonVacuity
import OpaCodeCert.Spec.SecuritySpec

namespace OpaCodeCert.BugInjection.Historical.H2

open OpaCodeCert.Spec

theorem h2_reverted_violates_spec :
    h2OptimizedEvalReverted 0 0 = true ∧
    h2AuthoredEval 0 0 = false ∧
    ¬ H2PartialEvalEquiv h2OptimizedEvalReverted := by
  refine ⟨rfl, rfl, ?_⟩
  intro hspec
  exact Bool.noConfusion hspec.2.1

end OpaCodeCert.BugInjection.Historical.H2
