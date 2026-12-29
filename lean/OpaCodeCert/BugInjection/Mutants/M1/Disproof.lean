/-
  OpaCodeCert.BugInjection.Mutants.M1.Disproof — Machine-checked disproof that fail-open
  `emptyUndefined` mutant violates Tier-1 M1AuthorizerFailClosed.
-/

import OpaCodeCert.BugInjection.Mutants.M1.Witness
import OpaCodeCert.BugInjection.Mutants.M1.NonVacuity
import OpaCodeCert.Spec.SecuritySpec

namespace OpaCodeCert.BugInjection.Mutants.M1

open OpaCodeCert.Spec

theorem m1_mutated_violates_spec :
    authorizerDecisionMutated .emptyUndefined = true ∧
    ¬ M1AuthorizerFailClosed authorizerDecisionMutated := by
  refine ⟨rfl, ?_⟩
  intro hspec
  exact Bool.noConfusion hspec.2.1

end OpaCodeCert.BugInjection.Mutants.M1
