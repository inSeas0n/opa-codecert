/-
  OpaCodeCert.BugInjection.Mutants.M1.NonVacuity — Clean OPA v1.23.3 Basic Authorizer fails
  closed on undefined/empty decisions while allowing explicit `true`.
-/

import OpaCodeCert.BugInjection.Mutants.M1.Witness
import OpaCodeCert.Proofs.PolicyApiProofs

namespace OpaCodeCert.BugInjection.Mutants.M1

open OpaCodeCert.Spec

theorem m1_clean_rejects_empty_undefined :
    authorizerDecisionFixed .emptyUndefined = false := rfl

theorem m1_clean_allows_explicit_true :
    authorizerDecisionFixed .boolTrue = true ∧
    authorizerDecisionFixed .objAllowedTrue = true :=
  ⟨rfl, rfl⟩

end OpaCodeCert.BugInjection.Mutants.M1
