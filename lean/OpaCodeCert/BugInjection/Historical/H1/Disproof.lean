/-
  OpaCodeCert.BugInjection.Historical.H1.Disproof — Machine-checked disproof that reverted
  in-place shared set mutation violates Tier-1 H1InternedSetIsolated.
-/

import OpaCodeCert.BugInjection.Historical.H1.Witness
import OpaCodeCert.BugInjection.Historical.H1.NonVacuity
import OpaCodeCert.Spec.SecuritySpec

namespace OpaCodeCert.BugInjection.Historical.H1

open OpaCodeCert.Spec

theorem h1_reverted_violates_spec :
    natElemMem h1WitnessElevElem (h1ReduceReverted 0 true h1WitnessElevElem).internedEmpty = true ∧
    ¬ H1InternedSetIsolated (h1ReduceReverted 0 true h1WitnessElevElem) h1WitnessElevElem := by
  refine ⟨rfl, ?_⟩
  intro hspec
  have h1 : [h1WitnessElevElem] = [] := hspec.1
  cases h1

theorem h1_reverted_leaks_within_policy_literal :
    natElemMem h1WitnessElevElem (h1ReduceReverted 1 true h1WitnessElevElem).bobSet = true ∧
    ¬ H1InternedSetIsolated (h1ReduceReverted 1 true h1WitnessElevElem) h1WitnessElevElem := by
  refine ⟨rfl, ?_⟩
  intro hspec
  exact Bool.noConfusion hspec.2

end OpaCodeCert.BugInjection.Historical.H1
