/-
  OpaCodeCert.BugInjection.Historical.H5.Disproof — Machine-checked disproof that reverted
  `arraySetSubset` violates Tier-1 H5SubsetExact.
-/

import OpaCodeCert.BugInjection.Historical.H5.Witness
import OpaCodeCert.BugInjection.Historical.H5.NonVacuity
import OpaCodeCert.Spec.SecuritySpec

namespace OpaCodeCert.BugInjection.Historical.H5

open OpaCodeCert.Spec

theorem h5_reverted_violates_spec :
    arraySetSubsetReverted h5RepeatedArray h5RequiredSet = true ∧
    ¬ H5SubsetExact arraySetSubsetReverted := by
  refine ⟨rfl, ?_⟩
  intro hspec
  have hmem := hspec.1 h5RepeatedArray h5RequiredSet rfl 2 rfl
  exact Bool.noConfusion hmem

end OpaCodeCert.BugInjection.Historical.H5
