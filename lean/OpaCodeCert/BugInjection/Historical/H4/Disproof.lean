/-
  OpaCodeCert.BugInjection.Historical.H4.Disproof — Machine-checked disproof that reverted
  Policy API package checking violates Tier-1 H4SystemPkgProtected.
-/

import OpaCodeCert.BugInjection.Historical.H4.Witness
import OpaCodeCert.BugInjection.Historical.H4.NonVacuity
import OpaCodeCert.Spec.SecuritySpec

namespace OpaCodeCert.BugInjection.Historical.H4

open OpaCodeCert.Spec

theorem h4_reverted_violates_spec :
    policyApiAllowReverted defaultProtectedPackages [] h4SystemAuthzPath = true ∧
    ¬ H4SystemPkgProtected policyApiAllowReverted := by
  refine ⟨rfl, ?_⟩
  intro hspec
  have h := hspec.1 [2]
  exact Bool.noConfusion h

end OpaCodeCert.BugInjection.Historical.H4
