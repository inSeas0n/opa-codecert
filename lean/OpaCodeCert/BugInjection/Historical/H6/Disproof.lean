/-
  OpaCodeCert.BugInjection.Historical.H6.Disproof — Machine-checked disproof that reverted
  `splitStringEscaped` rule indexing violates Tier-1 H6GlobIndexerSound.
-/

import OpaCodeCert.BugInjection.Historical.H6.Witness
import OpaCodeCert.BugInjection.Historical.H6.NonVacuity
import OpaCodeCert.Spec.SecuritySpec

namespace OpaCodeCert.BugInjection.Historical.H6

open OpaCodeCert.Spec

theorem h6_reverted_violates_spec :
    globIndexerEvalReverted 46 h6PatternExe h6BackslashFilename = false ∧
    globMatchGround 46 h6PatternExe h6BackslashFilename = true ∧
    ¬ H6GlobIndexerSound globIndexerEvalReverted := by
  refine ⟨rfl, rfl, ?_⟩
  intro hspec
  have h := hspec 46 h6PatternExe h6BackslashFilename
  exact Bool.noConfusion h

end OpaCodeCert.BugInjection.Historical.H6
