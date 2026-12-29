/-
  OpaCodeCert.BugInjection.Historical.H2.NonVacuity — Clean OPA v1.23.3 rejects missing role
  and accepts valid non-banned role identically to unoptimized Rego.
-/

import OpaCodeCert.BugInjection.Historical.H2.Witness
import OpaCodeCert.Proofs.CompilerProofs

namespace OpaCodeCert.BugInjection.Historical.H2

open OpaCodeCert.Spec

theorem h2_clean_rejects_missing_role :
    h2OptimizedEvalFixed 0 0 = false ∧ h2AuthoredEval 0 0 = false :=
  ⟨rfl, rfl⟩

theorem h2_clean_accepts_admin_role :
    h2OptimizedEvalFixed 0 1 = true ∧ h2AuthoredEval 0 1 = true :=
  ⟨rfl, rfl⟩

end OpaCodeCert.BugInjection.Historical.H2
