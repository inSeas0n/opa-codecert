/-
  OpaCodeCert.BugInjection.Historical.H1.NonVacuity — Clean OPA v1.23.3 keeps interned empty set
  and non-elevated users isolated while still granting Alice's breakglass role.
-/

import OpaCodeCert.BugInjection.Historical.H1.Witness
import OpaCodeCert.Proofs.EvaluatorProofs

namespace OpaCodeCert.BugInjection.Historical.H1

open OpaCodeCert.Spec

theorem h1_clean_preserves_gate_and_bob :
    h1QueryFixed 0 true h1WitnessElevElem 0 = true ∧
    h1QueryFixed 0 true h1WitnessElevElem 2 = false :=
  ⟨rfl, rfl⟩

theorem h1_clean_elevates_alice_only :
    h1QueryFixed 0 true h1WitnessElevElem 1 = true ∧
    h1QueryFixed 1 true h1WitnessElevElem 2 = false :=
  ⟨rfl, rfl⟩

end OpaCodeCert.BugInjection.Historical.H1
