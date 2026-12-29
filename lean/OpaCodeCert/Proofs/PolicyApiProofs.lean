/-
  OpaCodeCert.Proofs.PolicyApiProofs
  Pure-Init Lean 4.37.0 soundness proofs for H4 and M1.
  Strictly theorem-only module (0 defs, 0 BugInjection imports, 0 Classical.choice, 0 Quot.sound).
-/

import OpaCodeCert.Spec.SecuritySpec

namespace OpaCodeCert.Proofs

open OpaCodeCert.Spec

/-! ## H4 (GHSA-vr2q-gvqr-8546): Policy API `system.*` Protection -/

theorem h4_default_protects_all_system_paths (rest : List Nat) :
    isProtectedPkg defaultProtectedPackages [] (1 :: rest) = true := rfl

theorem h4_default_allows_all_app_paths (rest : List Nat) :
    isProtectedPkg defaultProtectedPackages [] (5 :: rest) = false := rfl

theorem h4_policyApiAllowFixed_satisfies_spec :
    H4SystemPkgProtected policyApiAllowFixed := by
  constructor
  · intro rest
    unfold policyApiAllowFixed
    rw [h4_default_protects_all_system_paths]
    rfl
  · intro rest
    unfold policyApiAllowFixed
    rw [h4_default_allows_all_app_paths]
    rfl

private theorem nat_ble_refl (n : Nat) : Nat.ble n n = true := by
  induction n with
  | zero => rfl
  | succ k ih => exact ih

theorem h4_tie_goes_to_protected (protPkgs allowedPkgs : List (List Nat)) (path : List Nat)
    (hpos : Nat.beq (longestPrefix protPkgs path) 0 = false)
    (htie : longestPrefix allowedPkgs path = longestPrefix protPkgs path) :
    isProtectedPkg protPkgs allowedPkgs path = true := by
  change (if Nat.beq (longestPrefix protPkgs path) 0 then false
          else Nat.ble (longestPrefix allowedPkgs path) (longestPrefix protPkgs path)) = true
  rw [hpos, htie]
  exact nat_ble_refl (longestPrefix protPkgs path)

theorem h4_carveout_system_log_leaves_system_authz_protected :
    policyApiAllowFixed defaultProtectedPackages [[1, 3]] [1, 3, 8] = true ∧
    policyApiAllowFixed defaultProtectedPackages [[1, 3]] [1, 2] = false :=
  ⟨rfl, rfl⟩

theorem h4_longer_protected_overrides_carveout :
    policyApiAllowFixed [[1, 2, 6]] [[1, 2]] [1, 2, 6, 7] = false ∧
    policyApiAllowFixed [[1, 2, 6]] [[1, 2]] [1, 2, 7] = true :=
  ⟨rfl, rfl⟩

theorem h4_segment_boundary_systemx_not_protected :
    policyApiAllowFixed defaultProtectedPackages [] [9, 6] = true := rfl

/-! ## M1 (MUTANT-DEFAULT-DENY-PARTIAL-EVAL): Fail-Closed Server Basic Authorizer -/

theorem m1_authorizerDecisionFixed_sound (o : AuthzOutcome)
    (h : authorizerDecisionFixed o = true) :
    o = .boolTrue ∨ o = .objAllowedTrue := by
  cases o with
  | emptyUndefined => exact Bool.noConfusion h
  | boolTrue => exact Or.inl rfl
  | boolFalse => exact Bool.noConfusion h
  | objAllowedTrue => exact Or.inr rfl
  | objAllowedFalse => exact Bool.noConfusion h
  | objMissingKey => exact Bool.noConfusion h
  | nonBoolVal => exact Bool.noConfusion h

theorem m1_authorizerDecisionFixed_satisfies_spec :
    M1AuthorizerFailClosed authorizerDecisionFixed :=
  ⟨m1_authorizerDecisionFixed_sound, rfl, rfl, rfl⟩

theorem m1_rejects_empty_and_non_bool :
    authorizerDecisionFixed .emptyUndefined = false ∧
    authorizerDecisionFixed .boolFalse = false ∧
    authorizerDecisionFixed .objAllowedFalse = false ∧
    authorizerDecisionFixed .objMissingKey = false ∧
    authorizerDecisionFixed .nonBoolVal = false :=
  ⟨rfl, rfl, rfl, rfl, rfl⟩

end OpaCodeCert.Proofs
