/-
  OpaCodeCert.Proofs.CompilerProofs
  Pure-Init Lean 4.37.0 soundness proofs for H2 and H3.
  Strictly theorem-only module (0 defs, 0 BugInjection imports, 0 Classical.choice, 0 Quot.sound).
-/

import OpaCodeCert.Spec.SecuritySpec

namespace OpaCodeCert.Proofs

open OpaCodeCert.Spec

/-! ## H2 (GHSA-9fg8-2894-vcxm): Copy Propagation Negation Definedness Preservation -/

theorem h2_optimizedEvalFixed_eq_authored (variant roleVal : Nat) :
    h2OptimizedEvalFixed variant roleVal = h2AuthoredEval variant roleVal := by
  cases variant with
  | zero =>
    unfold h2OptimizedEvalFixed h2AuthoredEval
    cases Nat.beq roleVal 0 <;> cases Nat.beq roleVal 2 <;> rfl
  | succ v1 =>
    cases v1 with
    | zero =>
      unfold h2OptimizedEvalFixed h2AuthoredEval
      cases Nat.beq roleVal 0 <;> cases Nat.beq roleVal 2 <;> rfl
    | succ v2 =>
      cases v2 with
      | zero =>
        unfold h2OptimizedEvalFixed h2AuthoredEval
        cases Nat.beq roleVal 0 <;> cases Nat.beq roleVal 2 <;> rfl
      | succ v3 =>
        cases v3 with
        | zero => rfl
        | succ _ => rfl

theorem h2_optimizedEvalFixed_satisfies_spec :
    H2PartialEvalEquiv h2OptimizedEvalFixed :=
  ⟨h2_optimizedEvalFixed_eq_authored, ⟨rfl, rfl, rfl⟩⟩

theorem h2_missing_role_rejected_for_bound_negation :
    h2OptimizedEvalFixed 0 0 = false ∧
    h2OptimizedEvalFixed 1 0 = false ∧
    h2OptimizedEvalFixed 2 0 = false :=
  ⟨rfl, rfl, rfl⟩

theorem h2_admin_role_accepted_for_bound_negation :
    h2OptimizedEvalFixed 0 1 = true ∧
    h2OptimizedEvalFixed 1 1 = true ∧
    h2OptimizedEvalFixed 2 1 = true :=
  ⟨rfl, rfl, rfl⟩

theorem h2_banned_role_rejected_all_variants (v : Nat) :
    h2OptimizedEvalFixed v 2 = false := by
  cases v with
  | zero => rfl
  | succ v1 =>
    cases v1 with
    | zero => rfl
    | succ v2 =>
      cases v2 with
      | zero => rfl
      | succ v3 =>
        cases v3 with
        | zero => rfl
        | succ _ => rfl

/-! ## H3 (GHSA-23v7-jj5x-3vqm): Multi-Entrypoint Negation Support Freshness -/

private theorem nat_beq_self_true (n : Nat) : Nat.beq n n = true := by
  induction n with
  | zero => rfl
  | succ k ih => exact ih

private theorem nat_beq_succ_self_false (n : Nat) : Nat.beq (n + 1) n = false := by
  induction n with
  | zero => rfl
  | succ k ih => exact ih

theorem h3_allocSupportName_skips_singleton (base : Nat) :
    allocSupportNameFixed [base] base = base + 1 := by
  unfold allocSupportNameFixed findFreshSupportId natElemMem
  rw [nat_beq_self_true base]
  change (if (if Nat.beq (base + 1) base then true else false) then findFreshSupportId [base] (base + 1 + 1) 0 else base + 1) = base + 1
  rw [nat_beq_succ_self_false base]; rfl

theorem h3_compileTwoEntrypointsFixed_ids_disjoint (baseId : Nat) :
    (compileTwoEntrypointsFixed baseId).allowSupportId ≠
    (compileTwoEntrypointsFixed baseId).auditSupportId := by
  unfold compileTwoEntrypointsFixed
  have h1 : allocSupportNameFixed [] baseId = baseId := rfl
  have h2 : allocSupportNameFixed [baseId] baseId = baseId + 1 :=
    h3_allocSupportName_skips_singleton baseId
  simp only [h1, h2]
  intro heq
  exact Nat.succ_ne_self baseId heq.symm

theorem h3_compileTwoEntrypointsFixed_preserves_unoptimized (baseId ep : Nat)
    (d l b m p : Bool) :
    evalCompiledEntrypoint (compileTwoEntrypointsFixed baseId) ep d l b m p =
    h3UnoptimizedEval ep d l b m p := by
  have h2 : allocSupportNameFixed [baseId] baseId = baseId + 1 :=
    h3_allocSupportName_skips_singleton baseId
  cases ep with
  | zero =>
    change (match lookupSupportBody baseId
      (mergeSupportRule (mergeSupportRule [] baseId 0) (allocSupportNameFixed [baseId] baseId) 1) with
      | some tag => !(evalSupportPredicate tag d l b m p)
      | none => false) = !(d || l || b)
    rw [h2]
    change (match (if Nat.beq (baseId + 1) baseId then some 1
                   else if Nat.beq baseId baseId then some 0 else none) with
      | some tag => !(evalSupportPredicate tag d l b m p)
      | none => false) = !(d || l || b)
    rw [nat_beq_succ_self_false baseId, nat_beq_self_true baseId]
    rfl
  | succ _ =>
    change (match lookupSupportBody (allocSupportNameFixed [baseId] baseId)
      (mergeSupportRule (mergeSupportRule [] baseId 0) (allocSupportNameFixed [baseId] baseId) 1) with
      | some tag => !(evalSupportPredicate tag d l b m p)
      | none => false) = !(m || p)
    rw [h2]
    change (match (if Nat.beq (baseId + 1) (baseId + 1) then some 1
                   else if Nat.beq baseId (baseId + 1) then some 0 else none) with
      | some tag => !(evalSupportPredicate tag d l b m p)
      | none => false) = !(m || p)
    rw [nat_beq_self_true (baseId + 1)]
    rfl

theorem h3_compileTwoEntrypointsFixed_satisfies_spec (baseId : Nat) :
    H3EntrypointIsolation (compileTwoEntrypointsFixed baseId) :=
  ⟨h3_compileTwoEntrypointsFixed_ids_disjoint baseId,
   h3_compileTwoEntrypointsFixed_preserves_unoptimized baseId⟩

theorem h3_disabled_user_get_denied_on_allow (baseId : Nat) :
    evalCompiledEntrypoint (compileTwoEntrypointsFixed baseId) 0 true false false false false = false := by
  rw [h3_compileTwoEntrypointsFixed_preserves_unoptimized]
  rfl

end OpaCodeCert.Proofs
