/-
  OpaCodeCert.Proofs.EvaluatorProofs
  Pure-Init Lean 4.37.0 soundness proofs for H1, H5, H6, and H7.
  Strictly theorem-only module (0 defs, 0 BugInjection imports, 0 Classical.choice, 0 Quot.sound).
-/

import OpaCodeCert.Spec.SecuritySpec

namespace OpaCodeCert.Proofs

open OpaCodeCert.Spec

/-! ## Helper lemmas on Nat.beq & pairKeyEq -/

private theorem nat_beq_refl (n : Nat) : Nat.beq n n = true := by
  induction n with
  | zero => rfl
  | succ k ih => exact ih

private theorem nat_beq_eq_true_iff (a b : Nat) : Nat.beq a b = true ↔ a = b := by
  induction a generalizing b with
  | zero =>
    cases b with
    | zero => exact ⟨fun _ => rfl, fun _ => rfl⟩
    | succ _ => exact ⟨fun h => Bool.noConfusion h, fun h => Nat.noConfusion h⟩
  | succ m ih =>
    cases b with
    | zero => exact ⟨fun h => Bool.noConfusion h, fun h => Nat.noConfusion h⟩
    | succ k =>
      constructor
      · intro h
        exact congrArg Nat.succ ((ih k).mp h)
      · intro h
        exact (ih k).mpr (Nat.succ.inj h)

private theorem nat_beq_symm (a b : Nat) : Nat.beq a b = Nat.beq b a := by
  cases h : Nat.beq a b with
  | true =>
    have hab : a = b := (nat_beq_eq_true_iff a b).mp h
    rw [hab, nat_beq_refl]
  | false =>
    cases h2 : Nat.beq b a with
    | false => rfl
    | true =>
      have hba : b = a := (nat_beq_eq_true_iff b a).mp h2
      rw [hba, nat_beq_refl] at h
      exact Bool.noConfusion h

private theorem pairKeyEq_refl (k : PairKey) : pairKeyEq k k = true := by
  cases k with
  | mk a b =>
    change (Nat.beq a a && Nat.beq b b) = true
    rw [nat_beq_refl, nat_beq_refl]
    rfl

private theorem pairKeyEq_symm (a b : PairKey) : pairKeyEq a b = pairKeyEq b a := by
  cases a with
  | mk a0 a1 =>
    cases b with
    | mk b0 b1 =>
      change (Nat.beq a0 b0 && Nat.beq a1 b1) = (Nat.beq b0 a0 && Nat.beq b1 a1)
      rw [nat_beq_symm a0 b0, nat_beq_symm a1 b1]

private theorem pairKeyEq_eq_true (a b : PairKey) (h : pairKeyEq a b = true) : a = b := by
  cases a with
  | mk a0 a1 =>
    cases b with
    | mk b0 b1 =>
      change (Nat.beq a0 b0 && Nat.beq a1 b1) = true at h
      cases h0 : Nat.beq a0 b0 with
      | false => rw [h0] at h; exact Bool.noConfusion h
      | true =>
        rw [h0] at h
        have eq0 : a0 = b0 := (nat_beq_eq_true_iff a0 b0).mp h0
        have eq1 : a1 = b1 := (nat_beq_eq_true_iff a1 b1).mp h
        rw [eq0, eq1]

/-! ## H1 (GHSA-3286-9922-cjp3): Interned Empty Set & Shared Literal Isolation -/

theorem h1_reduceFixed_internedEmpty_always_empty
    (ruleShape : Nat) (triggerContains : Bool) (elevElem : Nat) :
    (h1ReduceFixed ruleShape triggerContains elevElem).internedEmpty = [] := by
  cases ruleShape with
  | zero =>
    cases triggerContains with
    | false => rfl
    | true => rfl
  | succ k =>
    cases k with
    | zero =>
      cases triggerContains with
      | false => rfl
      | true => rfl
    | succ _ =>
      cases triggerContains with
      | false => rfl
      | true => rfl

theorem h1_reduceFixed_isolates_shared_and_bob
    (ruleShape : Nat) (triggerContains : Bool) (elevElem : Nat)
    (hne : Nat.beq elevElem 1 = false) :
    H1InternedSetIsolated (h1ReduceFixed ruleShape triggerContains elevElem) elevElem := by
  refine ⟨h1_reduceFixed_internedEmpty_always_empty ruleShape triggerContains elevElem, ?_⟩
  cases ruleShape with
  | zero =>
    cases triggerContains with
    | false => rfl
    | true => rfl
  | succ k =>
    cases k with
    | zero =>
      cases triggerContains with
      | false =>
        change (if Nat.beq elevElem 1 then true else false) = false
        rw [hne]; rfl
      | true =>
        change (if Nat.beq elevElem 1 then true else false) = false
        rw [hne]; rfl
    | succ _ =>
      cases triggerContains with
      | false =>
        change (if Nat.beq elevElem 1 then true else false) = false
        rw [hne]; rfl
      | true =>
        change (if Nat.beq elevElem 1 then true else false) = false
        rw [hne]; rfl

theorem h1_gate_query_always_allow
    (ruleShape : Nat) (triggerContains : Bool) (elevElem : Nat) :
    h1QueryFixed ruleShape triggerContains elevElem 0 = true := by
  change !(natElemMem elevElem (h1ReduceFixed ruleShape triggerContains elevElem).internedEmpty) = true
  rw [h1_reduceFixed_internedEmpty_always_empty]
  rfl

theorem h1_alice_elevated_when_triggered
    (ruleShape : Nat) (elevElem : Nat) :
    h1QueryFixed ruleShape true elevElem 1 = true := by
  change natElemMem elevElem
    (if natElemMem elevElem (h1InitState ruleShape).aliceSet then
       (h1InitState ruleShape).aliceSet
     else elevElem :: (h1InitState ruleShape).aliceSet) = true
  cases hmem : natElemMem elevElem (h1InitState ruleShape).aliceSet with
  | true =>
    change natElemMem elevElem (h1InitState ruleShape).aliceSet = true
    exact hmem
  | false =>
    change (if Nat.beq elevElem elevElem then true else natElemMem elevElem (h1InitState ruleShape).aliceSet) = true
    rw [nat_beq_refl]; rfl

theorem h1_bob_never_elevated
    (ruleShape : Nat) (triggerContains : Bool) (elevElem : Nat)
    (hne : Nat.beq elevElem 1 = false) :
    h1QueryFixed ruleShape triggerContains elevElem 2 = false := by
  exact (h1_reduceFixed_isolates_shared_and_bob ruleShape triggerContains elevElem hne).2

/-! ## H5 (GHSA-j899-53v3-qr3r): `object.subset(array, set)` Distinct Matching -/

theorem h5_arraySetSubsetFixed_sound (super sub : List Nat)
    (h : arraySetSubsetFixed super sub = true) :
    ∀ x, natElemMem x sub = true → natElemMem x super = true := by
  induction sub with
  | nil =>
    intro x hx
    exact Bool.noConfusion hx
  | cons r rs ih =>
    intro x hx
    unfold arraySetSubsetFixed at h
    cases hr : natElemMem r super with
    | false =>
      rw [hr] at h
      exact Bool.noConfusion h
    | true =>
      rw [hr] at h
      unfold natElemMem at hx
      cases heq : Nat.beq x r with
      | true =>
        have hxr : x = r := (nat_beq_eq_true_iff x r).mp heq
        rw [hxr]
        exact hr
      | false =>
        rw [heq] at hx
        exact ih h x hx

theorem h5_arraySetSubsetFixed_complete (super sub : List Nat)
    (hall : ∀ x, natElemMem x sub = true → natElemMem x super = true) :
    arraySetSubsetFixed super sub = true := by
  induction sub with
  | nil => rfl
  | cons r rs ih =>
    unfold arraySetSubsetFixed
    have hr : natElemMem r super = true := by
      apply hall r
      change (if Nat.beq r r then true else natElemMem r rs) = true
      rw [nat_beq_refl]; rfl
    rw [hr]
    change arraySetSubsetFixed super rs = true
    apply ih
    intro x hx
    apply hall x
    change (if Nat.beq x r then true else natElemMem x rs) = true
    cases hxr : Nat.beq x r with
    | true => rfl
    | false => exact hx

theorem h5_arraySetSubsetFixed_satisfies_spec :
    H5SubsetExact arraySetSubsetFixed :=
  ⟨h5_arraySetSubsetFixed_sound, h5_arraySetSubsetFixed_complete⟩

theorem h5_empty_set_subset_of_empty_array :
    arraySetSubsetFixed [] [] = true := rfl

theorem h5_repeated_element_cannot_cover_missing (a b : Nat) (hne : Nat.beq b a = false) :
    arraySetSubsetFixed [a, a] [a, b] = false := by
  change (if (if Nat.beq a a then true else if Nat.beq a a then true else false) then
    (if (if Nat.beq b a then true else if Nat.beq b a then true else false) then true else false)
    else false) = false
  rw [nat_beq_refl, hne]; rfl

/-! ## H6 (GHSA-5g9p-48c5-fv9h): `glob.match` Rule Indexer Parity -/

private theorem globSegsMatch_len_eq (ps vs : List (List Nat))
    (h : globSegsMatch ps vs = true) : ps.length = vs.length := by
  induction ps generalizing vs with
  | nil =>
    cases vs with
    | nil => rfl
    | cons _ _ => exact Bool.noConfusion h
  | cons p ps' ih =>
    cases vs with
    | nil => exact Bool.noConfusion h
    | cons v vs' =>
      unfold globSegsMatch at h
      cases hm : globSegMatch p v with
      | false =>
        rw [hm] at h
        exact Bool.noConfusion h
      | true =>
        rw [hm] at h
        exact congrArg Nat.succ (ih vs' h)

theorem h6_globIndexerEvalFixed_sound :
    H6GlobIndexerSound globIndexerEvalFixed := by
  intro delim pat val
  unfold globIndexerEvalFixed globMatchGround
  cases hb : hasBackslash pat with
  | true => rfl
  | false =>
    change (if Nat.beq (splitUnescaped delim pat).length (splitUnescaped delim val).length then
              globSegsMatch (splitUnescaped delim pat) (splitUnescaped delim val)
            else false) = globSegsMatch (splitUnescaped delim pat) (splitUnescaped delim val)
    cases hlen : Nat.beq (splitUnescaped delim pat).length (splitUnescaped delim val).length with
    | true => rfl
    | false =>
      cases hm : globSegsMatch (splitUnescaped delim pat) (splitUnescaped delim val) with
      | false => rfl
      | true =>
        have heq := globSegsMatch_len_eq _ _ hm
        rw [heq, nat_beq_refl] at hlen
        exact Bool.noConfusion hlen

theorem h6_backslash_before_delim_splits_two_segments :
    (splitUnescaped 46 [115, 92, 46, 101, 120, 101]).length = 2 := rfl

theorem h6_wildcard_exe_matches_backslash_dot_exe :
    globIndexerEvalFixed 46 [42, 46, 101, 120, 101] [115, 101, 116, 117, 112, 92, 46, 101, 120, 101] = true := rfl

/-! ## H7 (GHSA-3vxw-p2w9-mgrj): Object Comprehension Hash-Bucket Preservation -/

private theorem bucketUpdateInPlace_preserves_distinct (b : List BucketNode) (k1 k2 : PairKey) (v : Bool)
    (hne : pairKeyEq k1 k2 = false) :
    bucketLookup k1 (bucketUpdateInPlace k2 v b) = bucketLookup k1 b := by
  induction b with
  | nil => rfl
  | cons nd rest ih =>
    unfold bucketUpdateInPlace
    cases h2 : pairKeyEq nd.key k2 with
    | true =>
      change bucketLookup k1 ({ key := nd.key, val := v } :: rest) = bucketLookup k1 (nd :: rest)
      unfold bucketLookup
      have heq2 : nd.key = k2 := pairKeyEq_eq_true nd.key k2 h2
      rw [heq2, pairKeyEq_symm k2 k1, hne]; rfl
    | false =>
      change bucketLookup k1 (nd :: bucketUpdateInPlace k2 v rest) = bucketLookup k1 (nd :: rest)
      unfold bucketLookup
      cases h1 : pairKeyEq nd.key k1 with
      | true => rfl
      | false => exact ih

private theorem bucketUpdateInPlace_finds_updated (b : List BucketNode) (k : PairKey) (v : Bool)
    (hhas : bucketHasKey k b = true) :
    bucketLookup k (bucketUpdateInPlace k v b) = some v := by
  induction b with
  | nil => exact Bool.noConfusion hhas
  | cons nd rest ih =>
    unfold bucketUpdateInPlace
    unfold bucketHasKey at hhas
    cases hk : pairKeyEq nd.key k with
    | true =>
      change (if pairKeyEq nd.key k then some v else bucketLookup k rest) = some v
      rw [hk]; rfl
    | false =>
      rw [hk] at hhas
      change (if pairKeyEq nd.key k then some nd.val else bucketLookup k (bucketUpdateInPlace k v rest)) = some v
      rw [hk]
      exact ih hhas

theorem h7_bucketInsertFixed_satisfies_spec :
    H7BucketCollisionSafe bucketInsertFixed := by
  intro b k1 k2 v hne
  unfold bucketInsertFixed
  cases hhas : bucketHasKey k2 b with
  | true =>
    change bucketLookup k1 (bucketUpdateInPlace k2 v b) = bucketLookup k1 b
    exact bucketUpdateInPlace_preserves_distinct b k1 k2 v hne
  | false =>
    change (if pairKeyEq k2 k1 then some v else bucketLookup k1 b) = bucketLookup k1 b
    rw [pairKeyEq_symm k2 k1, hne]; rfl

theorem h7_bucketInsertFixed_finds_inserted (b : List BucketNode) (k : PairKey) (v : Bool) :
    bucketLookup k (bucketInsertFixed b k v) = some v := by
  unfold bucketInsertFixed
  cases hhas : bucketHasKey k b with
  | true =>
    change bucketLookup k (bucketUpdateInPlace k v b) = some v
    exact bucketUpdateInPlace_finds_updated b k v hhas
  | false =>
    change (if pairKeyEq k k then some v else bucketLookup k b) = some v
    rw [pairKeyEq_refl]; rfl

theorem h7_commutative_array_hash_collision (a b : Nat) :
    pairKeyHash { k0 := a, k1 := b } = pairKeyHash { k0 := b, k1 := a } :=
  Nat.add_comm a b

theorem h7_decoy_target_decoy_lookup_preserved :
    objCompLookupFixed
      [ { key := { k0 := 2, k1 := 1 }, val := true }
      , { key := { k0 := 1, k1 := 2 }, val := true }
      , { key := { k0 := 2, k1 := 1 }, val := true } ]
      { k0 := 1, k1 := 2 } = true := rfl

end OpaCodeCert.Proofs
