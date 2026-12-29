/-
  OpaCodeCert.Spec.CompilerSpec
  Tier-2 executable models for OPA v1.23.3 partial evaluation & bundle optimizer:
    - H2 (GHSA-9fg8-2894-vcxm): Copy propagation definedness retention for negation-only vars
    - H3 (GHSA-23v7-jj5x-3vqm): Multi-entrypoint partial eval negation support-rule name freshness
-/

import OpaCodeCert.Spec.EvaluatorSpec

namespace OpaCodeCert.Spec

/-! ## H2 (GHSA-9fg8-2894-vcxm): Partial Eval Copy Propagation Negation Defined-Check -/

/-- Policy shape variants for H2:
    0 = `role := input.user.role; not role == "banned"`
    1 = 2-hop alias `r := input.user.role; y := r; not y == "banned"`
    2 = helper function `allow if not_banned(input.user.role)` where `not_banned(u) if not u == "banned"`
    3 = binding with positive use `role := input.user.role; role != "guest"; not role == "banned"`
    4 = direct bare negation `not input.user.role == "banned"` (no outer binding -> succeeds when missing)
    Role values:
    0 = missing/undefined, 1 = "admin", 2 = "banned", 3 = "guest", 4 = "editor" -/
def h2AuthoredEval (variant roleVal : Nat) : Bool :=
  match variant with
  | 0 => !(Nat.beq roleVal 0) && !(Nat.beq roleVal 2)
  | 1 => !(Nat.beq roleVal 0) && !(Nat.beq roleVal 2)
  | 2 => !(Nat.beq roleVal 0) && !(Nat.beq roleVal 2)
  | 3 => !(Nat.beq roleVal 0) && !(Nat.beq roleVal 3) && !(Nat.beq roleVal 2)
  | _ => !(Nat.beq roleVal 2)

/-- Fixed OPA v1.23.3 `CopyPropagator.Apply` emits `_ = input.user.role` whenever a removed
    binding is only used under `not`, preserving outer definedness. -/
def h2OptimizedEvalFixed (variant roleVal : Nat) : Bool :=
  match variant with
  | 0 =>
    let negHolds := !(Nat.beq roleVal 2)
    let presenceHolds := !(Nat.beq roleVal 0)
    negHolds && presenceHolds
  | 1 =>
    let negHolds := !(Nat.beq roleVal 2)
    let presenceHolds := !(Nat.beq roleVal 0)
    negHolds && presenceHolds
  | 2 =>
    let negHolds := !(Nat.beq roleVal 2)
    let presenceHolds := !(Nat.beq roleVal 0)
    negHolds && presenceHolds
  | 3 =>
    let posHolds := !(Nat.beq roleVal 0) && !(Nat.beq roleVal 3)
    let negHolds := !(Nat.beq roleVal 2)
    posHolds && negHolds
  | _ =>
    !(Nat.beq roleVal 2)

/-! ## H3 (GHSA-23v7-jj5x-3vqm): Multi-Entrypoint Negation Support Rule Freshness -/

/-- Recursive fuel-bounded fresh support-rule ID search mirroring
    `for i := 1; e.compiler.RuleTree.Find(ref) != nil; i++` in `v1/topdown/eval.go`. -/
def findFreshSupportId (used : List Nat) (cand : Nat) : Nat → Nat
  | 0 => cand
  | fuel + 1 =>
    if natElemMem cand used then
      findFreshSupportId used (cand + 1) fuel
    else
      cand

/-- Allocate a fresh support rule ID guaranteed outside `used` (given sufficient fuel `used.length + 1`). -/
def allocSupportNameFixed (used : List Nat) (base : Nat) : Nat :=
  findFreshSupportId used base (used.length + 1)

/-- Support-rule environment mapping support IDs -> predicate body tag
    (0 = `deny` predicate, 1 = `suspicious` predicate). -/
structure SupportEntry where
  ruleId : Nat
  bodyTag : Nat

def lookupSupportBody (rid : Nat) : List SupportEntry → Option Nat
  | [] => none
  | e :: rest => if Nat.beq e.ruleId rid then some e.bodyTag else lookupSupportBody rid rest

/-- Insert (overwrite on duplicate ID) a support rule into the merged bundle partial namespace. -/
def mergeSupportRule (env : List SupportEntry) (rid bodyTag : Nat) : List SupportEntry :=
  { ruleId := rid, bodyTag := bodyTag } :: env

/-- Multi-entrypoint optimization compilation state for two entrypoints (`allow` and `audit_ok`). -/
structure CompiledTwoEp where
  allowSupportId : Nat
  auditSupportId : Nat
  supportEnv : List SupportEntry

/-- Fixed OPA v1.23.3 multi-entrypoint partial evaluation:
    entrypoint 1 (`allow`) allocates `baseId` for `deny` (tag 0);
    entrypoint 2 (`audit_ok`) sees `[id1]` in `RuleTree` and allocates a fresh ID for `suspicious` (tag 1). -/
def compileTwoEntrypointsFixed (baseId : Nat) : CompiledTwoEp :=
  let id1 := allocSupportNameFixed [] baseId
  let env1 := mergeSupportRule [] id1 0
  let id2 := allocSupportNameFixed [id1] baseId
  let env2 := mergeSupportRule env1 id2 1
  { allowSupportId := id1, auditSupportId := id2, supportEnv := env2 }

/-- Evaluate `deny` (tag 0) or `suspicious` (tag 1) predicate on concrete request inputs. -/
def evalSupportPredicate (tag : Nat) (disabled locked banned methodDelete pathAdmin : Bool) : Bool :=
  match tag with
  | 0 => disabled || locked || banned
  | _ => methodDelete || pathAdmin

/-- Evaluate entrypoint `ep` (0 = `authz/allow`, 1 = `authz/audit_ok`) on a compiled bundle. -/
def evalCompiledEntrypoint (comp : CompiledTwoEp) (ep : Nat)
    (disabled locked banned methodDelete pathAdmin : Bool) : Bool :=
  let sid := match ep with | 0 => comp.allowSupportId | _ => comp.auditSupportId
  match lookupSupportBody sid comp.supportEnv with
  | some tag => !(evalSupportPredicate tag disabled locked banned methodDelete pathAdmin)
  | none => false

/-- Ground-truth unoptimized Rego evaluation of `authz/allow` (ep 0) and `authz/audit_ok` (ep 1). -/
def h3UnoptimizedEval (ep : Nat) (disabled locked banned methodDelete pathAdmin : Bool) : Bool :=
  match ep with
  | 0 => !(disabled || locked || banned)
  | _ => !(methodDelete || pathAdmin)

end OpaCodeCert.Spec
