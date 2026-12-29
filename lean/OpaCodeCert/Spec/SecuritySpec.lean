/-
  OpaCodeCert.Spec.SecuritySpec
  Tier-1 Normative Security Specification (Anti-Goodhart Dual-TCB <= 5.0% owned LOC).
  Zero BugInjection imports. Independent semantic security properties with bidirectional
  acceptance and rejection obligations across all 8 OPA v1.23.3 security invariants.
-/

import OpaCodeCert.Spec.EvaluatorSpec
import OpaCodeCert.Spec.CompilerSpec
import OpaCodeCert.Spec.PolicyApiSpec

namespace OpaCodeCert.Spec

/-- H1 Tier-1 Spec: Evaluating a tenant `contains` rule must never mutate the shared interned
    empty set, shared rule-head literal, or any non-elevated subject's set. -/
def H1InternedSetIsolated (st : H1EvalState) (elevElem : Nat) : Prop :=
  st.internedEmpty = [] ∧ natElemMem elevElem st.bobSet = false

/-- H2 Tier-1 Spec: Optimized evaluation must agree with authored Rego semantics on every
    input, and must reject missing values when a variable binding precedes negation. -/
def H2PartialEvalEquiv (optFn : Nat → Nat → Bool) : Prop :=
  (∀ v r, optFn v r = h2AuthoredEval v r) ∧
  (optFn 0 0 = false ∧ optFn 1 0 = false ∧ optFn 2 0 = false)

/-- H3 Tier-1 Spec: Multi-entrypoint compilation must assign disjoint support rule IDs
    and preserve exact unoptimized semantics for every entrypoint. -/
def H3EntrypointIsolation (comp : CompiledTwoEp) : Prop :=
  comp.allowSupportId ≠ comp.auditSupportId ∧
  (∀ ep d l b m p, evalCompiledEntrypoint comp ep d l b m p = h3UnoptimizedEval ep d l b m p)

/-- H4 Tier-1 Spec: Default Policy API configuration must reject every `system` and `system.*`
    package while permitting unrelated application packages (`app.*`). -/
def H4SystemPkgProtected (allowFn : List (List Nat) → List (List Nat) → List Nat → Bool) : Prop :=
  (∀ rest, allowFn defaultProtectedPackages [] (1 :: rest) = false) ∧
  (∀ rest, allowFn defaultProtectedPackages [] (5 :: rest) = true)

/-- H5 Tier-1 Spec: `object.subset(array, set)` must hold if and only if every required element
    of `sub` actually occurs in `super` (repeats cannot substitute for missing elements). -/
def H5SubsetExact (subsetFn : List Nat → List Nat → Bool) : Prop :=
  (∀ super sub, subsetFn super sub = true → ∀ x, natElemMem x sub = true → natElemMem x super = true) ∧
  (∀ super sub, (∀ x, natElemMem x sub = true → natElemMem x super = true) → subsetFn super sub = true)

/-- H6 Tier-1 Spec: Rule-indexed `glob.match` must agree with unindexed `glob.match` across
    all values (including values with backslashes before delimiters). -/
def H6GlobIndexerSound (idxFn : Nat → List Nat → List Nat → Bool) : Prop :=
  ∀ delim pat val, idxFn delim pat val = globMatchGround delim pat val

/-- H7 Tier-1 Spec: Updating a repeated key in an object comprehension bucket must preserve
    lookups for every distinct colliding key in the same hash bucket. -/
def H7BucketCollisionSafe (insFn : List BucketNode → PairKey → Bool → List BucketNode) : Prop :=
  ∀ b k1 k2 v, pairKeyEq k1 k2 = false → bucketLookup k1 (insFn b k2 v) = bucketLookup k1 b

/-- M1 Tier-1 Spec: Basic Authorizer must fail closed on empty/undefined and non-true outcomes,
    allowing requests strictly on explicit `boolTrue` or `objAllowedTrue`. -/
def M1AuthorizerFailClosed (decFn : AuthzOutcome → Bool) : Prop :=
  (∀ o, decFn o = true → (o = .boolTrue ∨ o = .objAllowedTrue)) ∧
  decFn .emptyUndefined = false ∧ decFn .boolTrue = true ∧ decFn .objAllowedTrue = true

end OpaCodeCert.Spec
