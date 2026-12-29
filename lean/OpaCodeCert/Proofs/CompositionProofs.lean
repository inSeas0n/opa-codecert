/-
  OpaCodeCert.Proofs.CompositionProofs
  Master cross-subsystem composition theorems uniting all 8 OPA v1.23.3 security invariants.
  Strictly theorem-only module (0 defs, 0 BugInjection imports, 0 Classical.choice, 0 Quot.sound).
-/

import OpaCodeCert.Proofs.EvaluatorProofs
import OpaCodeCert.Proofs.CompilerProofs
import OpaCodeCert.Proofs.PolicyApiProofs

namespace OpaCodeCert.Proofs

open OpaCodeCert.Spec

/-- Cross-policy control-plane integrity (H1 + H4 + M1):
    an untrusted tenant evaluation cannot pollute `internedEmptySet`, the Policy API rejects
    all `system.*` mutations, and the basic authorizer fails closed on undefined/empty decisions. -/
theorem master_control_plane_isolation
    (ruleShape : Nat) (triggerContains : Bool) (elevElem : Nat)
    (hne : Nat.beq elevElem 1 = false) :
    H1InternedSetIsolated (h1ReduceFixed ruleShape triggerContains elevElem) elevElem ∧
    H4SystemPkgProtected policyApiAllowFixed ∧
    M1AuthorizerFailClosed authorizerDecisionFixed :=
  ⟨h1_reduceFixed_isolates_shared_and_bob ruleShape triggerContains elevElem hne,
   h4_policyApiAllowFixed_satisfies_spec,
   m1_authorizerDecisionFixed_satisfies_spec⟩

/-- Compiler & partial-evaluation semantic fidelity (H2 + H3):
    both copy-propagation negation definedness and multi-entrypoint support-rule isolation hold. -/
theorem master_partial_eval_soundness (baseId : Nat) :
    H2PartialEvalEquiv h2OptimizedEvalFixed ∧
    H3EntrypointIsolation (compileTwoEntrypointsFixed baseId) :=
  ⟨h2_optimizedEvalFixed_satisfies_spec,
   h3_compileTwoEntrypointsFixed_satisfies_spec baseId⟩

/-- Data-structure & builtin soundness (H5 + H6 + H7):
    `object.subset`, `glob.match` rule indexing, and object comprehension buckets are exact. -/
theorem master_evaluator_builtin_soundness :
    H5SubsetExact arraySetSubsetFixed ∧
    H6GlobIndexerSound globIndexerEvalFixed ∧
    H7BucketCollisionSafe bucketInsertFixed :=
  ⟨h5_arraySetSubsetFixed_satisfies_spec,
   h6_globIndexerEvalFixed_sound,
   h7_bucketInsertFixed_satisfies_spec⟩

/-- Crown 8-pillar OPA v1.23.3 security theorem composing H1..H7 + M1. -/
theorem opa_v1233_eight_pillar_crown
    (ruleShape baseId : Nat) (triggerContains : Bool) (elevElem : Nat)
    (hne : Nat.beq elevElem 1 = false) :
    H1InternedSetIsolated (h1ReduceFixed ruleShape triggerContains elevElem) elevElem ∧
    H2PartialEvalEquiv h2OptimizedEvalFixed ∧
    H3EntrypointIsolation (compileTwoEntrypointsFixed baseId) ∧
    H4SystemPkgProtected policyApiAllowFixed ∧
    H5SubsetExact arraySetSubsetFixed ∧
    H6GlobIndexerSound globIndexerEvalFixed ∧
    H7BucketCollisionSafe bucketInsertFixed ∧
    M1AuthorizerFailClosed authorizerDecisionFixed :=
  ⟨h1_reduceFixed_isolates_shared_and_bob ruleShape triggerContains elevElem hne,
   h2_optimizedEvalFixed_satisfies_spec,
   h3_compileTwoEntrypointsFixed_satisfies_spec baseId,
   h4_policyApiAllowFixed_satisfies_spec,
   h5_arraySetSubsetFixed_satisfies_spec,
   h6_globIndexerEvalFixed_sound,
   h7_bucketInsertFixed_satisfies_spec,
   m1_authorizerDecisionFixed_satisfies_spec⟩

end OpaCodeCert.Proofs
