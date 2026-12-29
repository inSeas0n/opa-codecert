/-
  OpaCodeCert.BugInjection.Historical.H1.Witness — GHSA-3286-9922-cjp3.
  Pre-v1.23.2 `v1/topdown/eval.go` mutated a shared set leaf in place without copy-on-write
  and `v1/ast/term.go` lacked the `internedEmptySet` panic guard, polluting unrelated policies.
-/

import OpaCodeCert.Spec.EvaluatorSpec

namespace OpaCodeCert.BugInjection.Historical.H1

open OpaCodeCert.Spec

/-- Reverted pre-v1.23.2 reduction: extends shared `internedEmpty` (shape 0) or
    shared `sharedLiteral` (shape 1) in place, leaking `elevElem` to `gate` and `bob`. -/
def h1ReduceReverted (ruleShape : Nat) (triggerContains : Bool) (elevElem : Nat) : H1EvalState :=
  let st := h1InitState ruleShape
  if triggerContains then
    match ruleShape with
    | 0 =>
      let mutated := elevElem :: st.internedEmpty
      { internedEmpty := mutated, sharedLiteral := st.sharedLiteral, aliceSet := mutated, bobSet := mutated }
    | 1 =>
      let mutated := elevElem :: st.sharedLiteral
      { internedEmpty := st.internedEmpty, sharedLiteral := mutated, aliceSet := mutated, bobSet := mutated }
    | _ =>
      { internedEmpty := st.internedEmpty, sharedLiteral := st.sharedLiteral, aliceSet := elevElem :: st.aliceSet, bobSet := st.bobSet }
  else
    st

def h1WitnessElevElem : Nat := 99

end OpaCodeCert.BugInjection.Historical.H1
