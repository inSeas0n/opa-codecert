/-
  OpaCodeCert.BugInjection.Historical.H3.Witness — GHSA-23v7-jj5x-3vqm.
  Pre-v1.23.3 `v1/topdown/eval.go:evalNotPartialSupport` reused query counters across
  entrypoints, overwriting entrypoint 1's negation support rule with entrypoint 2's negation.
-/

import OpaCodeCert.Spec.CompilerSpec

namespace OpaCodeCert.BugInjection.Historical.H3

open OpaCodeCert.Spec

/-- Reverted pre-v1.23.3 multi-entrypoint compiler: both entrypoints claim `baseId`, so
    entrypoint 2 (`suspicious`) overwrites entrypoint 1 (`deny`) in `data.partial`. -/
def compileTwoEntrypointsReverted (baseId : Nat) : CompiledTwoEp :=
  let env1 := mergeSupportRule [] baseId 0
  let env2 := mergeSupportRule env1 baseId 1
  { allowSupportId := baseId, auditSupportId := baseId, supportEnv := env2 }

def h3WitnessBaseId : Nat := 102

end OpaCodeCert.BugInjection.Historical.H3
