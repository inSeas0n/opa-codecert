/-
  OpaCodeCert.BugInjection.Mutants.M1.Witness — MUTANT-DEFAULT-DENY-PARTIAL-EVAL.
  Defense-in-depth mutant reverting `v1/server/authorizer/authorizer.go:Basic.ServeHTTP`'s
  fail-closed `len(rs) == 0` guard to fail open (`b.inner.ServeHTTP`) on undefined decisions.
-/

import OpaCodeCert.Spec.PolicyApiSpec

namespace OpaCodeCert.BugInjection.Mutants.M1

open OpaCodeCert.Spec

/-- Mutated Basic Authorizer: returns `true` (fail-open) on `emptyUndefined`. -/
def authorizerDecisionMutated : AuthzOutcome → Bool
  | .emptyUndefined => true
  | .boolTrue => true
  | .boolFalse => false
  | .objAllowedTrue => true
  | .objAllowedFalse => false
  | .objMissingKey => false
  | .nonBoolVal => false

end OpaCodeCert.BugInjection.Mutants.M1
