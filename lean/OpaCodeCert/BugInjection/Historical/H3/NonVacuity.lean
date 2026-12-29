/-
  OpaCodeCert.BugInjection.Historical.H3.NonVacuity — Clean OPA v1.23.3 denies disabled user
  on `authz/allow` and admits non-disabled benign user.
-/

import OpaCodeCert.BugInjection.Historical.H3.Witness
import OpaCodeCert.Proofs.CompilerProofs

namespace OpaCodeCert.BugInjection.Historical.H3

open OpaCodeCert.Spec

theorem h3_clean_denies_disabled_user :
    evalCompiledEntrypoint (compileTwoEntrypointsFixed h3WitnessBaseId) 0 true false false false false = false :=
  rfl

theorem h3_clean_allows_active_user :
    evalCompiledEntrypoint (compileTwoEntrypointsFixed h3WitnessBaseId) 0 false false false false false = true :=
  rfl

end OpaCodeCert.BugInjection.Historical.H3
