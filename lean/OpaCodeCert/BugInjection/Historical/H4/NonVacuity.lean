/-
  OpaCodeCert.BugInjection.Historical.H4.NonVacuity — Clean OPA v1.23.3 blocks `system.authz`
  and `system.log` while permitting `app.authz`.
-/

import OpaCodeCert.BugInjection.Historical.H4.Witness
import OpaCodeCert.Proofs.PolicyApiProofs

namespace OpaCodeCert.BugInjection.Historical.H4

open OpaCodeCert.Spec

theorem h4_clean_rejects_system_authz_and_log :
    policyApiAllowFixed defaultProtectedPackages [] h4SystemAuthzPath = false ∧
    policyApiAllowFixed defaultProtectedPackages [] h4SystemLogPath = false :=
  ⟨rfl, rfl⟩

theorem h4_clean_allows_app_package :
    policyApiAllowFixed defaultProtectedPackages [] h4AppPath = true := rfl

end OpaCodeCert.BugInjection.Historical.H4
