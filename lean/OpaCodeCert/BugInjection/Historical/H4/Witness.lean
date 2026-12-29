/-
  OpaCodeCert.BugInjection.Historical.H4.Witness — GHSA-vr2q-gvqr-8546.
  Pre-v1.23.3 `v1/server/server.go` lacked Policy API protected-package enforcement, allowing
  any Policy API writer to upload `package system.authz` (`allow := true`) or `package system.log`.
-/

import OpaCodeCert.Spec.PolicyApiSpec

namespace OpaCodeCert.BugInjection.Historical.H4

open OpaCodeCert.Spec

/-- Reverted pre-v1.23.3 Policy API check: unconditionally allows every package including `system.*`. -/
def policyApiAllowReverted (_protPkgs _allowedPkgs : List (List Nat)) (_path : List Nat) : Bool :=
  true

def h4SystemAuthzPath : List Nat := [1, 2]
def h4SystemLogPath : List Nat := [1, 3]
def h4AppPath : List Nat := [5, 2]

end OpaCodeCert.BugInjection.Historical.H4
