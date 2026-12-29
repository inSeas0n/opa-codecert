/-
  OpaCodeCert.Spec.PolicyApiSpec
  Tier-2 executable models for OPA v1.23.3 HTTP Policy API & Basic Authorizer:
    - H4 (GHSA-vr2q-gvqr-8546): Longest-prefix Policy API protected_packages / allowed_packages matcher
    - M1 (MUTANT-DEFAULT-DENY-PARTIAL-EVAL): Fail-closed Basic Authorizer on empty/undefined ResultSet
-/

import OpaCodeCert.Spec.EvaluatorSpec

namespace OpaCodeCert.Spec

/-! ## H4 (GHSA-vr2q-gvqr-8546): Policy API Protected Package Prefix Matcher -/

/-- Package segment IDs:
    1 = "system", 2 = "authz", 3 = "log", 4 = "main", 5 = "app", 6 = "foo", 7 = "bar",
    8 = "mask", 9 = "systemx", 10 = "data", 11 = "example" -/
def isSegmentPrefix : List Nat → List Nat → Bool
  | [], _ => true
  | _ :: _, [] => false
  | p :: ps, x :: xs => if Nat.beq p x then isSegmentPrefix ps xs else false

/-- Exact mirror of `v1/server/internal/policyapi/config.go:longestPrefix`. -/
def longestPrefixAux (best : Nat) (path : List Nat) : List (List Nat) → Nat
  | [] => best
  | e :: es =>
    let best' :=
      if Nat.blt best e.length && isSegmentPrefix e path then e.length
      else best
    longestPrefixAux best' path es

def longestPrefix (entries : List (List Nat)) (path : List Nat) : Nat :=
  longestPrefixAux 0 path entries

/-- Default OPA v1.23.3 protected packages list: `[["system"]]` = `[[1]]`. -/
def defaultProtectedPackages : List (List Nat) := [[1]]

/-- Exact mirror of `policyapi.Matcher.Protected(path)`:
    longest matching segment-prefix wins; a tie goes to protected; no match is not protected. -/
def isProtectedPkg (protPkgs allowedPkgs : List (List Nat)) (path : List Nat) : Bool :=
  let p := longestPrefix protPkgs path
  if Nat.beq p 0 then false
  else Nat.ble (longestPrefix allowedPkgs path) p

/-- Fixed OPA v1.23.3 Policy API allow decision (`true` = HTTP 200 allowed, `false` = HTTP 400 rejected). -/
def policyApiAllowFixed (protPkgs allowedPkgs : List (List Nat)) (path : List Nat) : Bool :=
  !(isProtectedPkg protPkgs allowedPkgs path)

/-! ## M1 (MUTANT-DEFAULT-DENY-PARTIAL-EVAL): Fail-Closed Server Basic Authorizer -/

/-- Exhaustive flat classification of `rego.Eval` result inside `v1/server/authorizer/authorizer.go`. -/
inductive AuthzOutcome where
  | emptyUndefined
  | boolTrue
  | boolFalse
  | objAllowedTrue
  | objAllowedFalse
  | objMissingKey
  | nonBoolVal

/-- Fixed OPA v1.23.3 `authorizer.Basic.ServeHTTP` decision:
    allows request ONLY when `len(rs) > 0` and value is `true` or `{"allowed": true}`;
    fails closed on `emptyUndefined` (HTTP 500), `boolFalse`/`objAllowedFalse` (HTTP 401),
    `objMissingKey` (HTTP 500), and `nonBoolVal` (HTTP 401). -/
def authorizerDecisionFixed : AuthzOutcome → Bool
  | .emptyUndefined => false
  | .boolTrue => true
  | .boolFalse => false
  | .objAllowedTrue => true
  | .objAllowedFalse => false
  | .objMissingKey => false
  | .nonBoolVal => false

/-- Decode numeric code (0..6) into `AuthzOutcome` for golden-vector parity emission. -/
def authzOutcomeOfNat : Nat → AuthzOutcome
  | 0 => .emptyUndefined
  | 1 => .boolTrue
  | 2 => .boolFalse
  | 3 => .objAllowedTrue
  | 4 => .objAllowedFalse
  | 5 => .objMissingKey
  | _ => .nonBoolVal

end OpaCodeCert.Spec
