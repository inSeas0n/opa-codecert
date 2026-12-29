/-
  OpaCodeCert.BugInjection.Historical.H5.Witness — GHSA-j899-53v3-qr3r.
  Pre-v1.23.3 `v1/topdown/subset.go:arraySetSubset` decremented `unmatched` on every array element
  present in `sub` without deduplicating, letting `["security", "security"]` satisfy `{"security", "legal"}`.
-/

import OpaCodeCert.Spec.EvaluatorSpec

namespace OpaCodeCert.BugInjection.Historical.H5

open OpaCodeCert.Spec

def countHits (sub : List Nat) : List Nat → Nat
  | [] => 0
  | x :: xs => (if natElemMem x sub then 1 else 0) + countHits sub xs

/-- Reverted pre-v1.23.3 `arraySetSubset`: counts repeated occurrences instead of distinct elements. -/
def arraySetSubsetReverted (super sub : List Nat) : Bool :=
  Nat.ble sub.length (countHits sub super)

def h5RepeatedArray : List Nat := [1, 1]
def h5RequiredSet : List Nat := [1, 2]
def h5ValidArray : List Nat := [1, 2]

end OpaCodeCert.BugInjection.Historical.H5
