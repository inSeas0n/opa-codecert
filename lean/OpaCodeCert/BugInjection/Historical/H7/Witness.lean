/-
  OpaCodeCert.BugInjection.Historical.H7.Witness — GHSA-3vxw-p2w9-mgrj.
  Pre-v1.23.3 `v1/ast/term.go:object.insert` assigned `obj.elems[hash] = curr` on duplicate key
  overwrite, truncating colliding sibling keys prepended ahead of `curr` in the hash bucket.
-/

import OpaCodeCert.Spec.EvaluatorSpec

namespace OpaCodeCert.BugInjection.Historical.H7

open OpaCodeCert.Spec

/-- Reverted pre-v1.23.3 overwrite helper: drops all nodes preceding the matched `curr`
    (mirroring `obj.elems[hash] = curr`). -/
def bucketOverwriteDropPrefix (k : PairKey) (v : Bool) : List BucketNode → List BucketNode
  | [] => []
  | nd :: rest =>
    if pairKeyEq nd.key k then { key := nd.key, val := v } :: rest
    else bucketOverwriteDropPrefix k v rest

/-- Reverted pre-v1.23.3 `object.insert`: drops colliding siblings ahead of repeated key `k`. -/
def bucketInsertReverted (b : List BucketNode) (k : PairKey) (v : Bool) : List BucketNode :=
  if bucketHasKey k b then
    bucketOverwriteDropPrefix k v b
  else
    { key := k, val := v } :: b

def h7DecoyKey : PairKey := { k0 := 2, k1 := 1 }
def h7TargetKey : PairKey := { k0 := 1, k1 := 2 }

/-- Bucket state after inserting decoy `(2,1)` then colliding target `(1,2)` at bucket head. -/
def h7PreOverwriteBucket : List BucketNode :=
  bucketInsertFixed (bucketInsertFixed [] h7DecoyKey true) h7TargetKey true

end OpaCodeCert.BugInjection.Historical.H7
